// SPDX-License-Identifier: Apache-2.0

//! The attested HTTPS endpoint.
//!
//! The only network-facing process. It runs as an unprivileged user
//! (`vopenshell-endpoint` on the appliance) with `CAP_NET_BIND_SERVICE`
//! only: it holds the per-boot TLS key (the design's network-facing
//! exception) and its attestd token, and cannot read the gateway PKI, the
//! controller's token, the upload or the Docker socket. attestd reads the
//! `live` record itself.
//!
//! Start-up ([`start`]): generate the per-boot TLS identity ([`tls`]), bind
//! the listener, warn if the kernel grants smaller socket buffers than the
//! endpoint requests, wait until the ledger is at OWNER_KEY (no restart
//! recovery: a later phase is an error), append ENDPOINT_KEY, read the
//! ledger facts (owner key, access mode) and start the FAULT watcher
//! ([`ledger`]). Then serve HTTP/1.1 over rustls ([`serve`]) within the
//! resource limits of [`limits`] and [`activity`]. Routes are in
//! [`routes`], [`deploy`] and [`agent`] (calls stream through [`stream`],
//! WebSocket sessions through [`relay`]); see
//! `vopenshell_protocol::endpoint_api` for the wire contract. Every
//! decision about the serving sandbox, its routes and caller keys comes
//! from the replayed ledger's tracker ([`crate::facts::LedgerFacts`]).
//!
//! Connections (design D.7 and D.8): an accepted socket gets `SO_SNDBUF`
//! [`ACCEPTED_SNDBUF_BYTES`] (no send autotuning: a bound on the kernel
//! memory of its unsent data), TCP keepalive and `TCP_USER_TIMEOUT`, so a
//! peer that vanished with data in flight is dropped; a request head must
//! arrive within [`HEADER_READ_TIMEOUT`] (also between requests); a
//! connection takes no new request after [`MAX_CONNECTION_LIFETIME`]
//! (in-flight requests finish within their own limits, then it closes); a
//! write to the client that makes no progress for the write-stall limit
//! ends the connection ([`limits::StallIo`]).

pub mod activity;
pub mod agent;
pub mod auth;
pub mod deploy;
pub mod ledger;
pub mod limits;
pub mod proxy;
pub mod relay;
pub mod routes;
pub mod stream;
pub mod tls;

#[cfg(test)]
mod transport_tests;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::Context as _;
use clap::Args;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Semaphore};
use tokio_util::sync::CancellationToken;
use vopenshell_protocol::{EndpointKeyBody, EventBody, Phase};

use crate::attestd_client::AttestdClient;
use crate::facts::LedgerFacts;
use activity::{Activity, ActivityCaps};
use limits::{
    AgentBudget, ByteBudget, ConnSlot, PeerBudget, PeerLimiter, PeerLines, ReplayCache, StallIo,
};
use tls::EndpointIdentity;

/// Maximum concurrent TLS connections.
pub const MAX_CONNECTIONS: usize = 256;
/// Maximum concurrent connections from one client network
/// ([`limits::peer_group`], a /24 or /48). Filling the global pool then
/// needs at least `MAX_CONNECTIONS / MAX_CONNECTIONS_PER_PEER` distinct
/// networks, not addresses: holding many addresses in one subnet (cheap on
/// a cloud provider) no longer suffices. Availability is not a guarantee
/// (a non-goal), but a single actor should not lock out the callers from a
/// handful of hosts.
// A group must still fit the normal 24 activity slots plus control
// requests. A cap of 16 blocks legitimate concurrent callers before their
// signatures can be checked.
pub const MAX_CONNECTIONS_PER_PEER: usize = 32;
/// A connection takes no new request after this long (graceful: requests
/// in flight finish within their own limits).
pub const MAX_CONNECTION_LIFETIME: Duration = Duration::from_secs(30 * 60);
/// A request head (or the next one on an idle keep-alive connection) must
/// arrive within this. Kept short so a connection that is opened and then
/// held idle — before any authenticated request — gives its slot back
/// quickly, rather than being parked with a cheap periodic byte.
pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum concurrent evidence requests (each costs a TPM quote).
pub const MAX_CONCURRENT_EVIDENCE: usize = 2;
/// How long an evidence request waits for a free slot before it fails with
/// 503 (like [`BODY_BUDGET_WAIT`]), so queued requests cannot pile up.
/// The wait for its client IP's turn ([`EVIDENCE_REQUESTS_PER_PEER`])
/// counts toward it.
pub const EVIDENCE_SLOT_WAIT: Duration = Duration::from_secs(10);
/// Evidence requests of one client IP that wait for or hold an evidence
/// slot at once ([`limits::PeerLines`]); the IP's further requests wait for
/// a turn in its own line. Evidence requests are not authenticated and
/// have no caller to count them for, so this is what keeps one IP with
/// many connections from filling the queue for the slots: a request waits
/// behind at most this many of each other IP's. It equals
/// [`MAX_CONCURRENT_EVIDENCE`], so an IP alone still uses both slots.
pub const EVIDENCE_REQUESTS_PER_PEER: usize = 2;
/// Bytes of bodies held at once, over all connections (design D.7): agent
/// request bodies read whole, the frames of streamed agent requests and
/// responses until hyper drops them, and session buffers; of it,
/// [`CONTROL_BUDGET_BYTES`] for `/v1/evidence` request bodies. Evidence
/// responses have their own budget ([`EVIDENCE_RESPONSE_BUDGET_BYTES`]).
/// Not counted: the other responses the endpoint builds (status, deploy
/// answers and errors, each small, at most one per connection at a time)
/// and buffers of a connection (its request-head buffer, TLS and the
/// socket).
pub const BODY_BUDGET_BYTES: usize = 256 * 1024 * 1024;
/// The part of [`BODY_BUDGET_BYTES`] kept for `/v1/evidence` request
/// bodies (agent traffic cannot use it). Each is at most
/// [`routes::MAX_EVIDENCE_REQUEST_BYTES`] and is released before its
/// request waits for an evidence slot.
pub const CONTROL_BUDGET_BYTES: usize = 16 * 1024 * 1024;
/// What one client IP's evidence responses hold at once at most, until
/// hyper has written them: one of the largest (attestd answers with at
/// most `MAX_LINE_BYTES`, which holds the bundle).
pub const EVIDENCE_RESPONSE_PEER_BYTES: usize = vopenshell_protocol::attestd_api::MAX_LINE_BYTES;
/// What all evidence responses hold at once at most, until hyper has
/// written them: [`EVIDENCE_RESPONSE_PEER_BYTES`] for as many client IPs as
/// it takes to fill every connection slot, so filling it takes as many IPs
/// as filling the slots does. A response that finds no room in it or in
/// its IP's share gets 503 at once.
pub const EVIDENCE_RESPONSE_BUDGET_BYTES: usize =
    MAX_CONNECTIONS / MAX_CONNECTIONS_PER_PEER * EVIDENCE_RESPONSE_PEER_BYTES;
/// The agent traffic's bytes one caller (a caller key, the owner's
/// included when listed, or a client IP of unsigned public requests) holds
/// at once at most ([`limits::AgentBudget`]).
pub const CALLER_BUDGET_BYTES: usize = 16 * 1024 * 1024;
/// How long a buffered read waits for room in the body budget.
pub const BODY_BUDGET_WAIT: Duration = Duration::from_secs(10);
/// Call signatures remembered at once (replay protection). Each caller
/// key, the owner's included, may use an eighth ([`limits::ReplayCache`]).
pub const MAX_REPLAY_ENTRIES: usize = 100_000;
/// attestd calls in flight at once (attestd serves 32 connections and
/// reserves some for root).
pub const ATTESTD_CONCURRENCY: usize = 8;
/// How long an attestd call waits for one of the [`ATTESTD_CONCURRENCY`]
/// slots (the request then gets 503).
pub const ATTESTD_WAIT: Duration = Duration::from_secs(2);
/// The FAULT watcher's period.
pub const FAULT_POLL_PERIOD: Duration = Duration::from_secs(2);
/// The longest FAULT watcher poll.
pub const FAULT_POLL_TIMEOUT: Duration = Duration::from_secs(5);
/// `SO_SNDBUF` of accepted sockets. Linux caps the request at
/// `net.core.wmem_max` (the appliance raises it to this value) and allows
/// twice what it grants, packet overhead included. A socket with a set
/// send buffer gets no autotuning: that bounds the kernel memory of the
/// connection's unsent and unacknowledged data, and with it the throughput
/// to a distant client (at most about twice this per round trip).
pub const ACCEPTED_SNDBUF_BYTES: usize = 1024 * 1024;
/// TCP keepalive of accepted sockets: idle time before the first probe.
pub const KEEPALIVE_IDLE: Duration = Duration::from_secs(60);
/// TCP keepalive of accepted sockets: time between probes.
pub const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(20);
/// `TCP_USER_TIMEOUT` of accepted sockets: sent data unacknowledged for
/// this long ends the connection.
pub const TCP_USER_TIMEOUT: Duration = Duration::from_secs(120);
/// The longest call, from the request to the end of the response
/// (including the wait for the response head).
pub const MAX_CALL_SECS: u64 = 3600;

/// The time, size and slot limits of agent traffic (design D.7, D.8, D.9);
/// [`EndpointLimits::default`] holds the design's values. Tests shorten
/// them.
#[derive(Debug, Clone, Copy)]
pub struct EndpointLimits {
    /// The longest call ([`MAX_CALL_SECS`]).
    pub call: Duration,
    /// Longest time without a response byte once the head arrived.
    pub upstream_silence: Duration,
    /// Longest time a write to the client may make no progress (calls
    /// and sessions). Short, because upstream carries all of a sandbox's
    /// relays over one connection with shared flow control, where a relay
    /// whose client stopped reading can hold up the sandbox's other relays
    /// until it ends.
    pub write_stall: Duration,
    /// The longest WebSocket session, from the upgrade.
    pub session: Duration,
    /// Longest time without a byte delivered either way in a session.
    pub session_idle: Duration,
    /// A request body's progress floor: at least `min(remaining, this)`
    /// bytes per [`EndpointLimits::body_progress_window`].
    pub body_progress_bytes: u64,
    /// The window of the progress floor.
    pub body_progress_window: Duration,
    /// Coalescing of agent bytes toward the client: flush at this many.
    pub coalesce_bytes: usize,
    /// Coalescing: flush this long after the first unflushed byte.
    pub coalesce_delay: Duration,
    /// Bytes of one stream (or relay direction) hyper may hold unwritten.
    pub stream_window: usize,
    /// The FAULT watcher's period.
    pub fault_poll: Duration,
    /// A connection takes no new request after this long
    /// ([`MAX_CONNECTION_LIFETIME`]).
    pub connection_lifetime: Duration,
    /// Activity slots.
    pub activity: ActivityCaps,
}

impl Default for EndpointLimits {
    fn default() -> Self {
        Self {
            call: Duration::from_secs(MAX_CALL_SECS),
            upstream_silence: Duration::from_secs(600),
            write_stall: Duration::from_secs(20),
            session: Duration::from_secs(4 * 3600),
            session_idle: Duration::from_secs(900),
            body_progress_bytes: 64 * 1024,
            body_progress_window: Duration::from_secs(60),
            coalesce_bytes: 64 * 1024,
            coalesce_delay: Duration::from_millis(50),
            stream_window: 512 * 1024,
            fault_poll: FAULT_POLL_PERIOD,
            connection_lifetime: MAX_CONNECTION_LIFETIME,
            activity: ActivityCaps::default(),
        }
    }
}

/// Command-line arguments of `vopenshell-guest endpoint`.
#[derive(Debug, Clone, Args)]
pub struct EndpointArgs {
    /// Listen address.
    #[arg(long, default_value = "0.0.0.0:443")]
    pub listen: SocketAddr,
    /// attestd socket.
    #[arg(long, default_value = vopenshell_protocol::attestd_api::ATTESTD_SOCKET)]
    pub attestd_socket: PathBuf,
    /// Writer token file for the endpoint.
    #[arg(long, default_value = "/run/vopenshell/endpoint.token")]
    pub token_file: PathBuf,
    /// Controller socket.
    #[arg(long, default_value = crate::ipc::CONTROLLER_SOCKET)]
    pub controller_socket: PathBuf,
    /// Gateway loopback address for the agent proxy.
    #[arg(long, default_value = vopenshell_protocol::endpoint_api::GATEWAY_ADDR)]
    pub gateway_addr: SocketAddr,
    /// Seconds to wait for OWNER_KEY before giving up.
    #[arg(long, default_value_t = 600)]
    pub owner_key_timeout_secs: u64,
}

/// Validated endpoint configuration.
#[derive(Debug, Clone)]
pub struct EndpointConfig {
    /// Listen address.
    pub listen: SocketAddr,
    /// attestd socket.
    pub attestd_socket: PathBuf,
    /// Writer token file.
    pub token_file: PathBuf,
    /// Controller socket.
    pub controller_socket: PathBuf,
    /// Gateway address.
    pub gateway_addr: SocketAddr,
    /// OWNER_KEY wait.
    pub owner_key_timeout: Duration,
    /// Limits of agent traffic.
    pub limits: EndpointLimits,
}

impl EndpointArgs {
    /// Validates the arguments.
    pub fn into_config(self) -> anyhow::Result<EndpointConfig> {
        if !self.gateway_addr.ip().is_loopback() {
            anyhow::bail!("--gateway-addr must be a loopback address");
        }
        Ok(EndpointConfig {
            listen: self.listen,
            attestd_socket: self.attestd_socket,
            token_file: self.token_file,
            controller_socket: self.controller_socket,
            gateway_addr: self.gateway_addr,
            owner_key_timeout: Duration::from_secs(self.owner_key_timeout_secs),
            limits: EndpointLimits::default(),
        })
    }
}

/// Endpoint state shared by connections.
#[derive(Debug)]
pub struct EndpointState {
    /// Configuration.
    pub config: EndpointConfig,
    /// TLS identity.
    pub identity: EndpointIdentity,
    /// attestd client (with the endpoint's writer token). Call it through
    /// [`EndpointState::attestd_call`].
    pub attestd: AttestdClient,
    /// The gate of attestd calls ([`ATTESTD_CONCURRENCY`]).
    pub attestd_gate: Semaphore,
    /// The last `status` call ([`EndpointState::status`]).
    status_flight: Mutex<Option<ledger::StatusRecord>>,
    /// Cached ledger facts (refreshed when the ledger grows).
    facts: RwLock<Arc<LedgerFacts>>,
    /// Held by the one task refreshing the facts.
    facts_refresh: Mutex<()>,
    /// Cancelled once the ledger is seen faulted: every call and session
    /// ends.
    pub fault: CancellationToken,
    /// The deploy gate ([`deploy::DeployGate`]): `Open`, `Busy` while a
    /// session runs, back to `Open` after a refusal before ADMIT, `Closed`
    /// for the rest of the boot otherwise. It is not a security boundary:
    /// attestd accepts ADMIT only at GATEWAY_READY.
    pub deploy_gate: deploy::DeployGate,
    /// Evidence concurrency limit.
    pub evidence_slots: Semaphore,
    /// Each client IP's line for the evidence slots
    /// ([`EVIDENCE_REQUESTS_PER_PEER`]).
    pub evidence_peers: PeerLines,
    /// Budget of agent request and response bytes, with each caller's cap
    /// and each other caller's cap.
    pub agent_budget: AgentBudget,
    /// Budget of `/v1/evidence` request bodies.
    pub control_budget: ByteBudget,
    /// Budget of evidence responses until hyper has written them, with
    /// each client IP's cap; a reservation never waits.
    pub evidence_responses: PeerBudget,
    /// Activity slots of calls and sessions.
    pub activity: Activity,
    /// Accepted call signatures.
    pub replay: std::sync::Mutex<ReplayCache>,
}

impl EndpointState {
    /// The state for `config`, `identity` and `attestd`, with `facts` as
    /// the first cached facts.
    pub fn new(
        config: EndpointConfig,
        identity: EndpointIdentity,
        attestd: AttestdClient,
        facts: LedgerFacts,
    ) -> Self {
        let activity = Activity::new(config.limits.activity);
        Self {
            config,
            identity,
            attestd,
            attestd_gate: Semaphore::new(ATTESTD_CONCURRENCY),
            status_flight: Mutex::new(None),
            facts: RwLock::new(Arc::new(facts)),
            facts_refresh: Mutex::new(()),
            fault: CancellationToken::new(),
            deploy_gate: deploy::DeployGate::default(),
            evidence_slots: Semaphore::new(MAX_CONCURRENT_EVIDENCE),
            evidence_peers: PeerLines::new(EVIDENCE_REQUESTS_PER_PEER),
            agent_budget: AgentBudget::new(
                BODY_BUDGET_BYTES - CONTROL_BUDGET_BYTES,
                CALLER_BUDGET_BYTES,
                BODY_BUDGET_WAIT,
            ),
            control_budget: ByteBudget::new(CONTROL_BUDGET_BYTES, BODY_BUDGET_WAIT),
            evidence_responses: PeerBudget::new(
                EVIDENCE_RESPONSE_BUDGET_BYTES,
                EVIDENCE_RESPONSE_PEER_BYTES,
            ),
            activity,
            replay: std::sync::Mutex::new(ReplayCache::new(
                vopenshell_protocol::call::CALL_MAX_SKEW_SECS,
                MAX_REPLAY_ENTRIES,
            )),
        }
    }
}

/// Generates the identity, binds the listener, appends ENDPOINT_KEY, reads
/// the ledger facts and starts the FAULT watcher.
pub async fn start(config: EndpointConfig) -> anyhow::Result<(Arc<EndpointState>, TcpListener)> {
    let identity = EndpointIdentity::generate()?;
    let attestd = AttestdClient::with_token_file(&config.attestd_socket, &config.token_file)?;
    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("bind {}", config.listen))?;
    warn_if_socket_buffers_capped();
    attestd
        .wait_for_phase(
            |p| p == Phase::OwnerKey,
            |p| !matches!(p, Phase::Empty | Phase::Genesis | Phase::OwnerKey),
            config.owner_key_timeout,
            "OWNER_KEY (endpoint restart is not supported)",
        )
        .await?;
    attestd
        .append_body(&EventBody::EndpointKey(EndpointKeyBody {
            spki_sha256: identity.spki_sha256,
        }))
        .await?;
    tracing::info!(spki_sha256 = %identity.spki_sha256, "ENDPOINT_KEY recorded");
    let facts = attestd.ledger_facts(identity.spki_sha256).await?;
    let poll = config.limits.fault_poll;
    let state = Arc::new(EndpointState::new(config, identity, attestd, facts));
    tokio::spawn(ledger::fault_watcher(
        Arc::downgrade(&state),
        poll,
        FAULT_POLL_TIMEOUT,
    ));
    Ok((state, listener))
}

/// Socket options of an accepted connection (module docs).
fn configure_accepted(tcp: &TcpStream) {
    // Latency-sensitive request/response frames.
    let _ = tcp.set_nodelay(true);
    let s = socket2::SockRef::from(tcp);
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(KEEPALIVE_IDLE)
        .with_interval(KEEPALIVE_INTERVAL);
    for (what, r) in [
        ("SO_SNDBUF", s.set_send_buffer_size(ACCEPTED_SNDBUF_BYTES)),
        ("keepalive", s.set_tcp_keepalive(&keepalive)),
        (
            "TCP_USER_TIMEOUT",
            s.set_tcp_user_timeout(Some(TCP_USER_TIMEOUT)),
        ),
    ] {
        if let Err(e) = r {
            tracing::debug!(option = what, error = %e, "socket option not set");
        }
    }
}

/// A socket buffer the kernel grants below the endpoint's request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CappedBuffer {
    option: &'static str,
    requested: usize,
    granted: usize,
}

/// `Some` if `reported`, what Linux reports for a socket buffer after a
/// request of `requested` bytes, shows a smaller grant: Linux caps the
/// request (`net.core.wmem_max` or `rmem_max`) and reports twice what it
/// granted.
fn capped_buffer(option: &'static str, requested: usize, reported: usize) -> Option<CappedBuffer> {
    let granted = reported / 2;
    (granted < requested).then_some(CappedBuffer {
        option,
        requested,
        granted,
    })
}

/// The endpoint's socket buffer requests ([`ACCEPTED_SNDBUF_BYTES`],
/// [`proxy::GATEWAY_RCVBUF_BYTES`]) that the kernel grants only in part,
/// measured on a socket that is never connected.
fn capped_socket_buffers() -> std::io::Result<Vec<CappedBuffer>> {
    let s = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)?;
    s.set_send_buffer_size(ACCEPTED_SNDBUF_BYTES)?;
    s.set_recv_buffer_size(proxy::GATEWAY_RCVBUF_BYTES)?;
    let sndbuf = capped_buffer("SO_SNDBUF", ACCEPTED_SNDBUF_BYTES, s.send_buffer_size()?);
    let rcvbuf = capped_buffer(
        "SO_RCVBUF",
        proxy::GATEWAY_RCVBUF_BYTES,
        s.recv_buffer_size()?,
    );
    Ok(sndbuf.into_iter().chain(rcvbuf).collect())
}

/// Warns once (at start-up) for each socket buffer the kernel grants below
/// the request: the appliance raises the kernel's caps, so this shows an
/// image or host without them. The endpoint serves anyway, with the
/// smaller buffers.
fn warn_if_socket_buffers_capped() {
    match capped_socket_buffers() {
        Ok(capped) => {
            for c in capped {
                tracing::warn!(
                    option = c.option,
                    requested = c.requested,
                    granted = c.granted,
                    "the kernel grants a smaller socket buffer than the endpoint requests \
                     (net.core.wmem_max or net.core.rmem_max is lower)"
                );
            }
        }
        Err(e) => tracing::warn!(error = %e, "could not check the socket buffer sizes"),
    }
}

/// Serves HTTPS on `listener`. Accept errors (for example a full
/// descriptor table) are logged and retried after a short pause, so this
/// returns only if the TLS configuration cannot be built.
pub async fn serve(state: Arc<EndpointState>, listener: TcpListener) -> anyhow::Result<()> {
    let acceptor = tokio_rustls::TlsAcceptor::from(state.identity.server_config()?);
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let peers = PeerLimiter::new(MAX_CONNECTIONS_PER_PEER);
    loop {
        let (tcp, peer) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                tracing::warn!(error = %e, "accept failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Some(peer_slot) = peers.try_acquire(peer.ip()) else {
            tracing::debug!(peer = %peer.ip(), "too many connections from one peer");
            drop(tcp);
            continue;
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            tracing::warn!("connection limit reached; dropping a connection");
            drop(tcp);
            continue;
        };
        configure_accepted(&tcp);
        let conn = Arc::new(ConnSlot::new(permit, peer_slot));
        tokio::spawn(serve_connection(
            state.clone(),
            acceptor.clone(),
            tcp,
            peer,
            conn,
        ));
    }
}

/// The exporter value of a completed handshake for the connection proof
/// (`vopenshell_protocol::call::CONN_BIND_EXPORTER_LABEL`, empty context, 32
/// bytes), on TLS 1.3 only; `None` otherwise.
pub(crate) fn connection_exporter(
    tls: &rustls::ServerConnection,
) -> Option<[u8; vopenshell_protocol::call::CONN_BIND_EXPORTER_LEN]> {
    if tls.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3) {
        return None;
    }
    tls.export_keying_material(
        [0u8; vopenshell_protocol::call::CONN_BIND_EXPORTER_LEN],
        vopenshell_protocol::call::CONN_BIND_EXPORTER_LABEL,
        None,
    )
    .ok()
}

/// Serves one accepted connection. The connection's slots stay held while
/// a WebSocket relay that outlives it holds `conn`.
async fn serve_connection(
    state: Arc<EndpointState>,
    acceptor: tokio_rustls::TlsAcceptor,
    tcp: TcpStream,
    peer: SocketAddr,
    conn: Arc<ConnSlot>,
) {
    let tls = match tokio::time::timeout(Duration::from_secs(15), acceptor.accept(tcp)).await {
        Ok(Ok(s)) => s,
        _ => return,
    };
    // Design D.5.1: the connection proof signs this handshake's own
    // exporter value; only a TLS 1.3 connection gets one.
    if let Some(v) = connection_exporter(tls.get_ref().1) {
        conn.set_exporter(v);
    }
    let write_stall = state.config.limits.write_stall;
    let lifetime = state.config.limits.connection_lifetime;
    let svc = {
        let conn = conn.clone();
        hyper::service::service_fn(move |req| {
            routes::handle(state.clone(), conn.clone(), peer.ip(), req)
        })
    };
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_READ_TIMEOUT)
        // Holds the largest valid deploy headers (checked at compile time
        // in the protocol crate).
        .max_buf_size(vopenshell_protocol::endpoint_api::MAX_HEADER_BUF_BYTES)
        .keep_alive(true);
    let served = builder
        .serve_connection(TokioIo::new(StallIo::new(tls, write_stall)), svc)
        .with_upgrades();
    tokio::pin!(served);
    let lifetime = tokio::time::sleep(lifetime);
    tokio::pin!(lifetime);
    let r = tokio::select! {
        r = served.as_mut() => r,
        () = &mut lifetime => {
            tracing::debug!("connection at its maximum lifetime: no new requests");
            served.as_mut().graceful_shutdown();
            served.await
        }
    };
    if let Err(e) = r {
        tracing::debug!(error = %e, "connection ended with an error");
    }
    drop(conn);
}

/// Runs the endpoint until shutdown.
pub async fn run(config: EndpointConfig) -> anyhow::Result<()> {
    let (state, listener) = start(config).await?;
    tracing::info!(addr = %listener.local_addr()?, "endpoint serving");
    serve(state, listener).await
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::testing::{MockAttestd, TempDir};

    /// An endpoint configuration against `mock` (token file
    /// `endpoint.token` in `tmp`), proxying to `gateway`, with the
    /// design's limits.
    pub(crate) fn config(tmp: &TempDir, mock: &MockAttestd, gateway: SocketAddr) -> EndpointConfig {
        EndpointConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            attestd_socket: mock.socket.clone(),
            token_file: tmp.path().join("endpoint.token"),
            controller_socket: tmp.path().join("controller.sock"),
            gateway_addr: gateway,
            owner_key_timeout: Duration::from_secs(5),
            limits: EndpointLimits::default(),
        }
    }

    #[test]
    fn design_limits() {
        let l = EndpointLimits::default();
        assert_eq!(l.call, Duration::from_secs(3600));
        assert_eq!(l.upstream_silence, Duration::from_secs(600));
        assert_eq!(l.write_stall, Duration::from_secs(20));
        assert_eq!(l.session, Duration::from_secs(4 * 3600));
        assert_eq!(l.session_idle, Duration::from_secs(900));
        assert_eq!(
            (l.body_progress_bytes, l.body_progress_window),
            (64 * 1024, Duration::from_secs(60))
        );
        assert_eq!(
            (l.coalesce_bytes, l.coalesce_delay),
            (64 * 1024, Duration::from_millis(50))
        );
        assert_eq!(l.stream_window, 512 * 1024);
        assert_eq!(l.connection_lifetime, Duration::from_secs(1800));
        assert_eq!(BODY_BUDGET_BYTES - CONTROL_BUDGET_BYTES, 240 * 1024 * 1024);
        // Every caller alike: 16 MiB each (four buffered bodies of the
        // largest buffered size), all of them together the 240 MiB.
        assert_eq!(CALLER_BUDGET_BYTES, 16 * 1024 * 1024);
        assert_eq!(
            CALLER_BUDGET_BYTES as u64,
            4 * proxy::MAX_BUFFERED_REQUEST_BYTES
        );
        // Evidence responses: one of the largest per client IP, 8 IPs' worth
        // in all (as many as fill the connection slots).
        assert_eq!(EVIDENCE_RESPONSE_PEER_BYTES, 4 * 1024 * 1024);
        assert_eq!(
            EVIDENCE_RESPONSE_PEER_BYTES,
            vopenshell_protocol::attestd_api::MAX_LINE_BYTES
        );
        assert_eq!(EVIDENCE_RESPONSE_BUDGET_BYTES, 32 * 1024 * 1024);
        // Evidence slots: an IP alone uses both; with others, it waits for
        // or holds at most as many.
        assert_eq!(
            (MAX_CONCURRENT_EVIDENCE, EVIDENCE_REQUESTS_PER_PEER),
            (2, 2)
        );
        assert_eq!(
            EVIDENCE_RESPONSE_BUDGET_BYTES / EVIDENCE_RESPONSE_PEER_BYTES
                * MAX_CONNECTIONS_PER_PEER,
            MAX_CONNECTIONS
        );
    }

    /// The served I/O is vectored, so hyper uses its queue strategy and
    /// holds metered frames (and their budget) until they are written,
    /// instead of copying them into its own buffer and releasing them at
    /// once (design D.7).
    #[tokio::test]
    async fn served_io_is_vectored() {
        use hyper::rt::Write as _;
        let identity = EndpointIdentity::generate().unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(identity.server_config().unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            configure_accepted(&tcp);
            let tls = acceptor.accept(tcp).await.unwrap();
            let io = TokioIo::new(StallIo::new(tls, Duration::from_secs(60)));
            io.is_write_vectored()
        });
        let tcp = TcpStream::connect(addr).await.unwrap();
        let _tls = tokio_rustls::TlsConnector::from(Arc::new(
            crate::integration_tests::tls_client_config(),
        ))
        .connect(
            rustls::pki_types::ServerName::try_from("vopenshell".to_string()).unwrap(),
            tcp,
        )
        .await
        .unwrap();
        assert!(server.await.unwrap(), "the served I/O must be vectored");
    }

    /// The `SO_SNDBUF` an unconnected socket gets for `requested`: what
    /// the kernel grants on this host (it may cap the request at
    /// `net.core.wmem_max`, which a development host need not raise).
    fn reference_sndbuf(requested: usize) -> usize {
        let s = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
        s.set_send_buffer_size(requested).unwrap();
        s.send_buffer_size().unwrap()
    }

    /// Accepted sockets get the module's options: the send buffer the
    /// kernel grants for [`ACCEPTED_SNDBUF_BYTES`] on this host, whatever
    /// its `net.core.wmem_max`, and the exact keepalive and
    /// `TCP_USER_TIMEOUT`.
    #[tokio::test]
    async fn accepted_sockets_get_their_options() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (tcp, _) = listener.accept().await.unwrap();
        configure_accepted(&tcp);
        let s = socket2::SockRef::from(&tcp);
        assert_eq!(
            s.send_buffer_size().unwrap(),
            reference_sndbuf(ACCEPTED_SNDBUF_BYTES)
        );
        assert!(tcp.nodelay().unwrap());
        assert!(s.keepalive().unwrap());
        assert_eq!(s.tcp_keepalive_time().unwrap(), KEEPALIVE_IDLE);
        assert_eq!(s.tcp_keepalive_interval().unwrap(), KEEPALIVE_INTERVAL);
        assert_eq!(s.tcp_user_timeout().unwrap(), Some(TCP_USER_TIMEOUT));
    }

    /// A socket buffer the kernel grants below the request is reported:
    /// Linux reports twice the grant, so anything below twice the request.
    #[test]
    fn capped_socket_buffers_are_reported() {
        const MIB: usize = 1024 * 1024;
        // A stock kernel's cap (212992) for a 1 MiB request.
        assert_eq!(
            capped_buffer("SO_SNDBUF", MIB, 425_984),
            Some(CappedBuffer {
                option: "SO_SNDBUF",
                requested: MIB,
                granted: 212_992
            })
        );
        assert!(capped_buffer("SO_SNDBUF", MIB, 2 * MIB - 1).is_some());
        assert_eq!(capped_buffer("SO_SNDBUF", MIB, 2 * MIB), None);
        // On this host: reported exactly when its caps are below the
        // requests (where /proc/sys is readable).
        let capped = capped_socket_buffers().unwrap();
        for (option, requested, file) in [
            ("SO_SNDBUF", ACCEPTED_SNDBUF_BYTES, "wmem_max"),
            ("SO_RCVBUF", proxy::GATEWAY_RCVBUF_BYTES, "rmem_max"),
        ] {
            let Some(max) = std::fs::read_to_string(format!("/proc/sys/net/core/{file}"))
                .ok()
                .and_then(|v| v.trim().parse::<usize>().ok())
            else {
                continue;
            };
            let found = capped.iter().find(|c| c.option == option);
            if max < requested {
                assert_eq!(found.map(|c| c.granted), Some(max), "{option}");
            } else {
                assert_eq!(found, None, "{option}");
            }
        }
    }
}
