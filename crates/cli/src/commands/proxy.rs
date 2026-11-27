// SPDX-License-Identifier: Apache-2.0

//! `vopenshell proxy`: a local HTTP proxy for programs that call one
//! sandbox's agent and cannot run `vopenshell call` for every request.
//!
//! The program sends plain HTTP to the proxy on a loopback address
//! (`GET http://127.0.0.1:8480/v1/deals?q=tv`); the proxy prefixes the
//! request target with the route given by `--route` (`/agent/dealpulse`),
//! and sends it as `vopenshell call` would: on a connection whose evidence
//! passed the appraisal at stage deployed with the given expectations, and
//! nowhere else. Every request that gets no answer from the agent gets a
//! JSON body naming the reason and an `x-vopenshell-proxy` header that says
//! whether the request can have reached the agent:
//! - `not-sent`: it was not sent (the appraisal did not pass and the body
//!   lists the failed claims, no verified connection could be had, or the
//!   proxy refused the request: 400);
//! - `verified` (any status): the request was sent on a verified
//!   connection; the status is the agent's or, for refusals before the
//!   agent (503 after a FAULT or when the endpoint is busy, 413, 401), the
//!   endpoint's;
//! - `maybe-sent`: the call failed once it was being sent (the connection
//!   broke, the answer was cut or timed out), so the agent may have
//!   received it; a program must not take that as not sent (for example
//!   before repeating a request that changes state).
//!
//! Each connection is verified with a fresh nonce of its own
//! ([`vopenshell_client::verify_endpoint`]). By default it serves one
//! request and is dropped: every request is verified. With
//! `--reverify-after SECS` a connection that passed serves further requests
//! for at most SECS seconds counted from the start of its verification,
//! over the same TLS session or a reconnect pinned to the key its evidence
//! binds. The argument is the one of `call --reuse-verification`: after
//! CLOSED the deployment cannot change, and a reboot changes the key, so
//! the pinned handshake fails. Unlike `call --reuse-verification`, the
//! proxy does not appraise the evidence again when it reuses a connection:
//! it keeps the verdict of that verification for SECS. So within SECS it
//! does not see a FAULT (the endpoint then answers 503 to every call; on a
//! 503 the proxy drops that connection and every idle one) nor changes
//! outside the machine: a raised TCB minimum, or a certificate or
//! collateral that expires. At most `--connections` requests are in
//! flight at once, each on a connection of its own.
//!
//! The proxy refuses to start without `--expect-policy` (or
//! `--expect-policy-hash`), `--expect-image` and `--expect-deploy` unless
//! `--allow-unpinned` is given: without them it would forward to any
//! deployment the owner key signed. It listens only on a loopback address
//! unless `--allow-non-loopback` is given: the hop from the program to the
//! proxy is plain HTTP, and in restricted mode anyone who reaches the proxy
//! calls with its key. It answers 400 to a request whose `Host` (or, in
//! absolute form, URI authority) is not its listen address, `localhost`,
//! `127.0.0.1` or `[::1]` with its port, or an `--allow-host` name: a page
//! in a local browser could otherwise reach it through DNS rebinding and
//! read the answers. It answers 403 to a request that carries `Origin` or
//! a `Sec-Fetch-Site` other than `none`/`same-origin`, which browsers add
//! to requests from web pages (cross-site request forgery), and relays no
//! `Access-Control-*` header. Local limits: at most
//! [`MAX_LOCAL_CONNECTIONS`] connections, a request head within
//! [`HEADER_READ_TIMEOUT`], and a request body only once the request has
//! its turn (`--connections`), within [`BODY_READ_TIMEOUT`].
//!
//! What the proxy forwards: the method, the path and query as received,
//! the body (buffered, at most [`MAX_REQUEST_BYTES`]; the route's
//! `max_request_bytes` applies too) and the end-to-end headers, never
//! `x-vos-*`, hop-by-hop headers or `Host`. The answer is buffered (at
//! most [`MAX_AGENT_RESPONSE_BYTES`]) and returned with the agent's status
//! and end-to-end headers, plus `x-vopenshell-proxy: verified` and
//! `x-vopenshell-appraised-at` (the unix time of the appraisal the
//! connection passed). WebSocket upgrades are not proxied (use
//! `vopenshell session`). Its log on stderr names each request's method,
//! path without the query, status and whether it was verified afresh;
//! never the query or a body.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use http_body_util::{BodyExt as _, Full, Limited};
use hyper::body::Incoming;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::sync::{Mutex, Semaphore};
use vopenshell_client::bytes::Bytes;
use vopenshell_client::call::{
    AgentCall, CallBody, CallTimeout, MAX_AGENT_RESPONSE_BYTES, call_auth, check_target,
    prepare_call, resolve_agent_path, validate_agent_path, validate_call,
};
use vopenshell_client::keys::SigningKey;
use vopenshell_client::{StateDir, VerifiedSession, VerifyOptions};
use vopenshell_protocol::claims::{Claim, ClaimStatus};
use vopenshell_protocol::endpoint_api::{AGENT_PREFIX, VOS_HEADER_PREFIX};
use vopenshell_verifier::Stage;

use crate::commands::call::{AgentKeys, refuse_unverified};
use crate::output::{render_session, render_tree};
use crate::{Ctx, ExpectArgs, TrustArgs, verify_options};

/// Largest request body the proxy reads (held in memory to be hashed
/// before it is sent; the route's `max_request_bytes` applies too).
pub const MAX_REQUEST_BYTES: usize = 64 * 1024 * 1024;
/// Most requests in flight at once (`--connections`).
pub const MAX_CONNECTIONS: usize = 64;
/// Most local connections open at once; more wait to be accepted.
pub const MAX_LOCAL_CONNECTIONS: usize = 256;
/// A request head must arrive within this.
pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
/// A request body must arrive within this once the request has its turn.
pub const BODY_READ_TIMEOUT: Duration = Duration::from_secs(60);
/// How long a request waits for its turn (`--connections`) before 502.
pub const PERMIT_WAIT: Duration = Duration::from_secs(60);
/// The longest `--reverify-after`: the proxy keeps a verdict without
/// appraising again, so the window is bounded.
pub const MAX_REVERIFY_AFTER_SECS: u64 = 3600;

/// Headers the proxy never forwards, either way: hop-by-hop (RFC 9110
/// 7.6.1), framing and `Host`. `x-vos-*` is refused separately.
const HOP_BY_HOP: [&str; 10] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "host",
];

/// Arguments.
#[derive(Debug, Clone, clap::Args)]
pub struct ProxyArgs {
    /// Endpoint: `https://HOST[:PORT]` or `HOST[:PORT]` (default port 443).
    #[arg(long, value_name = "URL")]
    pub endpoint: String,
    /// Expected owner public key (base64 or file). Defaults to the public
    /// key of `--owner-key`; required with `--caller-key`.
    #[arg(long, value_name = "KEY")]
    pub owner_pub: Option<String>,
    /// Owner private key, to sign calls in restricted mode if the
    /// deployment lists the owner key as a caller. Not used in public mode.
    #[arg(long, value_name = "FILE", conflicts_with = "caller_key")]
    pub owner_key: Option<std::path::PathBuf>,
    /// Caller private key (restricted access mode); needs `--owner-pub`.
    /// Anyone who can reach the proxy calls with it.
    #[arg(long, value_name = "FILE", requires = "owner_pub")]
    pub caller_key: Option<std::path::PathBuf>,
    /// Trust inputs.
    #[command(flatten)]
    pub trust: TrustArgs,
    /// Expectations.
    #[command(flatten)]
    pub expect: ExpectArgs,
    /// Local address to listen on (a loopback address unless
    /// `--allow-non-loopback`).
    #[arg(long, value_name = "ADDR:PORT", default_value = "127.0.0.1:8480")]
    pub listen: SocketAddr,
    /// Route prefix `/agent/<sandbox>[--<service>]` put before every
    /// request target: `GET /v1/deals?q=tv` goes to
    /// `/agent/dealpulse/v1/deals?q=tv` with `--route /agent/dealpulse`.
    #[arg(long, value_name = "PREFIX")]
    pub route: String,
    /// Keep a connection that passed for further requests for at most SECS
    /// seconds after its appraisal (0, the default: verify every request;
    /// at most 3600). The verdict is not appraised again in that time.
    #[arg(long, value_name = "SECS", default_value_t = 0)]
    pub reverify_after: u64,
    /// Most requests in flight at once, each on a connection of its own
    /// (1 to 64).
    #[arg(long, value_name = "N", default_value_t = 4)]
    pub connections: usize,
    /// Seconds one call may take once it is sent, the response included:
    /// 1 to 3600 (default 300).
    #[arg(long, value_name = "SECS")]
    pub timeout: Option<CallTimeout>,
    /// Start without `--expect-policy`/`--expect-policy-hash`,
    /// `--expect-image` or `--expect-deploy`: forward to any deployment
    /// the owner key signed.
    #[arg(long)]
    pub allow_unpinned: bool,
    /// Listen on an address that is not loopback. The hop to the proxy is
    /// plain HTTP.
    #[arg(long)]
    pub allow_non_loopback: bool,
    /// Another host name (without port) a request's `Host` may name, for a
    /// program that reaches the proxy by a name of its own (repeatable).
    /// Requests naming any other host get 400 (DNS rebinding).
    #[arg(long = "allow-host", value_name = "NAME", value_parser = parse_host_name)]
    pub allow_hosts: Vec<String>,
}

/// Checks an `--allow-host` name: letters, digits, `-` and `.`.
fn parse_host_name(s: &str) -> anyhow::Result<String> {
    anyhow::ensure!(
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.'),
        "--allow-host takes a host name without port (got {s:?})"
    );
    Ok(s.to_ascii_lowercase())
}

/// Checks `--route`: `/agent/<sandbox>[--<service>]`, no trailing slash,
/// path or query.
pub fn parse_route(route: &str) -> anyhow::Result<String> {
    validate_agent_path(route).map_err(|e| {
        anyhow::anyhow!("--route must be {AGENT_PREFIX}<sandbox>[--<service>]: {e:#}")
    })?;
    let rest = &route[AGENT_PREFIX.len()..];
    anyhow::ensure!(
        !rest.contains('/') && !rest.contains('?'),
        "--route must be {AGENT_PREFIX}<sandbox>[--<service>] without a path or query (got {route:?}); the path comes from each request"
    );
    Ok(route.to_string())
}

/// The agent path for a received request target (origin form, starting
/// with `/`): the route followed by the target.
pub fn target_path(route: &str, path_and_query: &str) -> anyhow::Result<String> {
    anyhow::ensure!(
        path_and_query.starts_with('/'),
        "the request target must be in origin form, starting with / (got {path_and_query:?})"
    );
    let path = format!("{route}{path_and_query}");
    validate_agent_path(&path)?;
    Ok(path)
}

/// True for a header the proxy does not forward: hop-by-hop, framing,
/// `Host`, `x-vos-*`, or named in the message's `Connection` header.
fn dropped_header(name: &str, connection: &[String]) -> bool {
    let lower = name.to_ascii_lowercase();
    HOP_BY_HOP.contains(&lower.as_str())
        || lower == "content-length"
        || lower.starts_with(VOS_HEADER_PREFIX)
        || lower.starts_with("x-vopenshell-")
        || connection.iter().any(|c| c == &lower)
}

/// The header names a `Connection` header lists, lowercased.
fn connection_tokens(headers: &http::HeaderMap) -> Vec<String> {
    headers
        .get_all(http::header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect()
}

/// The end-to-end headers of a request, as `(name, value)` pairs for an
/// [`AgentCall`]; a value that is not visible ASCII is refused.
pub fn forwarded_request_headers(
    headers: &http::HeaderMap,
) -> anyhow::Result<Vec<(String, String)>> {
    let connection = connection_tokens(headers);
    let mut out = Vec::new();
    for (name, value) in headers {
        if dropped_header(name.as_str(), &connection) {
            continue;
        }
        let v = value
            .to_str()
            .map_err(|_| anyhow::anyhow!("header {name} is not visible ASCII"))?;
        out.push((name.as_str().to_string(), v.to_string()));
    }
    Ok(out)
}

/// The failed claims of a tree, depth first, as `id: detail`.
fn failed_claims(claims: &[Claim], out: &mut Vec<String>) {
    for c in claims {
        if matches!(c.status, ClaimStatus::Fail | ClaimStatus::NotChecked) {
            out.push(format!("{}: {}", c.id, c.detail));
        }
        failed_claims(&c.children, out);
    }
}

/// A connection that passed, and when.
struct Held {
    session: VerifiedSession,
    appraised: Instant,
}

/// Why a request got no answer from the agent.
#[derive(Debug)]
enum NotSent {
    /// Not sent: the appraisal did not pass, or the session is not usable.
    Unverified {
        verdict: String,
        claims: Vec<String>,
    },
    /// Not sent: the request itself is refused (host, target, header, body).
    BadRequest(String),
    /// Not sent: a cross-site request from a web page (403).
    Forbidden(String),
    /// Not sent: no verified connection could be had, or the call could
    /// not be prepared.
    Error(String),
    /// The call was being sent, or was sent, when it failed (the
    /// connection broke, the answer was cut or timed out): the agent may
    /// have received the request. Never reported as not sent.
    MaybeSent(String),
}

impl NotSent {
    /// The `x-vopenshell-proxy` value of its answer.
    fn marker(&self) -> &'static str {
        match self {
            NotSent::MaybeSent(_) => "maybe-sent",
            _ => "not-sent",
        }
    }
}

/// The proxy's state.
struct Proxy {
    opts: VerifyOptions,
    state: StateDir,
    key: Option<SigningKey>,
    route: String,
    reverify_after: Duration,
    timeout: CallTimeout,
    permits: Semaphore,
    idle: Mutex<Vec<Held>>,
    /// The `Host` values accepted, lowercase ([`allowed_hosts`]).
    hosts: Vec<String>,
}

impl Proxy {
    /// A connection usable at stage deployed: an idle one still within
    /// `--reverify-after`, else a freshly verified one. The second value
    /// is true if it was verified now.
    async fn session(&self) -> Result<(Held, bool), NotSent> {
        if !self.reverify_after.is_zero() {
            let mut idle = self.idle.lock().await;
            while let Some(h) = idle.pop() {
                if h.appraised.elapsed() < self.reverify_after {
                    return Ok((h, false));
                }
            }
        }
        // Reuse is counted from before the verification, never from after.
        let started = Instant::now();
        let session = vopenshell_client::verify_endpoint(&self.opts, &self.state)
            .await
            .map_err(|e| NotSent::Error(format!("verification failed: {e:#}")))?;
        if let Err(e) = session.require_usable(Stage::Deployed) {
            let mut claims = Vec::new();
            failed_claims(&session.tree.claims, &mut claims);
            if claims.is_empty() {
                claims.push(format!("{e:#}"));
            }
            return Err(NotSent::Unverified {
                verdict: session.tree.verdict.to_string(),
                claims,
            });
        }
        Ok((
            Held {
                session,
                appraised: started,
            },
            true,
        ))
    }

    /// Sends one call on a verified connection; returns the agent's answer
    /// and whether the connection was verified for it.
    async fn forward(
        &self,
        mut call: AgentCall,
    ) -> Result<(vopenshell_client::conn::BufferedResponse, bool, u64), NotSent> {
        let (mut held, fresh) = self.session().await?;
        let session = &mut held.session;
        let appraised_at = session.record.appraised_at_unix;
        let (path, _) = resolve_agent_path(session, &call.path)
            .map_err(|e| NotSent::Error(format!("{e:#}")))?;
        call.path = path;
        check_target(session, &call).map_err(|e| NotSent::BadRequest(format!("{e:#}")))?;
        let tracker = session
            .verified_tracker()
            .map_err(|e| NotSent::Error(format!("{e:#}")))?;
        call_auth(tracker, self.key.as_ref()).map_err(|e| NotSent::Error(format!("{e:#}")))?;
        // Up to here nothing was sent. From the send on, a failure may come
        // after the request reached the agent.
        let prepared = prepare_call(session, &call, self.key.as_ref(), self.timeout)
            .await
            .map_err(|e| NotSent::Error(format!("call not prepared: {e:#}")))?;
        let resp = prepared
            .send(session)
            .await
            .map_err(|e| NotSent::MaybeSent(format!("call failed: {e:#}")))?;
        let resp = resp
            .collect(MAX_AGENT_RESPONSE_BYTES)
            .await
            .map_err(|e| NotSent::MaybeSent(format!("response failed: {e:#}")))?;
        if resp.status == StatusCode::SERVICE_UNAVAILABLE {
            // A closed deployment answers 503 once it has a FAULT: drop this
            // connection and every idle one, so the next request verifies
            // afresh.
            self.idle.lock().await.clear();
            // And the verification `call --reuse-verification` may have
            // saved in the same state directory, as `call` does after a 503.
            if let Err(e) = vopenshell_client::forget_verification(&self.state, &self.opts.endpoint)
            {
                tracing::debug!("saved verification not removed: {e:#}");
            }
        } else if !self.reverify_after.is_zero() {
            self.idle.lock().await.push(held);
        }
        Ok((resp, fresh, appraised_at))
    }

    /// Handles one request from the local program.
    async fn handle(self: Arc<Self>, req: Request<Incoming>) -> Response<Full<Bytes>> {
        let method = req.method().as_str().to_string();
        let path_only = req.uri().path().to_string();
        let outcome = self.handle_inner(req).await;
        match outcome {
            Ok((resp, fresh, appraised_at)) => {
                eprintln!(
                    "proxy: {method} {path_only} -> {} ({})",
                    resp.status.as_u16(),
                    if fresh {
                        "verified"
                    } else {
                        "reused verified connection"
                    }
                );
                let connection = connection_tokens(&resp.headers);
                let mut out = Response::builder().status(resp.status);
                for (name, value) in &resp.headers {
                    if relayed_answer_header(name.as_str(), &connection) {
                        out = out.header(name, value);
                    }
                }
                out.header("x-vopenshell-proxy", "verified")
                    .header("x-vopenshell-appraised-at", appraised_at.to_string())
                    .body(Full::new(resp.body))
                    .unwrap_or_else(|_| {
                        not_sent_response(&NotSent::MaybeSent(
                            "the agent's answer could not be relayed".into(),
                        ))
                    })
            }
            Err(e) => {
                eprintln!(
                    "proxy: {method} {path_only} -> {}: {}",
                    e.marker(),
                    not_sent_text(&e)
                );
                not_sent_response(&e)
            }
        }
    }

    async fn handle_inner(
        &self,
        req: Request<Incoming>,
    ) -> Result<(vopenshell_client::conn::BufferedResponse, bool, u64), NotSent> {
        let host = req
            .headers()
            .get(http::header::HOST)
            .and_then(|h| h.to_str().ok());
        let authority = req.uri().authority().map(|a| a.as_str());
        if !host_allowed(host, authority, &self.hosts) {
            let named = match authority {
                Some(a) => format!("Host {:?} with request authority {a:?}", host.unwrap_or("")),
                None => format!("Host {:?}", host.unwrap_or("")),
            };
            return Err(NotSent::BadRequest(format!(
                "{named} is not this proxy's address (accepted: {}; --allow-host adds one)",
                self.hosts.join(", ")
            )));
        }
        if let Some(why) = cross_site(req.headers()) {
            return Err(NotSent::Forbidden(why));
        }
        if req.headers().contains_key(http::header::UPGRADE) {
            return Err(NotSent::BadRequest(
                "upgrades (WebSocket) are not proxied; use vopenshell session".into(),
            ));
        }
        let pq = req
            .uri()
            .path_and_query()
            .map(|p| p.as_str().to_string())
            .unwrap_or_else(|| "/".to_string());
        let path =
            target_path(&self.route, &pq).map_err(|e| NotSent::BadRequest(format!("{e:#}")))?;
        let headers = forwarded_request_headers(req.headers())
            .map_err(|e| NotSent::BadRequest(format!("{e:#}")))?;
        let method = req.method().as_str().to_ascii_uppercase();
        // A request's turn first, then its body: at most --connections
        // bodies are held at once, and a request waits a bounded time.
        let _permit = tokio::time::timeout(PERMIT_WAIT, self.permits.acquire())
            .await
            .map_err(|_| {
                NotSent::Error(format!(
                    "busy: no free connection within {} s (--connections)",
                    PERMIT_WAIT.as_secs()
                ))
            })?
            .map_err(|e| NotSent::Error(e.to_string()))?;
        let body = tokio::time::timeout(
            BODY_READ_TIMEOUT,
            Limited::new(req.into_body(), MAX_REQUEST_BYTES).collect(),
        )
        .await
        .map_err(|_| {
            NotSent::BadRequest(format!(
                "request body not received within {} s",
                BODY_READ_TIMEOUT.as_secs()
            ))
        })?
        .map_err(|e| NotSent::BadRequest(format!("request body: {e}")))?
        .to_bytes();
        let call = AgentCall {
            method,
            path,
            body: CallBody::Bytes(body),
            headers,
        };
        validate_call(&call).map_err(|e| NotSent::BadRequest(format!("{e:#}")))?;
        self.forward(call).await
    }
}

fn not_sent_text(e: &NotSent) -> String {
    match e {
        NotSent::Unverified { verdict, claims } => {
            format!("verification {verdict}: {}", claims.join("; "))
        }
        NotSent::BadRequest(m)
        | NotSent::Forbidden(m)
        | NotSent::Error(m)
        | NotSent::MaybeSent(m) => m.clone(),
    }
}

/// Why a request comes from a web page of another site, if it does: it
/// carries `Origin` (browsers send it on cross-origin requests and on
/// every non-GET/HEAD request), or `Sec-Fetch-Site` other than `none` or
/// `same-origin`. A program calling the proxy sends neither. The endpoint
/// drops both before the agent, so the agent could not tell; without this
/// check any page open in a local browser could send requests through the
/// proxy (CSRF), in restricted mode signed with its key.
pub fn cross_site(headers: &http::HeaderMap) -> Option<String> {
    if let Some(o) = headers.get(http::header::ORIGIN) {
        return Some(format!(
            "a request with Origin {:?} (a web page) is refused",
            o.to_str().unwrap_or("?")
        ));
    }
    match headers
        .get("sec-fetch-site")
        .map(|v| v.to_str().unwrap_or("?").to_ascii_lowercase())
    {
        Some(v) if v != "none" && v != "same-origin" => Some(format!(
            "a request with Sec-Fetch-Site {v:?} (a web page) is refused"
        )),
        _ => None,
    }
}

/// The `Host` values the proxy accepts on `port`: the listen address,
/// `localhost`, `127.0.0.1` and `[::1]`, and the `--allow-host` names, each
/// with the port (and also without it on port 80). A page in a local
/// browser that reaches the proxy through DNS rebinding sends its own
/// name, which is refused.
pub fn allowed_hosts(listen: SocketAddr, port: u16, extra: &[String]) -> Vec<String> {
    let ip = match listen.ip() {
        std::net::IpAddr::V6(v6) => format!("[{v6}]"),
        v4 => v4.to_string(),
    };
    let mut names = vec![
        ip,
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "[::1]".to_string(),
    ];
    names.extend(extra.iter().map(|h| h.to_ascii_lowercase()));
    let mut out = Vec::new();
    for n in names {
        let mut forms = vec![format!("{n}:{port}")];
        if port == 80 {
            forms.push(n);
        }
        for f in forms {
            if !out.contains(&f) {
                out.push(f);
            }
        }
    }
    out
}

/// True if the request's `Host` (required) and, in absolute form, its
/// URI authority are accepted values.
pub fn host_allowed(host: Option<&str>, authority: Option<&str>, allowed: &[String]) -> bool {
    let ok = |v: &str| allowed.iter().any(|a| a.eq_ignore_ascii_case(v.trim()));
    match host {
        Some(h) => ok(h) && authority.is_none_or(ok),
        None => false,
    }
}

/// The answer to a request the agent did not answer: 400 for a request the
/// proxy refuses, 502 otherwise; `x-vopenshell-proxy: not-sent`, or
/// `maybe-sent` if the failure came once the call was being sent.
fn not_sent_response(e: &NotSent) -> Response<Full<Bytes>> {
    let (status, body) = match e {
        NotSent::Unverified { verdict, claims } => (
            StatusCode::BAD_GATEWAY,
            serde_json::json!({
                "error": "vopenshell_verification_failed",
                "verdict": verdict,
                "claims": claims,
            }),
        ),
        NotSent::BadRequest(m) => (
            StatusCode::BAD_REQUEST,
            serde_json::json!({ "error": "vopenshell_proxy_bad_request", "detail": m }),
        ),
        NotSent::Forbidden(m) => (
            StatusCode::FORBIDDEN,
            serde_json::json!({ "error": "vopenshell_proxy_cross_site", "detail": m }),
        ),
        NotSent::Error(m) => (
            StatusCode::BAD_GATEWAY,
            serde_json::json!({ "error": "vopenshell_proxy_error", "detail": m }),
        ),
        NotSent::MaybeSent(m) => (
            StatusCode::BAD_GATEWAY,
            serde_json::json!({ "error": "vopenshell_proxy_no_answer", "detail": m }),
        ),
    };
    let mut resp = Response::new(Full::new(Bytes::from(body.to_string())));
    *resp.status_mut() = status;
    let h = resp.headers_mut();
    h.insert(
        "content-type",
        http::HeaderValue::from_static("application/json"),
    );
    h.insert(
        "x-vopenshell-proxy",
        http::HeaderValue::from_static(e.marker()),
    );
    resp
}

/// Refuses missing expectations unless `--allow-unpinned`.
fn check_pinned(args: &ProxyArgs) -> anyhow::Result<()> {
    if args.allow_unpinned {
        return Ok(());
    }
    let mut missing = Vec::new();
    if !args.expect.has_policy_expectation() {
        missing.push("--expect-policy (or --expect-policy-hash)");
    }
    if args.expect.expect_image.is_none() {
        missing.push("--expect-image");
    }
    if args.expect.expect_deploy.is_none() {
        missing.push("--expect-deploy");
    }
    anyhow::ensure!(
        missing.is_empty(),
        "the proxy needs {}: without them it forwards to any deployment the owner key signed (--allow-unpinned to start anyway)",
        missing.join(", ")
    );
    Ok(())
}

/// Whether a header of the agent's answer is relayed to the local caller:
/// not hop-by-hop, and no CORS grant (`Access-Control-*`), so that no
/// browser page may read an answer through the proxy.
fn relayed_answer_header(name: &str, connection: &[String]) -> bool {
    !name.to_ascii_lowercase().starts_with("access-control-") && !dropped_header(name, connection)
}

/// `--reverify-after` is bounded: a kept verdict is not appraised again.
fn check_reverify_after(secs: u64) -> anyhow::Result<()> {
    anyhow::ensure!(
        secs <= MAX_REVERIFY_AFTER_SECS,
        "--reverify-after must be at most {MAX_REVERIFY_AFTER_SECS} seconds (got {secs}): a kept verdict is not appraised again"
    );
    Ok(())
}

/// Verifies once (the summary goes to stderr), then serves until killed.
pub async fn run(args: ProxyArgs, ctx: &Ctx) -> anyhow::Result<ExitCode> {
    let route = parse_route(&args.route)?;
    check_pinned(&args)?;
    check_reverify_after(args.reverify_after)?;
    anyhow::ensure!(
        (1..=MAX_CONNECTIONS).contains(&args.connections),
        "--connections must be 1 to {MAX_CONNECTIONS} (got {})",
        args.connections
    );
    anyhow::ensure!(
        args.listen.ip().is_loopback() || args.allow_non_loopback,
        "--listen {} is not a loopback address: the hop to the proxy is plain HTTP (--allow-non-loopback to listen anyway)",
        args.listen
    );
    let keys = AgentKeys::load(
        args.owner_pub.as_deref(),
        args.owner_key.as_deref(),
        args.caller_key.as_deref(),
    )?;
    keys.check_access(&args.expect)?;
    let state = ctx.state()?;
    let mut opts = verify_options(
        &args.endpoint,
        keys.owner,
        &args.trust,
        &args.expect,
        Stage::Deployed,
    )?;
    opts.policy.caller_pubkey = keys.key.as_ref().map(|k| k.verifying_key().to_bytes());

    // A first verification, shown in full, so a wrong input is seen at
    // start rather than as 502s.
    let started = Instant::now();
    let first = vopenshell_client::verify_endpoint(&opts, &state).await?;
    if let Some(code) = refuse_unverified(&first, &args.expect, "proxy", ctx)? {
        return Ok(code);
    }
    first.require_usable(Stage::Deployed)?;
    let probe = AgentCall {
        method: "GET".into(),
        path: format!("{route}/"),
        body: CallBody::Bytes(Bytes::new()),
        headers: Vec::new(),
    };
    check_target(&first, &probe)?;
    eprint!("{}", render_tree(&first.tree, Some("deployed"), &ctx.style));
    eprint!("{}", render_session(&first, &ctx.style));

    let listener = tokio::net::TcpListener::bind(args.listen)
        .await
        .map_err(|e| anyhow::anyhow!("listen on {}: {e}", args.listen))?;
    let local = listener.local_addr()?;
    let proxy = Arc::new(Proxy {
        opts,
        state,
        key: keys.key,
        route: route.clone(),
        reverify_after: Duration::from_secs(args.reverify_after),
        timeout: args.timeout.unwrap_or_default(),
        permits: Semaphore::new(args.connections),
        idle: Mutex::new(Vec::new()),
        hosts: allowed_hosts(args.listen, local.port(), &args.allow_hosts),
    });
    if !proxy.reverify_after.is_zero() {
        proxy.idle.lock().await.push(Held {
            session: first,
            appraised: started,
        });
    }

    eprintln!(
        "proxy: listening on http://{local} -> {}{route}/ ({})",
        args.endpoint,
        if args.reverify_after == 0 {
            "every request verified".to_string()
        } else {
            format!(
                "verified connections reused for at most {} s",
                args.reverify_after
            )
        }
    );
    let local_slots = Arc::new(Semaphore::new(MAX_LOCAL_CONNECTIONS));
    loop {
        let slot = local_slots.clone().acquire_owned().await?;
        let (stream, _) = listener.accept().await?;
        let proxy = proxy.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let service = hyper::service::service_fn(move |req| {
                let proxy = proxy.clone();
                async move { Ok::<_, Infallible>(proxy.handle(req).await) }
            });
            if let Err(e) = hyper::server::conn::http1::Builder::new()
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(HEADER_READ_TIMEOUT)
                .serve_connection(TokioIo::new(stream), service)
                .await
            {
                tracing::debug!("proxy connection: {e}");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_and_targets() {
        assert_eq!(parse_route("/agent/dealpulse").unwrap(), "/agent/dealpulse");
        assert_eq!(parse_route("/agent/demo--api").unwrap(), "/agent/demo--api");
        for bad in [
            "/agent/dealpulse/",
            "/agent/dealpulse/v1",
            "/agent/dealpulse?x=1",
            "/agent",
            "/v1/deals",
            "dealpulse",
        ] {
            assert!(parse_route(bad).is_err(), "{bad}");
        }
        let r = "/agent/dealpulse";
        assert_eq!(
            target_path(r, "/v1/deals?category=tv").unwrap(),
            "/agent/dealpulse/v1/deals?category=tv"
        );
        assert_eq!(target_path(r, "/").unwrap(), "/agent/dealpulse/");
        // A target that is not a path. (A request in absolute form,
        // `GET http://127.0.0.1:8480/v1/deals`, reaches target_path as its
        // path and query only; its authority is checked like Host,
        // host_allowed.)
        for bad in ["v1/deals", "http://x/v1", "*", ""] {
            assert!(target_path(r, bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn headers_are_filtered() {
        let mut h = http::HeaderMap::new();
        h.insert("accept", "application/json".parse().unwrap());
        h.insert("host", "127.0.0.1:8480".parse().unwrap());
        h.insert("connection", "keep-alive, x-drop-me".parse().unwrap());
        h.insert("x-drop-me", "1".parse().unwrap());
        h.insert("keep-alive", "timeout=5".parse().unwrap());
        h.insert("content-length", "0".parse().unwrap());
        h.insert("transfer-encoding", "chunked".parse().unwrap());
        h.insert("x-vos-key", "forged".parse().unwrap());
        h.insert("x-vopenshell-proxy", "forged".parse().unwrap());
        h.insert("proxy-authorization", "secret".parse().unwrap());
        let out = forwarded_request_headers(&h).unwrap();
        assert_eq!(
            out,
            vec![("accept".to_string(), "application/json".to_string())]
        );
        // What is forwarded passes the call's own header check.
        let call = AgentCall {
            method: "GET".into(),
            path: "/agent/dealpulse/v1/deals".into(),
            body: CallBody::Bytes(Bytes::new()),
            headers: out,
        };
        validate_call(&call).unwrap();
    }

    #[test]
    fn answer_headers_carry_no_cors_grant() {
        let connection = vec!["x-drop-me".to_string()];
        for name in [
            "access-control-allow-origin",
            "Access-Control-Allow-Credentials",
            "access-control-expose-headers",
            "transfer-encoding",
            "x-drop-me",
        ] {
            assert!(!relayed_answer_header(name, &connection), "{name}");
        }
        for name in ["content-type", "cache-control", "vary", "x-request-id"] {
            assert!(relayed_answer_header(name, &connection), "{name}");
        }
    }

    #[test]
    fn reverify_after_is_bounded() {
        for ok in [0, 1, 300, MAX_REVERIFY_AFTER_SECS] {
            check_reverify_after(ok).unwrap();
        }
        for bad in [MAX_REVERIFY_AFTER_SECS + 1, 86_400, u64::MAX] {
            assert!(check_reverify_after(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn hosts() {
        let listen: SocketAddr = "127.0.0.1:8480".parse().unwrap();
        let allowed = allowed_hosts(listen, 8480, &["muse-proxy".to_string()]);
        for ok in [
            "127.0.0.1:8480",
            "localhost:8480",
            "LOCALHOST:8480",
            "[::1]:8480",
            "muse-proxy:8480",
        ] {
            assert!(host_allowed(Some(ok), None, &allowed), "{ok}");
        }
        // DNS rebinding: the attacker's name, with the right port; another
        // port; no Host; an absolute-form authority that differs.
        for bad in [
            "evil.example:8480",
            "localhost:9000",
            "localhost",
            "127.0.0.1",
        ] {
            assert!(!host_allowed(Some(bad), None, &allowed), "{bad}");
        }
        assert!(!host_allowed(None, None, &allowed));
        assert!(!host_allowed(
            Some("localhost:8480"),
            Some("evil.example:8480"),
            &allowed
        ));
        assert!(host_allowed(
            Some("localhost:8480"),
            Some("127.0.0.1:8480"),
            &allowed
        ));
        // Port 80 also takes the bare names; an IPv6 listen address is
        // bracketed.
        let v6: SocketAddr = "[::1]:80".parse().unwrap();
        let a = allowed_hosts(v6, 80, &[]);
        assert!(host_allowed(Some("localhost"), None, &a));
        assert!(host_allowed(Some("[::1]"), None, &a));
        assert!(host_allowed(Some("[::1]:80"), None, &a));
        assert!(parse_host_name("muse.internal").is_ok());
        for bad in ["", "x:80", "a b", "evil/x"] {
            assert!(parse_host_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn cross_site_requests() {
        let mut h = http::HeaderMap::new();
        assert!(cross_site(&h).is_none());
        h.insert("sec-fetch-site", "none".parse().unwrap());
        assert!(cross_site(&h).is_none());
        h.insert("sec-fetch-site", "same-origin".parse().unwrap());
        assert!(cross_site(&h).is_none());
        h.insert("sec-fetch-site", "cross-site".parse().unwrap());
        assert!(cross_site(&h).is_some());
        let mut h = http::HeaderMap::new();
        h.insert("origin", "https://evil.example".parse().unwrap());
        assert!(cross_site(&h).is_some());
        assert_eq!(
            not_sent_response(&NotSent::Forbidden("x".into())).status(),
            StatusCode::FORBIDDEN
        );
    }

    #[test]
    fn not_sent_answers() {
        let r = not_sent_response(&NotSent::Unverified {
            verdict: "FAIL".into(),
            claims: vec!["deploy.image: mismatch".into()],
        });
        assert_eq!(r.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(r.headers()["x-vopenshell-proxy"], "not-sent");
        assert_eq!(
            not_sent_response(&NotSent::BadRequest("x".into())).status(),
            StatusCode::BAD_REQUEST
        );
        // A failure once the call was being sent is never "not sent".
        let r = not_sent_response(&NotSent::MaybeSent("cut".into()));
        assert_eq!(r.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(r.headers()["x-vopenshell-proxy"], "maybe-sent");
        assert_eq!(
            not_sent_response(&NotSent::Error("x".into())).headers()["x-vopenshell-proxy"],
            "not-sent"
        );
        let mut out = Vec::new();
        failed_claims(
            &[Claim::pass("a", "A", "ok").with_children(vec![Claim::fail("a.b", "B", "bad")])],
            &mut out,
        );
        assert_eq!(out, vec!["a.b: bad".to_string()]);
    }
}
