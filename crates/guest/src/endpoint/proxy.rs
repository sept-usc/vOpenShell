// SPDX-License-Identifier: Apache-2.0

//! `/agent/<sandbox>[--<service>]/...` proxy to the gateway service route
//! (design D.6 and D.7).
//!
//! Upstream routes HTTP by Host `<workspace>--<sandbox>[--<service>].<base_domain>`
//! (`openshell-server/src/service_routing.rs`, default base domain
//! `openshell.localhost`, workspace `default`) and accepts plaintext only
//! when the listener and the peer are both loopback. The proxy therefore
//! opens one connection per call to `http://127.0.0.1:17670` with the Host
//! of the route ([`service_host`]) and the forwarded target with the
//! `/agent/<sandbox>[--<service>]` prefix removed.
//!
//! Header hygiene toward the gateway ([`request_headers`]): hop-by-hop
//! headers (including those named in `Connection`), every header whose
//! name contains `_` (CGI, WSGI and Rack fold `_` and `-` into one
//! variable, so `x_vos_caller` would reach such an agent as the
//! endpoint's `x-vos-caller`; nginx and Apache drop these names too),
//! every `x-vos-*`, `openshell-*` and `x-openshell-*` header,
//! client-supplied forwarding headers (`Forwarded`, `X-Forwarded-*`,
//! `X-Real-IP`), the browser context (`Origin`, `Referer`, `Sec-Fetch-*`,
//! which upstream checks against the rewritten Host), `Expect`,
//! `Sec-WebSocket-Extensions` (no compression side channel), `Host` and
//! `Content-Length` are dropped (the names `Connection` lists are read
//! into a set once, and a request whose `Connection` has more than
//! [`MAX_CONNECTION_TOKENS`] elements is refused before it gets here). The
//! proxy adds `X-Forwarded-For` (the real peer address) and
//! `X-Forwarded-Proto: https`, and in restricted mode
//! `x-vos-caller` (the verified key) and, for a call, `x-vos-body-sha256`
//! (the signed body hash, which the endpoint verified or enforces while
//! streaming). A call never carries `Upgrade` or `Connection`; a WebSocket
//! upgrade carries exactly `Upgrade: websocket` and `Connection: upgrade`,
//! written here, and the client's validated `Sec-WebSocket-Key`,
//! `Sec-WebSocket-Version` and `Sec-WebSocket-Protocol`.
//!
//! Toward the client ([`response_headers`]): the same hop-by-hop,
//! underscore, private and forwarding headers are dropped, and so is
//! `Content-Length`: a response body is streamed with chunked framing, so
//! a truncated one is visible as such.
//!
//! The gateway connection belongs to a [`GatewayGuard`]: when the call
//! does not end normally (the client went away, a limit, a FAULT), the
//! connection is reset (`SO_LINGER` 0), so upstream drops the relay at
//! once instead of half-closing toward the agent. A request body that
//! failed its checks sets the same [`ResetFlag`] itself
//! (`super::stream::ForwardBody`): its error ends the connection before
//! the guard is dropped.
//!
//! The proxy only reaches the gateway's service route on loopback, and the
//! endpoint has no Docker access.

use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::{Context as _, anyhow};
use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http_body_util::combinators::UnsyncBoxBody;
use hyper::body::Incoming;
use hyper::{Method, Request, Response};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use vopenshell_protocol::Digest32;
use vopenshell_protocol::call::{CallKind, format_body_sha256};
use vopenshell_protocol::endpoint_api::{
    HDR_BODY_SHA256, HDR_CALLER, VOS_HEADER_PREFIX, service_host,
};

use super::limits::BoxError;

/// A signed request body of at most this many bytes is read whole and its
/// hash checked before anything is forwarded (the agent never sees
/// unverified bytes); a larger one is streamed with its last frame held
/// back until the hash matches (design D.5).
pub const MAX_BUFFERED_REQUEST_BYTES: u64 = 4 * 1024 * 1024;
/// Time allowed to connect to the gateway.
pub const GATEWAY_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// `SO_RCVBUF` of the connection to the gateway, which bounds the kernel
/// memory a stream the client does not read can hold. Linux caps the
/// request at `net.core.rmem_max` (the appliance raises it to this value)
/// and allows twice what it grants.
pub const GATEWAY_RCVBUF_BYTES: usize = 512 * 1024;
/// hyper's read buffer on the connection to the gateway (its default is
/// about 400 KiB). It bounds the frames of an agent's response, so what a
/// stream holds of a frame it has not passed on yet
/// (`super::stream::StreamBody`): this, or twice this once hyper grew the
/// buffer's allocation. An agent's response head must fit in it.
pub const GATEWAY_READ_BUFFER_BYTES: usize = 64 * 1024;

/// The body type sent to the gateway.
pub type GatewayBody = UnsyncBoxBody<Bytes, BoxError>;

const HOP_BY_HOP: [&str; 9] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// The WebSocket handshake headers the proxy forwards for an upgrade.
const WEBSOCKET_FORWARDED: [&str; 3] = [
    "sec-websocket-key",
    "sec-websocket-version",
    "sec-websocket-protocol",
];

fn is_private_header(name: &str) -> bool {
    name.starts_with(VOS_HEADER_PREFIX)
        || name.starts_with("openshell-")
        || name.starts_with("x-openshell-")
}

fn is_forwarding_header(name: &str) -> bool {
    name == "forwarded" || name.starts_with("x-forwarded-") || name == "x-real-ip"
}

/// Request headers that describe a browser context or ask for behavior
/// the endpoint decides itself.
fn is_context_header(name: &str) -> bool {
    matches!(
        name,
        "origin" | "referer" | "expect" | "sec-websocket-extensions"
    ) || name.starts_with("sec-fetch-")
}

/// True for a name with `_`, which gateways and agents that fold `_` and
/// `-` together would read as another (possibly private) header.
fn is_underscore_header(name: &str) -> bool {
    name.contains('_')
}

/// The most list elements the `Connection` header of a request to an agent
/// may have, all its lines together and empty elements included; a
/// request with more is refused with 400 before anything else is done with
/// it (`super::agent::classify`). Clients send one or two (`keep-alive`,
/// `upgrade`); the bound keeps the work spent on what the header names
/// small.
pub const MAX_CONNECTION_TOKENS: usize = 32;

/// True if the `Connection` lines of `headers` together have at most `max`
/// comma-separated elements (empty ones count). Stops at the first element
/// over `max`.
pub fn connection_within(headers: &HeaderMap, max: usize) -> bool {
    let mut n = 0usize;
    for v in headers.get_all(header::CONNECTION) {
        n += 1;
        if n > max {
            return false;
        }
        for &b in v.as_bytes() {
            if b == b',' {
                n += 1;
                if n > max {
                    return false;
                }
            }
        }
    }
    true
}

/// The header names the `Connection` lines of `headers` list, each once
/// (empty elements, and elements that are no header name and so name no
/// header, are skipped). One pass over the values: the cost is linear in
/// the header's length, whatever the number of other headers.
fn connection_names(headers: &HeaderMap) -> HashSet<HeaderName> {
    let mut named = HashSet::new();
    for v in headers.get_all(header::CONNECTION) {
        let Ok(s) = v.to_str() else {
            continue;
        };
        for t in s.split(',').map(str::trim).filter(|t| !t.is_empty()) {
            // Lowercased, like every name in a `HeaderMap`.
            if let Ok(name) = HeaderName::from_bytes(t.as_bytes()) {
                named.insert(name);
            }
        }
    }
    named
}

fn copy_without(headers: &HeaderMap, drop: impl Fn(&str) -> bool) -> HeaderMap {
    let named = connection_names(headers);
    let mut out = HeaderMap::new();
    for (name, value) in headers {
        let n = name.as_str();
        if HOP_BY_HOP.contains(&n)
            || named.contains(name)
            || is_underscore_header(n)
            || is_private_header(n)
            || is_forwarding_header(n)
            || n == "host"
            || n == "content-length"
            || drop(n)
        {
            continue;
        }
        out.append(name.clone(), value.clone());
    }
    out
}

/// Copies client request headers without hop-by-hop headers (including
/// those named in `Connection`), names with `_`, private, forwarding and
/// browser-context headers, `Expect`, `Sec-WebSocket-Extensions`, `Host`
/// and `Content-Length` (the forwarded body is re-framed).
pub fn strip_headers(headers: &HeaderMap) -> HeaderMap {
    copy_without(headers, is_context_header)
}

/// Copies an agent's response headers without hop-by-hop, underscore,
/// private and forwarding headers and without `Content-Length` (never
/// passed through: the endpoint frames the streamed body itself).
pub fn response_headers(headers: &HeaderMap) -> HeaderMap {
    copy_without(headers, |_| false)
}

/// Why a proxied call failed.
#[derive(Debug)]
pub enum ProxyError {
    /// The gateway or the agent failed.
    Upstream(anyhow::Error),
    /// No answer before the call's deadline.
    Timeout,
    /// The call was cancelled (a FAULT, or the request body failed).
    Cancelled,
}

impl From<anyhow::Error> for ProxyError {
    fn from(e: anyhow::Error) -> Self {
        ProxyError::Upstream(e)
    }
}

/// Set when a gateway connection must be reset, not closed, once it is
/// dropped: the call was aborted ([`GatewayGuard`]), or its request body
/// failed its checks (`super::stream::ForwardBody`).
#[derive(Debug, Clone, Default)]
pub struct ResetFlag(Arc<AtomicBool>);

impl ResetFlag {
    /// Reset the connection when it is dropped.
    pub fn set(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    /// True once [`ResetFlag::set`] was called (and not cleared since).
    pub fn is_set(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }

    /// Close the connection normally after all: the agent's side ended a
    /// relay that set the flag in advance (`super::relay`).
    pub fn clear(&self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// The endpoint's TCP connection to the gateway. When it is dropped with
/// its [`ResetFlag`] set, it is reset instead of closed.
#[derive(Debug)]
pub struct GatewayIo {
    tcp: TcpStream,
    rst: ResetFlag,
}

impl GatewayIo {
    /// Wraps `tcp`, which resets on drop once `rst` is set.
    pub fn new(tcp: TcpStream, rst: ResetFlag) -> Self {
        Self { tcp, rst }
    }
}

impl Drop for GatewayIo {
    fn drop(&mut self) {
        if self.rst.is_set() {
            let _ = self.tcp.set_zero_linger();
        }
    }
}

impl AsyncRead for GatewayIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().tcp).poll_read(cx, buf)
    }
}

impl AsyncWrite for GatewayIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().tcp).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().tcp).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.tcp.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().tcp).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().tcp).poll_shutdown(cx)
    }
}

/// Owns the task driving a gateway connection. Dropped before
/// [`GatewayGuard::complete`], it resets the connection: the call ended
/// abnormally. In any case the task is aborted, so the connection never
/// outlives its call.
#[derive(Debug)]
pub struct GatewayGuard {
    task: Option<JoinHandle<()>>,
    rst: ResetFlag,
    done: bool,
}

impl GatewayGuard {
    /// Guards `task`, whose connection resets when `rst` is set.
    pub fn new(task: JoinHandle<()>, rst: ResetFlag) -> Self {
        Self {
            task: Some(task),
            rst,
            done: false,
        }
    }

    /// The call ended normally: close the connection without a reset.
    pub fn complete(&mut self) {
        self.done = true;
    }

    /// The reset flag, for a relay that takes the connection over after
    /// an upgrade.
    pub fn reset_flag(&self) -> ResetFlag {
        self.rst.clone()
    }
}

impl Drop for GatewayGuard {
    fn drop(&mut self) {
        if !self.done {
            self.rst.set();
        }
        if let Some(t) = self.task.take() {
            t.abort();
        }
    }
}

/// One request to forward.
#[derive(Debug)]
pub struct Forward<'a> {
    /// Gateway service-route address.
    pub gateway: SocketAddr,
    /// Sandbox name (Host routing), from the request path.
    pub sandbox: &'a str,
    /// Route name (`""`: the default route).
    pub service: &'a str,
    /// A call or a WebSocket upgrade.
    pub kind: CallKind,
    /// Method.
    pub method: &'a Method,
    /// The forwarded origin-form target (the route prefix removed).
    pub target: &'a str,
    /// Client headers.
    pub headers: &'a HeaderMap,
    /// The client's address.
    pub peer: IpAddr,
    /// The verified caller key (base64), added as `x-vos-caller`; `None`
    /// in public mode.
    pub caller: Option<&'a str>,
    /// The signed body hash, added as `x-vos-body-sha256` to a call;
    /// `None` in public mode.
    pub body_sha256: Option<Digest32>,
}

/// The headers sent to the gateway (module docs).
pub fn request_headers(f: &Forward<'_>) -> anyhow::Result<HeaderMap> {
    // `super::agent::classify` refused such a request already.
    anyhow::ensure!(
        connection_within(f.headers, MAX_CONNECTION_TOKENS),
        "the Connection header has more than {MAX_CONNECTION_TOKENS} elements"
    );
    let mut h = strip_headers(f.headers);
    if f.kind == CallKind::Websocket {
        for name in WEBSOCKET_FORWARDED {
            h.remove(name);
            for v in f.headers.get_all(name) {
                h.append(HeaderName::from_static(name), v.clone());
            }
        }
        h.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        h.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    }
    h.insert(
        header::HOST,
        HeaderValue::from_str(&service_host(f.sandbox, f.service)).context("Host")?,
    );
    h.insert(
        HeaderName::from_static("x-forwarded-for"),
        HeaderValue::from_str(&f.peer.to_string()).context("X-Forwarded-For")?,
    );
    h.insert(
        HeaderName::from_static("x-forwarded-proto"),
        HeaderValue::from_static("https"),
    );
    if let Some(caller) = f.caller {
        h.insert(
            HeaderName::from_static(HDR_CALLER),
            HeaderValue::from_str(caller).context("x-vos-caller")?,
        );
    }
    if let (CallKind::Request, Some(d)) = (f.kind, &f.body_sha256) {
        h.insert(
            HeaderName::from_static(HDR_BODY_SHA256),
            HeaderValue::from_str(&format_body_sha256(d)).context("x-vos-body-sha256")?,
        );
    }
    Ok(h)
}

/// Connects to the gateway, sends `f` with `body` and waits for the
/// response head until `deadline` or `cancel`. The guard owns the
/// connection; drop it to reset the connection, or call
/// [`GatewayGuard::complete`] once the response ended normally. `rst` is
/// the connection's reset flag, shared with a body that may fail.
pub async fn open(
    f: &Forward<'_>,
    body: GatewayBody,
    rst: ResetFlag,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<(Response<Incoming>, GatewayGuard), ProxyError> {
    if !f.target.starts_with('/') {
        return Err(anyhow!("the forwarded target is not origin-form").into());
    }
    let headers = request_headers(f)?;
    let connect = tokio::time::timeout(GATEWAY_CONNECT_TIMEOUT, TcpStream::connect(f.gateway));
    let tcp = tokio::select! {
        r = connect => r
            .map_err(|_| anyhow!("connecting to the gateway timed out"))?
            .context("connect to the gateway")?,
        () = cancel.cancelled() => return Err(ProxyError::Cancelled),
    };
    tcp.set_nodelay(true).context("TCP_NODELAY")?;
    socket2::SockRef::from(&tcp)
        .set_recv_buffer_size(GATEWAY_RCVBUF_BYTES)
        .context("SO_RCVBUF")?;
    let io = TokioIo::new(GatewayIo::new(tcp, rst.clone()));
    let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
        .max_buf_size(GATEWAY_READ_BUFFER_BYTES)
        .handshake::<_, GatewayBody>(io)
        .await
        .context("gateway handshake")?;
    let task = match f.kind {
        CallKind::Websocket => tokio::spawn(async move {
            let _ = conn.with_upgrades().await;
        }),
        CallKind::Request => tokio::spawn(async move {
            let _ = conn.await;
        }),
    };
    let guard = GatewayGuard::new(task, rst);
    let mut req = Request::builder()
        .method(f.method.clone())
        .uri(f.target)
        .body(body)
        .context("build the request")?;
    *req.headers_mut() = headers;
    let resp = tokio::select! {
        r = sender.send_request(req) => r.map_err(|e| anyhow!("gateway request: {e}"))?,
        () = tokio::time::sleep_until(deadline) => return Err(ProxyError::Timeout),
        () = cancel.cancelled() => return Err(ProxyError::Cancelled),
    };
    Ok((resp, guard))
}

/// True if `name` must never reach the client in a response, whatever
/// `Connection` names (tests: the proxy strips response headers with
/// [`response_headers`], which removes these and more).
#[cfg(test)]
pub fn is_stripped_response_header(name: &HeaderName) -> bool {
    let n = name.as_str();
    HOP_BY_HOP.contains(&n)
        || is_underscore_header(n)
        || is_private_header(n)
        || is_forwarding_header(n)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use http_body_util::{BodyExt as _, Full};
    use hyper::body::Frame;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn header_stripping() {
        let mut h = HeaderMap::new();
        h.insert(
            "connection",
            HeaderValue::from_static("keep-alive, x-custom-hop"),
        );
        h.insert("x-custom-hop", HeaderValue::from_static("1"));
        h.insert("keep-alive", HeaderValue::from_static("timeout=5"));
        h.insert("transfer-encoding", HeaderValue::from_static("chunked"));
        h.insert("upgrade", HeaderValue::from_static("websocket"));
        h.insert("x-vos-sig", HeaderValue::from_static("s"));
        h.insert("x-vos-ts", HeaderValue::from_static("1"));
        h.insert("x-vos-key", HeaderValue::from_static("k"));
        h.insert("x-vos-caller", HeaderValue::from_static("forged"));
        h.insert("x-vos-body-sha256", HeaderValue::from_static("forged"));
        h.insert("openshell-sandbox", HeaderValue::from_static("x"));
        h.insert(
            "x-openshell-auth-source",
            HeaderValue::from_static("sandbox"),
        );
        h.insert("host", HeaderValue::from_static("evil"));
        h.insert("content-length", HeaderValue::from_static("3"));
        h.insert("content-type", HeaderValue::from_static("application/json"));
        h.insert("forwarded", HeaderValue::from_static("for=203.0.113.9"));
        h.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.9"));
        h.insert("x-forwarded-host", HeaderValue::from_static("evil"));
        h.insert("x-real-ip", HeaderValue::from_static("203.0.113.9"));
        h.insert("origin", HeaderValue::from_static("https://evil"));
        h.insert("referer", HeaderValue::from_static("https://evil/"));
        h.insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
        h.insert("sec-fetch-mode", HeaderValue::from_static("cors"));
        h.insert("expect", HeaderValue::from_static("100-continue"));
        h.insert(
            "sec-websocket-extensions",
            HeaderValue::from_static("permessage-deflate"),
        );
        // Spellings with `_` that CGI-style agents would read as the
        // headers the endpoint asserts (or as any other header).
        for name in [
            "x_vos_caller",
            "x-vos_caller",
            "x_vos_body_sha256",
            "x_forwarded_for",
            "x_real_ip",
            "openshell_sandbox",
            "x_openshell_auth_source",
            "content_type",
            "x_custom",
        ] {
            h.insert(
                HeaderName::from_static(name),
                HeaderValue::from_static("forged"),
            );
        }
        h.append("x-keep", HeaderValue::from_static("a"));
        h.append("x-keep", HeaderValue::from_static("b"));
        let out = strip_headers(&h);
        let names: Vec<&str> = out.keys().map(HeaderName::as_str).collect();
        assert_eq!(names, vec!["content-type", "x-keep"]);
        assert_eq!(out.get_all("x-keep").iter().count(), 2);
        // Responses keep the browser-context names (they are not request
        // headers there) but never Content-Length.
        let out = response_headers(&h);
        assert!(out.get("content-length").is_none());
        assert!(out.get("x-vos-caller").is_none());
        assert!(out.get("upgrade").is_none());
        assert!(out.keys().all(|n| !n.as_str().contains('_')));
        assert!(is_stripped_response_header(&HeaderName::from_static(
            "x_vos_caller"
        )));
        assert!(is_stripped_response_header(&HeaderName::from_static(
            "x-vos-anything"
        )));
        assert!(!is_stripped_response_header(&HeaderName::from_static(
            "content-type"
        )));
    }

    /// Audit A44: the names `Connection` lists are read into a set once
    /// (any case, any spacing, duplicates and empty elements, over several
    /// lines) and stripped both ways; a request whose `Connection` has more
    /// than [`MAX_CONNECTION_TOKENS`] elements is never forwarded.
    #[test]
    fn connection_names_are_a_set() {
        let mut h = HeaderMap::new();
        h.append(
            "connection",
            HeaderValue::from_static(" X-One ,, x-one,\tx-TWO ,not a name,"),
        );
        h.append("connection", HeaderValue::from_static("x-three"));
        for name in ["x-one", "x-two", "x-three", "x-four"] {
            h.insert(name, HeaderValue::from_static("v"));
        }
        let named = connection_names(&h);
        let mut listed: Vec<&str> = named.iter().map(HeaderName::as_str).collect();
        listed.sort_unstable();
        assert_eq!(listed, ["x-one", "x-three", "x-two"]);
        for out in [strip_headers(&h), response_headers(&h)] {
            let names: Vec<&str> = out.keys().map(HeaderName::as_str).collect();
            assert_eq!(names, ["x-four"]);
        }
        // A long header of empty elements names nothing (an agent's
        // response may carry one; it is stripped in one pass).
        let mut h = HeaderMap::new();
        h.insert(
            "connection",
            HeaderValue::from_str(&",".repeat(1 << 20)).unwrap(),
        );
        for i in 0..98 {
            h.insert(
                HeaderName::from_bytes(format!("x-h{i}").as_bytes()).unwrap(),
                HeaderValue::from_static("v"),
            );
        }
        assert!(connection_names(&h).is_empty());
        assert_eq!(response_headers(&h).len(), 98);
        // Counting stops at the bound.
        let mut h = HeaderMap::new();
        h.insert(
            "connection",
            HeaderValue::from_str(&",".repeat(MAX_CONNECTION_TOKENS - 1)).unwrap(),
        );
        assert!(connection_within(&h, MAX_CONNECTION_TOKENS));
        h.append("connection", HeaderValue::from_static("x"));
        assert!(!connection_within(&h, MAX_CONNECTION_TOKENS));
        assert!(connection_within(&HeaderMap::new(), 0));
        // The proxy refuses such a request too (fail closed, should a
        // request ever reach it without `classify`).
        let target =
            vopenshell_protocol::endpoint_api::parse_agent_target("/agent/demo/x").unwrap();
        let method = Method::GET;
        let f = forward("127.0.0.1:1".parse().unwrap(), &method, &target, &h, None);
        let e = request_headers(&f).unwrap_err().to_string();
        assert!(e.contains("Connection"), "{e}");
    }

    #[test]
    fn upgrade_headers_are_written_by_the_endpoint() {
        let mut h = HeaderMap::new();
        h.insert("upgrade", HeaderValue::from_static("WebSocket, h2c"));
        h.insert(
            "connection",
            HeaderValue::from_static("Upgrade, sec-websocket-key, x-forwarded-for"),
        );
        h.insert(
            "sec-websocket-key",
            HeaderValue::from_static("dGhlIHNhbXBsZSBub25jZQ=="),
        );
        h.insert("sec-websocket-version", HeaderValue::from_static("13"));
        h.append("sec-websocket-protocol", HeaderValue::from_static("chat"));
        h.insert(
            "sec-websocket-extensions",
            HeaderValue::from_static("permessage-deflate"),
        );
        h.insert("origin", HeaderValue::from_static("https://evil"));
        let method = Method::GET;
        let f = Forward {
            gateway: "127.0.0.1:9".parse().unwrap(),
            sandbox: "demo",
            service: "term",
            kind: CallKind::Websocket,
            method: &method,
            target: "/ws",
            headers: &h,
            peer: "198.51.100.7".parse().unwrap(),
            caller: Some("Y2FsbGVy"),
            body_sha256: Some(Digest32([1; 32])),
        };
        let out = request_headers(&f).unwrap();
        assert_eq!(out.get_all("upgrade").iter().count(), 1);
        assert_eq!(out.get("upgrade").unwrap(), "websocket");
        assert_eq!(out.get_all("connection").iter().count(), 1);
        assert_eq!(out.get("connection").unwrap(), "upgrade");
        // Kept although the client named it in Connection.
        assert_eq!(
            out.get("sec-websocket-key").unwrap(),
            "dGhlIHNhbXBsZSBub25jZQ=="
        );
        assert_eq!(out.get("sec-websocket-version").unwrap(), "13");
        assert_eq!(out.get("sec-websocket-protocol").unwrap(), "chat");
        assert!(out.get("sec-websocket-extensions").is_none());
        assert!(out.get("origin").is_none());
        assert_eq!(
            out.get("host").unwrap(),
            "default--demo--term.openshell.localhost"
        );
        assert_eq!(out.get(HDR_CALLER).unwrap(), "Y2FsbGVy");
        // No body hash on an upgrade.
        assert!(out.get(HDR_BODY_SHA256).is_none());
        // A call never carries Upgrade or Connection.
        let f = Forward {
            kind: CallKind::Request,
            service: "",
            ..f
        };
        let out = request_headers(&f).unwrap();
        assert!(out.get("upgrade").is_none() && out.get("connection").is_none());
        assert!(out.get("sec-websocket-key").is_none());
        assert_eq!(
            out.get("host").unwrap(),
            "default--demo.openshell.localhost"
        );
        assert_eq!(
            out.get(HDR_BODY_SHA256).unwrap(),
            &Digest32([1; 32]).to_hex()
        );
    }

    /// Requests seen by [`fake_service`] with a complete body: method,
    /// URI, headers, body.
    pub(crate) type Seen = Arc<Mutex<Vec<(String, String, HeaderMap, Bytes)>>>;

    /// What the fake agent saw besides complete requests.
    #[derive(Debug, Default)]
    pub(crate) struct FakeStats {
        /// Requests whose body did not arrive completely.
        pub incomplete: AtomicUsize,
        /// Of those, bodies that ended with a connection reset (not an EOF).
        pub body_reset: AtomicUsize,
        /// WebSocket sessions opened.
        pub ws_opened: AtomicUsize,
        /// WebSocket sessions whose connection ended.
        pub ws_closed: AtomicUsize,
        /// WebSocket sessions whose connection was reset by the endpoint.
        pub ws_reset: AtomicUsize,
        /// Response streams the fake agent finished sending.
        pub streams_done: AtomicUsize,
        /// Connections accepted.
        pub connections: AtomicUsize,
    }

    /// True if `e` was caused by a connection reset.
    fn is_reset(e: &(dyn std::error::Error + 'static)) -> bool {
        let mut cause = Some(e);
        while let Some(c) = cause {
            if c.downcast_ref::<io::Error>()
                .is_some_and(|e| e.kind() == io::ErrorKind::ConnectionReset)
            {
                return true;
            }
            cause = c.source();
        }
        false
    }

    /// Counts a request body that did not arrive completely.
    fn body_failed(stats: &FakeStats, e: &hyper::Error) {
        // `body_reset` first: it is final once `incomplete` moved.
        if is_reset(e) {
            stats.body_reset.fetch_add(1, Ordering::SeqCst);
        }
        stats.incomplete.fetch_add(1, Ordering::SeqCst);
    }

    fn query(uri: &http::Uri, key: &str) -> Option<u64> {
        uri.query()?
            .split('&')
            .find_map(|kv| kv.strip_prefix(key)?.strip_prefix('=')?.parse().ok())
    }

    type FakeBody = UnsyncBoxBody<Bytes, BoxError>;

    fn full(b: impl Into<Bytes>) -> FakeBody {
        Full::new(b.into()).map_err(|e| match e {}).boxed_unsync()
    }

    /// A body fed by a channel.
    struct ChannelBody(tokio::sync::mpsc::Receiver<Result<Frame<Bytes>, BoxError>>);

    impl hyper::body::Body for ChannelBody {
        type Data = Bytes;
        type Error = BoxError;

        fn poll_frame(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
            self.get_mut().0.poll_recv(cx)
        }
    }

    /// A body of `frames`, each sent after `gap`; then it ends, never ends
    /// (`hang`), or fails (`fail`).
    fn timed(
        frames: Vec<Bytes>,
        gap: Duration,
        end: &'static str,
        stats: Arc<FakeStats>,
    ) -> FakeBody {
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<Frame<Bytes>, BoxError>>(1);
        tokio::spawn(async move {
            for f in frames {
                tokio::time::sleep(gap).await;
                if tx.send(Ok(Frame::data(f))).await.is_err() {
                    return;
                }
            }
            match end {
                "hang" => tx.closed().await,
                "fail" => {
                    let _ = tx.send(Err("the agent failed".into())).await;
                }
                _ => {
                    stats.streams_done.fetch_add(1, Ordering::SeqCst);
                }
            }
        });
        ChannelBody(rx).boxed_unsync()
    }

    /// A fake gateway service route ([`fake_agent`]) that records what it
    /// received.
    pub(crate) async fn fake_service(seen: Seen) -> SocketAddr {
        fake_agent(seen, Arc::default()).await
    }

    /// A fake gateway service route and agent. By forwarded path:
    /// - an upgrade request (`Upgrade: websocket`): 101 with a placeholder
    ///   `Sec-WebSocket-Accept` (the endpoint does not check it), then the
    ///   connection echoes bytes; `/ws-refuse`: 403;
    /// - `/stream?n=N&ms=M&size=S`: N frames of S bytes, M ms apart;
    /// - `/hang?n=N`: N bytes, then nothing, never ending;
    /// - `/fail?n=N`: N bytes, then the body fails (the connection drops);
    /// - `/switch`: a 101 answer to a request that is not an upgrade;
    /// - `/early`: 200 at once, without reading the request body;
    /// - `/pause?after=A&ms=M`: reads the body, stopping for M ms once A
    ///   bytes arrived, then 201 `got <length>`;
    /// - `/late?ms=M`: reads the whole body, then 201 `got <length>` M ms
    ///   later;
    /// - anything else: 201 `echo:<body>` after reading the whole body,
    ///   with leak headers the endpoint must strip;
    /// - `/slow?ms=M`: the same, M ms late.
    ///
    /// Requests with a complete body are recorded in `seen`; bodies that
    /// end early are counted in `stats`.
    pub(crate) async fn fake_agent(seen: Seen, stats: Arc<FakeStats>) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((s, _)) = listener.accept().await else {
                    return;
                };
                stats.connections.fetch_add(1, Ordering::SeqCst);
                let seen = seen.clone();
                let stats = stats.clone();
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(move |req| {
                        fake_handle(seen.clone(), stats.clone(), req)
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(s), svc)
                        .with_upgrades()
                        .await;
                });
            }
        });
        addr
    }

    async fn fake_handle(
        seen: Seen,
        stats: Arc<FakeStats>,
        mut req: Request<Incoming>,
    ) -> Result<Response<FakeBody>, std::convert::Infallible> {
        let path = req.uri().path().to_string();
        let uri = req.uri().clone();
        if req.headers().contains_key(header::UPGRADE) {
            seen.lock().unwrap().push((
                req.method().to_string(),
                uri.to_string(),
                req.headers().clone(),
                Bytes::new(),
            ));
            if path == "/ws-refuse" {
                return Ok(Response::builder().status(403).body(full("no")).unwrap());
            }
            let on = hyper::upgrade::on(&mut req);
            tokio::spawn(async move {
                let Ok(up) = on.await else {
                    return;
                };
                stats.ws_opened.fetch_add(1, Ordering::SeqCst);
                let mut io = TokioIo::new(up);
                let mut buf = vec![0u8; 16 * 1024];
                loop {
                    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
                    match io.read(&mut buf).await {
                        Ok(0) => break,
                        Err(e) => {
                            if e.kind() == std::io::ErrorKind::ConnectionReset {
                                stats.ws_reset.fetch_add(1, Ordering::SeqCst);
                            }
                            break;
                        }
                        Ok(n) => {
                            if io.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                stats.ws_closed.fetch_add(1, Ordering::SeqCst);
            });
            return Ok(Response::builder()
                .status(101)
                .header("upgrade", "websocket")
                .header("connection", "upgrade")
                .header("sec-websocket-accept", "fake-accept")
                .header("sec-websocket-protocol", "echo")
                .header("x-vos-leak", "1")
                .body(full(Bytes::new()))
                .unwrap());
        }
        let n = query(&uri, "n").unwrap_or(0) as usize;
        match path.as_str() {
            "/stream" => {
                let size = query(&uri, "size").unwrap_or(1) as usize;
                let gap = Duration::from_millis(query(&uri, "ms").unwrap_or(0));
                let frames = (0..n)
                    .map(|i| Bytes::from(vec![b'a' + (i % 26) as u8; size]))
                    .collect();
                return Ok(Response::builder()
                    .status(200)
                    .header("content-type", "text/event-stream")
                    .body(timed(frames, gap, "end", stats))
                    .unwrap());
            }
            "/hang" | "/fail" => {
                let end = if path == "/hang" { "hang" } else { "fail" };
                let frames = vec![Bytes::from(vec![b'x'; n])];
                return Ok(Response::builder()
                    .status(200)
                    .body(timed(frames, Duration::ZERO, end, stats))
                    .unwrap());
            }
            "/switch" => {
                return Ok(Response::builder()
                    .status(101)
                    .header("upgrade", "h2c")
                    .body(full(Bytes::new()))
                    .unwrap());
            }
            "/slow" => {
                tokio::time::sleep(Duration::from_millis(query(&uri, "ms").unwrap_or(0))).await;
            }
            "/early" => {
                return Ok(Response::builder()
                    .status(200)
                    .header("content-length", "5")
                    .body(full("early"))
                    .unwrap());
            }
            "/pause" | "/late" => {
                let ms = Duration::from_millis(query(&uri, "ms").unwrap_or(0));
                let after = query(&uri, "after").unwrap_or(0) as usize;
                let (parts, mut body) = req.into_parts();
                let mut got = bytes::BytesMut::new();
                let mut paused = path == "/late";
                while let Some(frame) = body.frame().await {
                    match frame {
                        Ok(f) => got.extend_from_slice(&f.into_data().unwrap_or_default()),
                        Err(e) => {
                            body_failed(&stats, &e);
                            return Ok(Response::builder().status(400).body(full("")).unwrap());
                        }
                    }
                    if !paused && got.len() >= after {
                        paused = true;
                        tokio::time::sleep(ms).await;
                    }
                }
                let n = got.len();
                seen.lock().unwrap().push((
                    parts.method.to_string(),
                    parts.uri.to_string(),
                    parts.headers,
                    got.freeze(),
                ));
                if path == "/late" {
                    tokio::time::sleep(ms).await;
                }
                return Ok(Response::builder()
                    .status(201)
                    .body(full(format!("got {n}")))
                    .unwrap());
            }
            _ => {}
        }
        let (parts, body) = req.into_parts();
        let body = match body.collect().await {
            Ok(b) => b.to_bytes(),
            Err(e) => {
                body_failed(&stats, &e);
                return Ok(Response::builder().status(400).body(full("")).unwrap());
            }
        };
        seen.lock().unwrap().push((
            parts.method.to_string(),
            parts.uri.to_string(),
            parts.headers.clone(),
            body.clone(),
        ));
        Ok(Response::builder()
            .status(201)
            .header("content-type", "text/plain")
            .header("content-length", (5 + body.len()).to_string())
            .header("x-vos-leak", "1")
            .header("x_vos_leak", "1")
            .header("openshell-internal", "1")
            .header("x-openshell-trace", "1")
            .body(full(Bytes::from(format!(
                "echo:{}",
                String::from_utf8_lossy(&body)
            ))))
            .unwrap())
    }

    fn forward<'a>(
        gateway: SocketAddr,
        method: &'a Method,
        target: &'a vopenshell_protocol::endpoint_api::AgentTarget<'a>,
        headers: &'a HeaderMap,
        caller: Option<&'a str>,
    ) -> Forward<'a> {
        Forward {
            gateway,
            sandbox: target.sandbox,
            service: target.route_name(),
            kind: CallKind::Request,
            method,
            target: &target.forward,
            headers,
            peer: "198.51.100.7".parse().unwrap(),
            caller,
            body_sha256: caller.map(|_| vopenshell_protocol::sha256(b"hi")),
        }
    }

    #[tokio::test]
    async fn forwards_with_service_host() {
        let seen = Seen::default();
        let addr = fake_service(seen.clone()).await;
        let mut h = HeaderMap::new();
        h.insert("x-vos-sig", HeaderValue::from_static("s"));
        h.insert("x-vos-caller", HeaderValue::from_static("forged"));
        h.insert(
            "x-openshell-auth-source",
            HeaderValue::from_static("sandbox"),
        );
        h.insert("accept", HeaderValue::from_static("*/*"));
        h.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.9"));
        let deadline = Instant::now() + Duration::from_secs(10);
        let cancel = CancellationToken::new();
        let target =
            vopenshell_protocol::endpoint_api::parse_agent_target("/agent/demo/run?x=1").unwrap();
        let post = Method::POST;
        let f = forward(addr, &post, &target, &h, Some("Y2FsbGVy"));
        let (resp, mut guard) = open(&f, full("hi"), ResetFlag::default(), deadline, &cancel)
            .await
            .unwrap();
        assert_eq!(resp.status(), 201);
        let out = response_headers(resp.headers());
        assert!(out.get("x-vos-leak").is_none());
        assert!(out.get("x_vos_leak").is_none());
        assert!(out.get("openshell-internal").is_none());
        assert!(out.get("x-openshell-trace").is_none());
        assert!(out.get("content-length").is_none());
        assert_eq!(out.get("content-type").unwrap(), "text/plain");
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        guard.complete();
        assert_eq!(&body[..], b"echo:hi");
        {
            let seen = seen.lock().unwrap();
            let (m, uri, headers, b) = &seen[0];
            assert_eq!(m, "POST");
            assert_eq!(uri, "/run?x=1");
            assert_eq!(
                headers.get("host").unwrap(),
                "default--demo.openshell.localhost"
            );
            assert!(headers.get("x-vos-sig").is_none());
            assert!(headers.get("x-openshell-auth-source").is_none());
            assert_eq!(headers.get("accept").unwrap(), "*/*");
            // The verified caller replaces any inbound copy.
            assert_eq!(headers.get_all("x-vos-caller").iter().count(), 1);
            assert_eq!(headers.get("x-vos-caller").unwrap(), "Y2FsbGVy");
            assert_eq!(
                headers.get(HDR_BODY_SHA256).unwrap(),
                &vopenshell_protocol::sha256(b"hi").to_hex()
            );
            // The client's forwarding header is replaced by the real peer.
            assert_eq!(headers.get("x-forwarded-for").unwrap(), "198.51.100.7");
            assert_eq!(headers.get("x-forwarded-proto").unwrap(), "https");
            assert_eq!(headers.get("content-length").unwrap(), "2");
            assert_eq!(&b[..], b"hi");
        }

        // Public mode: no caller header at all; a named route's Host.
        let target =
            vopenshell_protocol::endpoint_api::parse_agent_target("/agent/two--api?q=1").unwrap();
        let get = Method::GET;
        let f = forward(addr, &get, &target, &h, None);
        let (resp, _guard) = open(
            &f,
            full(Bytes::new()),
            ResetFlag::default(),
            deadline,
            &cancel,
        )
        .await
        .unwrap();
        resp.into_body().collect().await.unwrap();
        {
            let seen_all = seen.lock().unwrap();
            let (_, uri, headers, _) = &seen_all[1];
            assert_eq!(uri, "/?q=1");
            assert_eq!(
                headers.get("host").unwrap(),
                "default--two--api.openshell.localhost"
            );
            assert!(headers.get("x-vos-caller").is_none());
            assert!(headers.get(HDR_BODY_SHA256).is_none());
        }
        // A target that is not origin-form is refused.
        let mut f = forward(addr, &get, &target, &h, None);
        f.target = "run";
        assert!(
            open(
                &f,
                full(Bytes::new()),
                ResetFlag::default(),
                deadline,
                &cancel
            )
            .await
            .is_err()
        );
        // A cancelled call stops waiting for the answer.
        let target =
            vopenshell_protocol::endpoint_api::parse_agent_target("/agent/demo/hang?n=1").unwrap();
        let f = forward(addr, &get, &target, &h, None);
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        assert!(matches!(
            open(
                &f,
                full(Bytes::new()),
                ResetFlag::default(),
                deadline,
                &cancelled
            )
            .await,
            Err(ProxyError::Cancelled)
        ));
        // The call's deadline also bounds the wait for the head.
        let target =
            vopenshell_protocol::endpoint_api::parse_agent_target("/agent/demo/slow?ms=2000")
                .unwrap();
        let f = forward(addr, &get, &target, &h, None);
        let soon = Instant::now() + Duration::from_millis(100);
        assert!(matches!(
            open(&f, full(Bytes::new()), ResetFlag::default(), soon, &cancel).await,
            Err(ProxyError::Timeout)
        ));
    }
}
