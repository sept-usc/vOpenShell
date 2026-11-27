// SPDX-License-Identifier: Apache-2.0

//! One HTTP/1.1 connection over one TLS session (hyper client `conn::http1`),
//! so evidence, deploy and calls provably share the attested channel.
//!
//! A connection is opened either unpinned ([`AttestedConnection::connect`],
//! first contact: any certificate is accepted and its SPKI hash recorded)
//! or pinned ([`AttestedConnection::connect_pinned`], after a passing
//! appraisal: the handshake fails unless the peer presents the appraised
//! key). The recorded hash is cross-checked against the certificate rustls
//! reports after the handshake.
//!
//! A write error does not end the connection at once
//! ([`WriteErrorGrace`]): the endpoint may answer a request before it has
//! read the whole body (a deploy the controller refuses during the
//! upload) and then close the connection, and the client's next write can
//! fail before the answer is read. The connection keeps reading for
//! [`WRITE_ERROR_GRACE`], so the answer, not the write error, is reported.
//!
//! The socket has TCP keepalive ([`KEEPALIVE_IDLE`], [`KEEPALIVE_INTERVAL`]),
//! so a long call or session notices a vanished peer, and the HTTP
//! connection supports upgrades: a WebSocket session
//! ([`crate::session`]) takes the connection over after its 101.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::Sleep;
use tokio_rustls::TlsConnector;
use vopenshell_protocol::Digest32;

use crate::tls::{RecordingVerifier, client_config, spki_sha256_of_cert};

/// Boxed error used by request bodies.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Request body type: anything that yields `Bytes`.
pub type ReqBody = BoxBody<Bytes, BoxError>;

/// TCP connect timeout.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// TLS handshake timeout.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// TCP keepalive: idle time before the first probe.
pub const KEEPALIVE_IDLE: Duration = Duration::from_secs(60);
/// TCP keepalive: time between probes.
pub const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(20);
/// How long a connection whose write side failed keeps reading for the
/// peer's answer before the write error is reported (see
/// [`WriteErrorGrace`]). An answer that was sent arrives within a round
/// trip; a reset or end of stream on the read side ends the wait early.
pub const WRITE_ERROR_GRACE: Duration = Duration::from_secs(5);
/// The most of an `ApiError`'s `error` text that
/// [`BufferedResponse::error_reason`] quotes; a longer text is cut and
/// ends with `...`. The endpoint's own refusals are a few hundred bytes
/// today, but some quote parts of the request. The limit bounds what an
/// agent (the answer to a session's upgrade) or a server not yet appraised
/// (an evidence request) puts into an error.
pub const MAX_API_ERROR_BYTES: usize = 1024;
/// The most of another body that [`BufferedResponse::error_reason`] quotes.
const MAX_EXCERPT_BYTES: usize = 200;

/// A failed write side of [`WriteErrorGrace`].
struct WriteFailure {
    kind: io::ErrorKind,
    message: String,
    /// Running until the grace period ends; `None` after it.
    grace: Option<Pin<Box<Sleep>>>,
}

/// An I/O stream whose first write error is held for a grace period
/// before hyper sees it, while reads go on. hyper's HTTP/1.1 client ends
/// the connection on a write error and drops a response it has not read
/// yet. A server that answers before reading the whole request body and
/// then closes the connection (the endpoint refusing a deploy during the
/// upload: 409 with `Connection: close`) makes the client's next write
/// fail, possibly before the answer is read; within the grace period the
/// answer is still read and returned. Nothing more is written after the
/// error: writes stay pending until the period ends, then fail with it,
/// and [`WriteErrorGrace::write_failed`] tells the connection's owner not
/// to send another request on it.
pub struct WriteErrorGrace<T> {
    inner: T,
    grace: Duration,
    failure: Option<WriteFailure>,
    failed: watch::Sender<bool>,
}

impl<T> WriteErrorGrace<T> {
    /// Wraps `inner`; a write error is held for `grace`.
    pub fn new(inner: T, grace: Duration) -> Self {
        Self {
            inner,
            grace,
            failure: None,
            failed: watch::Sender::new(false),
        }
    }

    /// True once a write failed (the error may still be held).
    pub fn write_failed(&self) -> watch::Receiver<bool> {
        self.failed.subscribe()
    }

    /// After a write error: pending until the grace period ends, then the
    /// error (for this and every later write).
    fn poll_failure(&mut self, cx: &mut Context<'_>) -> Option<Poll<io::Error>> {
        let f = self.failure.as_mut()?;
        if let Some(sleep) = &mut f.grace {
            if sleep.as_mut().poll(cx).is_pending() {
                return Some(Poll::Pending);
            }
            f.grace = None;
        }
        Some(Poll::Ready(io::Error::new(f.kind, f.message.clone())))
    }

    /// Passes `r` on unless it is an error, which is held.
    fn hold<R>(&mut self, cx: &mut Context<'_>, r: Poll<io::Result<R>>) -> Poll<io::Result<R>> {
        match r {
            Poll::Ready(Err(e)) => {
                tracing::debug!("write failed ({e}); reading the answer before reporting it");
                self.failed.send_replace(true);
                self.failure = Some(WriteFailure {
                    kind: e.kind(),
                    message: e.to_string(),
                    grace: Some(Box::pin(tokio::time::sleep(self.grace))),
                });
                self.poll_failure(cx).unwrap_or(Poll::Ready(e)).map(Err)
            }
            r => r,
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for WriteErrorGrace<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for WriteErrorGrace<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(failed) = this.poll_failure(cx) {
            return failed.map(Err);
        }
        let r = Pin::new(&mut this.inner).poll_write(cx, buf);
        this.hold(cx, r)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(failed) = this.poll_failure(cx) {
            return failed.map(Err);
        }
        let r = Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        this.hold(cx, r)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(failed) = this.poll_failure(cx) {
            return failed.map(Err);
        }
        let r = Pin::new(&mut this.inner).poll_flush(cx);
        this.hold(cx, r)
    }

    /// The connection is ending: nothing is held any more.
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(f) = &this.failure {
            return Poll::Ready(Err(io::Error::new(f.kind, f.message.clone())));
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// A body from bytes.
pub fn full_body(data: impl Into<Bytes>) -> ReqBody {
    Full::new(data.into())
        .map_err(|never| match never {})
        .boxed()
}

/// An empty body.
pub fn empty_body() -> ReqBody {
    full_body(Bytes::new())
}

/// A parsed endpoint address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    /// Host name or IP literal (no brackets).
    pub host: String,
    /// TCP port.
    pub port: u16,
}

impl Endpoint {
    /// Parses `https://host[:port][/]`, `host:port`, `host`, or an IPv6
    /// literal in brackets. The default port is 443. Plain `http://` is
    /// refused (the endpoint is TLS only).
    pub fn parse(s: &str) -> anyhow::Result<Self> {
        let s = s.trim();
        anyhow::ensure!(!s.is_empty(), "empty endpoint");
        let with_scheme = if s.contains("://") {
            s.to_string()
        } else {
            format!("https://{s}")
        };
        let uri: http::Uri = with_scheme
            .parse()
            .map_err(|e| anyhow::anyhow!("invalid endpoint {s:?}: {e}"))?;
        anyhow::ensure!(
            uri.scheme_str() == Some("https"),
            "endpoint must use https (got {s:?})"
        );
        let authority = uri
            .authority()
            .ok_or_else(|| anyhow::anyhow!("endpoint {s:?} has no host"))?;
        anyhow::ensure!(
            !authority.as_str().contains('@'),
            "endpoint must not contain user info"
        );
        if let Some(pq) = uri.path_and_query() {
            anyhow::ensure!(
                pq.as_str() == "/" || pq.as_str().is_empty(),
                "endpoint must not contain a path or query (got {:?})",
                pq.as_str()
            );
        }
        let host = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        anyhow::ensure!(!host.is_empty(), "endpoint {s:?} has no host");
        let port = authority
            .port_u16()
            .unwrap_or(vopenshell_protocol::endpoint_api::ENDPOINT_PORT);
        anyhow::ensure!(port != 0, "endpoint port must not be 0");
        Ok(Self { host, port })
    }

    /// The `Host` header value (`host:port`, IPv6 in brackets).
    pub fn authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

impl std::fmt::Display for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.authority())
    }
}

/// An HTTP/1.1 connection over TLS whose peer SPKI hash is known.
pub struct AttestedConnection {
    /// The endpoint.
    pub endpoint: Endpoint,
    /// Host (and port) used for the `Host` header.
    pub authority: String,
    /// SHA-256 of the TLS peer's SPKI, recorded during the handshake.
    pub peer_spki_sha256: Digest32,
    /// True if the handshake enforced a pin (reconnect after appraisal).
    pub pinned: bool,
    sender: hyper::client::conn::http1::SendRequest<ReqBody>,
    /// True once a write failed: the connection takes no further request.
    write_failed: watch::Receiver<bool>,
    /// The caller key the endpoint bound this connection to, as its answer
    /// to a signed call said (`x-vos-conn-key`, design D.5.1). A new
    /// connection starts unbound.
    bound_key: Option<[u8; 32]>,
    /// This connection's exporter value for the connection proof (design
    /// D.5.1), exported from its own handshake; `None` unless TLS 1.3.
    exporter: Option<[u8; vopenshell_protocol::call::CONN_BIND_EXPORTER_LEN]>,
}

impl std::fmt::Debug for AttestedConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttestedConnection")
            .field("authority", &self.authority)
            .field("peer_spki_sha256", &self.peer_spki_sha256)
            .field("pinned", &self.pinned)
            .finish_non_exhaustive()
    }
}

/// A response with a fully buffered body.
#[derive(Debug)]
pub struct BufferedResponse {
    /// Status code.
    pub status: http::StatusCode,
    /// Headers.
    pub headers: http::HeaderMap,
    /// Body.
    pub body: Bytes,
}

impl BufferedResponse {
    /// The body as lossy UTF-8 (for error messages).
    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    /// A short error reason: the status and the `error` field of an
    /// `ApiError` body (at most [`MAX_API_ERROR_BYTES`] of it), else the
    /// status and the start of the body (at most 200 bytes). A cut text
    /// ends with `...`.
    pub fn error_reason(&self) -> String {
        if let Ok(e) =
            serde_json::from_slice::<vopenshell_protocol::endpoint_api::ApiError>(&self.body)
        {
            return format!("{}: {}", self.status, excerpt(e.error, MAX_API_ERROR_BYTES));
        }
        format!(
            "{}: {}",
            self.status,
            excerpt(self.body_text(), MAX_EXCERPT_BYTES).trim()
        )
    }
}

/// `text` cut to at most `max` bytes at a character boundary, with `...`
/// appended when cut.
fn excerpt(mut text: String, max: usize) -> String {
    if text.len() > max {
        let mut cut = max;
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text.truncate(cut);
        text.push_str("...");
    }
    text
}

impl AttestedConnection {
    /// Connects to `endpoint`, completes TLS with a recording verifier
    /// that accepts any certificate, and starts the HTTP/1.1 connection
    /// task. Nothing sent on this connection may be sensitive until the
    /// evidence fetched over it passes appraisal.
    pub async fn connect(endpoint: &Endpoint) -> anyhow::Result<Self> {
        Self::open(endpoint, RecordingVerifier::new()).await
    }

    /// Connects and requires the peer's SPKI hash to equal `spki_sha256`;
    /// the handshake fails otherwise.
    pub async fn connect_pinned(
        endpoint: &Endpoint,
        spki_sha256: Digest32,
    ) -> anyhow::Result<Self> {
        Self::open(endpoint, RecordingVerifier::pinned(spki_sha256)).await
    }

    async fn open(
        endpoint: &Endpoint,
        verifier: std::sync::Arc<RecordingVerifier>,
    ) -> anyhow::Result<Self> {
        let pin = verifier.pin();
        let tcp = tokio::time::timeout(
            CONNECT_TIMEOUT,
            TcpStream::connect((endpoint.host.as_str(), endpoint.port)),
        )
        .await
        .map_err(|_| anyhow::anyhow!("connecting to {endpoint} timed out"))?
        .map_err(|e| anyhow::anyhow!("connecting to {endpoint}: {e}"))?;
        // Latency-sensitive request/response frames.
        let _ = tcp.set_nodelay(true);
        let keepalive = socket2::TcpKeepalive::new()
            .with_time(KEEPALIVE_IDLE)
            .with_interval(KEEPALIVE_INTERVAL);
        if let Err(e) = socket2::SockRef::from(&tcp).set_tcp_keepalive(&keepalive) {
            tracing::debug!("TCP keepalive not set: {e}");
        }
        let server_name = rustls::pki_types::ServerName::try_from(endpoint.host.clone())
            .map_err(|e| anyhow::anyhow!("invalid server name {:?}: {e}", endpoint.host))?;
        let connector = TlsConnector::from(client_config(verifier.clone())?);
        let tls = tokio::time::timeout(HANDSHAKE_TIMEOUT, connector.connect(server_name, tcp))
            .await
            .map_err(|_| anyhow::anyhow!("TLS handshake with {endpoint} timed out"))?
            .map_err(|e| match pin {
                Some(p) => anyhow::anyhow!(
                    "TLS handshake with {endpoint} failed (pinned key sha256 {p}): {e}"
                ),
                None => anyhow::anyhow!("TLS handshake with {endpoint} failed: {e}"),
            })?;
        let recorded = verifier.peer_spki_sha256().ok_or_else(|| {
            anyhow::anyhow!("TLS handshake completed without a recorded certificate")
        })?;
        let presented = tls
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|c| c.first())
            .ok_or_else(|| anyhow::anyhow!("TLS peer presented no certificate"))?;
        let presented = spki_sha256_of_cert(presented.as_ref())?;
        anyhow::ensure!(
            presented == recorded,
            "TLS peer certificate changed during the handshake"
        );
        if let Some(p) = pin {
            anyhow::ensure!(recorded == p, "TLS peer key does not match the pin");
        }
        // Design D.5.1: exported from this handshake, never cached across
        // connections (resumption is off, and each reconnect exports anew).
        let exporter = {
            let c = tls.get_ref().1;
            if c.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3) {
                c.export_keying_material(
                    [0u8; vopenshell_protocol::call::CONN_BIND_EXPORTER_LEN],
                    vopenshell_protocol::call::CONN_BIND_EXPORTER_LABEL,
                    None,
                )
                .ok()
            } else {
                None
            }
        };
        let io = WriteErrorGrace::new(tls, WRITE_ERROR_GRACE);
        let write_failed = io.write_failed();
        let (sender, connection) = hyper::client::conn::http1::Builder::new()
            .handshake::<_, ReqBody>(TokioIo::new(io))
            .await
            .map_err(|e| anyhow::anyhow!("HTTP/1.1 handshake with {endpoint}: {e}"))?;
        tokio::spawn(async move {
            if let Err(e) = connection.with_upgrades().await {
                tracing::debug!("endpoint connection ended: {e}");
            }
        });
        Ok(Self {
            endpoint: endpoint.clone(),
            authority: endpoint.authority(),
            peer_spki_sha256: recorded,
            pinned: pin.is_some(),
            sender,
            write_failed,
            bound_key: None,
            exporter,
        })
    }

    /// This connection's exporter value for the connection proof, if its
    /// handshake was TLS 1.3.
    pub fn exporter(&self) -> Option<[u8; vopenshell_protocol::call::CONN_BIND_EXPORTER_LEN]> {
        self.exporter
    }

    /// The caller key the endpoint bound this connection to, if it said so.
    pub fn bound_key(&self) -> Option<[u8; 32]> {
        self.bound_key
    }

    /// Records the binding an answer reported (`x-vos-conn-key` equal to
    /// `key`, the key that signed or would have signed the call). Any other
    /// value records nothing; an earlier binding is never replaced.
    pub fn note_binding(&mut self, headers: &http::HeaderMap, key: &[u8; 32]) {
        if self.bound_key.is_some() {
            return;
        }
        let named = headers
            .get(vopenshell_protocol::endpoint_api::HDR_CONN_KEY)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| vopenshell_protocol::endpoint_api::parse_key_header(v).ok());
        if named.as_ref() == Some(key) {
            self.bound_key = Some(*key);
        }
    }

    /// True if the connection can still carry requests: it is not closed
    /// and no write on it failed (an answer may still have been read after
    /// the failure, see [`WriteErrorGrace`]).
    pub fn is_open(&self) -> bool {
        !self.sender.is_closed() && !*self.write_failed.borrow()
    }

    /// Waits until the connection can take a request; fails if it closed
    /// or a write on it failed. Nothing has been sent when this fails, so
    /// the caller may reconnect.
    pub async fn ready(&mut self) -> anyhow::Result<()> {
        wait_ready(&mut self.sender, &self.write_failed, &self.authority).await
    }

    /// Sends a request on this connection and buffers the response body
    /// (up to `max_body` bytes). Adds a `Host` header if missing.
    pub async fn send(
        &mut self,
        req: Request<ReqBody>,
        max_body: usize,
    ) -> anyhow::Result<BufferedResponse> {
        let resp = self.send_streaming(req).await?;
        let (parts, body) = resp.into_parts();
        let body = Limited::new(body, max_body)
            .collect()
            .await
            .map_err(|e| anyhow::anyhow!("reading response from {}: {e}", self.authority))?
            .to_bytes();
        Ok(BufferedResponse {
            status: parts.status,
            headers: parts.headers,
            body,
        })
    }

    /// Sends a request on this connection and returns the response head;
    /// its body arrives as it is read. Adds a `Host` header if missing.
    pub async fn send_streaming(
        &mut self,
        mut req: Request<ReqBody>,
    ) -> anyhow::Result<Response<hyper::body::Incoming>> {
        if !req.headers().contains_key(http::header::HOST) {
            let host = http::HeaderValue::from_str(&self.authority)?;
            req.headers_mut().insert(http::header::HOST, host);
        }
        self.ready().await?;
        self.sender
            .send_request(req)
            .await
            .map_err(|e| anyhow::anyhow!("request to {} failed: {e}", self.authority))
    }
}

/// Waits until `sender` can take a request; fails if its connection closed
/// or a write on it failed. A request whose write failed keeps the
/// connection busy until the grace period of [`WriteErrorGrace`] ends, so
/// the failure is not waited out.
async fn wait_ready(
    sender: &mut hyper::client::conn::http1::SendRequest<ReqBody>,
    write_failed: &watch::Receiver<bool>,
    authority: &str,
) -> anyhow::Result<()> {
    let mut failed = write_failed.clone();
    tokio::select! {
        biased;
        Ok(_) = failed.wait_for(|f| *f) => {
            anyhow::bail!("connection to {authority} closed: a write failed")
        }
        r = sender.ready() => {
            r.map_err(|e| anyhow::anyhow!("connection to {authority} closed: {e}"))
        }
    }
}

/// Converts a buffered response into an `http` response.
pub fn into_response(r: BufferedResponse) -> anyhow::Result<Response<Bytes>> {
    let mut resp = Response::new(r.body);
    *resp.status_mut() = r.status;
    *resp.headers_mut() = r.headers;
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_parsing() {
        let e = Endpoint::parse("https://example.com").unwrap();
        assert_eq!(
            e,
            Endpoint {
                host: "example.com".into(),
                port: 443
            }
        );
        let e = Endpoint::parse("https://example.com:8443/").unwrap();
        assert_eq!(e.port, 8443);
        assert_eq!(e.authority(), "example.com:8443");
        let e = Endpoint::parse("10.0.0.1:443").unwrap();
        assert_eq!(e.host, "10.0.0.1");
        let e = Endpoint::parse("host").unwrap();
        assert_eq!(e.port, 443);
        let e = Endpoint::parse("[::1]:9443").unwrap();
        assert_eq!(e.host, "::1");
        assert_eq!(e.authority(), "[::1]:9443");
        assert!(Endpoint::parse("http://example.com").is_err());
        assert!(Endpoint::parse("https://example.com/v1/evidence").is_err());
        assert!(Endpoint::parse("https://example.com/?x=1").is_err());
        assert!(Endpoint::parse("https://user@example.com").is_err());
        assert!(Endpoint::parse("").is_err());
        assert!(Endpoint::parse("example.com:0").is_err());
    }

    /// A peer that accepts `accept` bytes, then fails every write, and has
    /// `answer` to read only once a write failed: it answered and reset the
    /// connection while the client was still sending the body. After the
    /// answer, reads fail with a reset, or stay pending if `silent`.
    struct EarlyAnswer {
        accept: usize,
        failed: bool,
        answer: Vec<u8>,
        silent: bool,
        reader: Option<std::task::Waker>,
    }

    impl EarlyAnswer {
        fn new(accept: usize, answer: &[u8], silent: bool) -> Self {
            Self {
                accept,
                failed: false,
                answer: answer.to_vec(),
                silent,
                reader: None,
            }
        }
    }

    impl AsyncRead for EarlyAnswer {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if !this.failed || (this.answer.is_empty() && this.silent) {
                this.reader = Some(cx.waker().clone());
                return Poll::Pending;
            }
            if this.answer.is_empty() {
                return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
            }
            let n = buf.remaining().min(this.answer.len());
            buf.put_slice(&this.answer[..n]);
            this.answer.drain(..n);
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for EarlyAnswer {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            if this.accept == 0 {
                this.failed = true;
                if let Some(w) = this.reader.take() {
                    w.wake();
                }
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            let n = buf.len().min(this.accept);
            this.accept -= n;
            Poll::Ready(Ok(n))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            if self.failed {
                Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
            } else {
                Poll::Ready(Ok(()))
            }
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// POSTs a 1 MiB body over `io` and returns the answer's status and
    /// body, or hyper's error.
    async fn post_over<T>(io: T) -> Result<(http::StatusCode, Bytes), String>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake::<_, ReqBody>(TokioIo::new(io))
                .await
                .unwrap();
        tokio::spawn(conn);
        let req = Request::post("/v1/deploy")
            .body(full_body(vec![0u8; 1 << 20]))
            .unwrap();
        let resp = sender
            .send_request(req)
            .await
            .map_err(|e| format!("{e:#}: {:?}", std::error::Error::source(&e)))?;
        let status = resp.status();
        let body = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| e.to_string())?
            .to_bytes();
        Ok((status, body))
    }

    const REFUSAL: &[u8] = b"HTTP/1.1 409 Conflict\r\ncontent-type: application/json\r\n\
        content-length: 24\r\nconnection: close\r\n\r\n{\"error\":\"tar mismatch\"}";

    async fn within<F: std::future::Future>(
        f: F,
    ) -> Result<F::Output, tokio::time::error::Elapsed> {
        tokio::time::timeout(Duration::from_secs(10), f).await
    }

    #[tokio::test]
    async fn an_answer_after_a_write_error_is_read() {
        // hyper alone reports the write error and drops the answer.
        let e = within(post_over(EarlyAnswer::new(4096, REFUSAL, false)))
            .await
            .unwrap()
            .unwrap_err();
        assert!(e.contains("Broken pipe") || e.contains("BrokenPipe"), "{e}");
        // With the grace period the answer is read, without waiting for
        // the period to end.
        let io = WriteErrorGrace::new(
            EarlyAnswer::new(4096, REFUSAL, false),
            Duration::from_secs(60),
        );
        let (status, body) = within(post_over(io)).await.unwrap().unwrap();
        assert_eq!(status, http::StatusCode::CONFLICT);
        assert_eq!(&body[..], br#"{"error":"tar mismatch"}"#);
        // No answer, the connection reset: the error comes at once.
        let io = WriteErrorGrace::new(EarlyAnswer::new(4096, b"", false), Duration::from_secs(60));
        assert!(within(post_over(io)).await.unwrap().is_err());
        // A silent peer: the write error comes when the period ends.
        let io = WriteErrorGrace::new(EarlyAnswer::new(4096, b"", true), Duration::from_millis(50));
        let e = within(post_over(io)).await.unwrap().unwrap_err();
        assert!(e.contains("Broken pipe") || e.contains("BrokenPipe"), "{e}");
    }

    /// An answer without `Connection: close` after a write error: the
    /// connection is not reused, and waiting for it fails at once instead
    /// of when the grace period ends.
    #[tokio::test]
    async fn a_connection_whose_write_failed_is_not_reused() {
        const KEEP_ALIVE: &[u8] = b"HTTP/1.1 409 Conflict\r\ncontent-length: 2\r\n\r\n{}";
        let io = WriteErrorGrace::new(
            EarlyAnswer::new(4096, KEEP_ALIVE, true),
            Duration::from_secs(60),
        );
        let failed = io.write_failed();
        assert!(!*failed.borrow());
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake::<_, ReqBody>(TokioIo::new(io))
                .await
                .unwrap();
        tokio::spawn(conn);
        wait_ready(&mut sender, &failed, "peer").await.unwrap();
        let req = Request::post("/v1/deploy")
            .body(full_body(vec![0u8; 1 << 20]))
            .unwrap();
        let resp = within(sender.send_request(req)).await.unwrap().unwrap();
        assert_eq!(resp.status(), http::StatusCode::CONFLICT);
        assert!(*failed.borrow());
        let e = within(wait_ready(&mut sender, &failed, "peer"))
            .await
            .unwrap()
            .unwrap_err();
        assert!(e.to_string().contains("a write failed"), "{e}");
    }

    #[tokio::test]
    async fn writes_fail_with_the_held_error_after_the_period() {
        use tokio::io::AsyncWriteExt as _;
        let mut io =
            WriteErrorGrace::new(EarlyAnswer::new(4, b"", true), Duration::from_millis(20));
        assert_eq!(io.write(b"abcdef").await.unwrap(), 4);
        let started = std::time::Instant::now();
        let e = io.write(b"ef").await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::BrokenPipe);
        assert!(started.elapsed() >= Duration::from_millis(20));
        // Every later write and flush fails the same way, at once.
        assert_eq!(
            io.write(b"x").await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(
            io.flush().await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }

    #[test]
    fn error_reason_prefers_api_error() {
        let r = BufferedResponse {
            status: http::StatusCode::CONFLICT,
            headers: http::HeaderMap::new(),
            body: Bytes::from_static(br#"{"error":"deploy closed"}"#),
        };
        assert_eq!(r.error_reason(), "409 Conflict: deploy closed");
        let r = BufferedResponse {
            status: http::StatusCode::BAD_GATEWAY,
            headers: http::HeaderMap::new(),
            body: Bytes::from(vec![b'x'; 500]),
        };
        assert!(r.error_reason().ends_with("..."));
        let resp = into_response(r).unwrap();
        assert_eq!(resp.status(), http::StatusCode::BAD_GATEWAY);
        // An ApiError's text is quoted whole up to its limit, and cut
        // after it, at a character boundary.
        let api_error = |text: &str| BufferedResponse {
            status: http::StatusCode::SERVICE_UNAVAILABLE,
            headers: http::HeaderMap::new(),
            body: serde_json::to_vec(&serde_json::json!({ "error": text }))
                .unwrap()
                .into(),
        };
        let whole = "y".repeat(MAX_API_ERROR_BYTES);
        assert_eq!(
            api_error(&whole).error_reason(),
            format!("503 Service Unavailable: {whole}")
        );
        let long = format!(
            "{}\u{e9}{}",
            "y".repeat(MAX_API_ERROR_BYTES - 1),
            "z".repeat(5000)
        );
        assert_eq!(
            api_error(&long).error_reason(),
            format!(
                "503 Service Unavailable: {}...",
                "y".repeat(MAX_API_ERROR_BYTES - 1)
            )
        );
        // So is another body.
        let r = BufferedResponse {
            status: http::StatusCode::BAD_GATEWAY,
            headers: http::HeaderMap::new(),
            body: format!("{}\u{e9}x", "x".repeat(MAX_EXCERPT_BYTES - 1)).into(),
        };
        assert_eq!(
            r.error_reason(),
            format!("502 Bad Gateway: {}...", "x".repeat(MAX_EXCERPT_BYTES - 1))
        );
    }
}
