// SPDX-License-Identifier: Apache-2.0

//! WebSocket sessions over a verified session (design D.10, D.12 and D.13).
//!
//! [`open_session`] sends a WebSocket upgrade on the attested connection
//! to a route of the serving sandbox. Before anything is sent it checks, in
//! the verified ledger, that the route is declared with `websocket`, and
//! for a terminal ([`SessionKind::Terminal`]) that the owner declared the
//! sandbox interactive. In restricted mode the upgrade carries call
//! signature v2 of kind `websocket` (a `GET` with an empty body), so it
//! cannot be replayed as a call or the reverse; in public mode it carries
//! no signature. The answer must be a 101 that upgrades to `websocket`
//! with `upgrade` in `Connection`, whose `Sec-WebSocket-Accept` matches the
//! key sent, and that selects no subprotocol or extension, since the client
//! offers none (RFC 6455 4.1: an agent may not change what the messages
//! mean on its own); the connection then carries WebSocket frames
//! (`tokio-tungstenite`, client role). Any other answer is an error that
//! quotes the start of its body: the client reads at most
//! [`MAX_REFUSAL_BYTES`] of it, until the answer's deadline. Such an answer
//! comes from the endpoint or from the agent, and the client cannot tell
//! which.
//!
//! A session is authorized once, by the signature on its upgrade (or not
//! at all in public mode); its messages are then protected by the
//! attested TLS channel only, and the session is not re-verified while it
//! lasts.
//!
//! Terminal protocol ([`resize_message`]): binary messages carry raw
//! terminal bytes both ways; text messages from the client are JSON
//! control messages, `{"type":"resize","cols":N,"rows":N}` with each N
//! from 1 to [`MAX_TERMINAL_SIZE`] (the supplied terminal servers ignore
//! any other size).

use std::time::Duration;

use ed25519_dalek::SigningKey;
use http_body_util::BodyExt as _;
use hyper::upgrade::Upgraded;
use hyper_util::rt::TokioIo;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};
use vopenshell_protocol::call::{CallKind, CallV2};
use vopenshell_verifier::Stage;

use crate::call::{
    CallTarget, call_auth, check_route, fresh_call_nonce, sign_call_v2, validate_agent_path,
};
use crate::conn::empty_body;
use crate::state::now_unix;
use crate::verify::VerifiedSession;

/// A WebSocket session on the attested connection.
pub type WsStream = WebSocketStream<TokioIo<Upgraded>>;

/// The largest WebSocket message (and frame) a session accepts.
pub const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
/// How long [`open_session`] waits for the upgrade's answer by default.
pub const OPEN_TIMEOUT: Duration = Duration::from_secs(60);
/// The most [`open_session`] reads of an answer that does not upgrade,
/// for the error it reports: the agent controls such an answer and can
/// make it endless.
pub const MAX_REFUSAL_BYTES: usize = 64 * 1024;

/// An upgrade answered with something other than 101: the endpoint's own
/// refusal or the agent's answer (they look alike). The status lets the
/// caller act on it, as `call` does on a 503 (a closed deployment answers
/// 503 once it has a FAULT).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRefused {
    /// The HTTP status of the answer.
    pub status: u16,
    /// What the answer said (bounded, as [`MAX_REFUSAL_BYTES`]).
    pub reason: String,
}

impl std::fmt::Display for SessionRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the endpoint or the agent refused the session: {}",
            self.reason
        )
    }
}

impl std::error::Error for SessionRefused {}

/// What a session is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionKind {
    /// Any WebSocket session on a route declared with `websocket`.
    Session,
    /// A terminal: also needs the sandbox declared interactive by its
    /// owner.
    Terminal,
}

/// The largest window width or height the terminal protocol carries.
pub const MAX_TERMINAL_SIZE: u16 = 1000;

/// The text message that tells a terminal server the window size, each
/// dimension clamped to 1..=[`MAX_TERMINAL_SIZE`]: a larger window is
/// reported as the largest size, which a server accepts, rather than as a
/// size it would ignore.
pub fn resize_message(cols: u16, rows: u16) -> String {
    let clamp = |n: u16| n.clamp(1, MAX_TERMINAL_SIZE);
    serde_json::json!({"type": "resize", "cols": clamp(cols), "rows": clamp(rows)}).to_string()
}

/// Opens a WebSocket session on `path` (`/agent/<sandbox>[--<service>]/...`)
/// over `session` (module docs). `signer` authenticates the upgrade as for
/// a call ([`call_auth`]). The answer must arrive within `timeout`.
pub async fn open_session(
    session: &mut VerifiedSession,
    path: &str,
    signer: Option<&SigningKey>,
    kind: SessionKind,
    timeout: Duration,
) -> anyhow::Result<(WsStream, CallTarget)> {
    session.require_usable(Stage::Deployed)?;
    validate_agent_path(path)?;
    let target = check_route(session, path)?;
    anyhow::ensure!(
        target.route.websocket,
        "the route {path} does not accept WebSocket sessions: its admitted spec does not declare websocket"
    );
    if kind == SessionKind::Terminal {
        anyhow::ensure!(
            target.interactive,
            "sandbox {} is not declared interactive by its owner; `term` connects only to an interactive sandbox",
            target.sandbox
        );
    }
    let auth = call_auth(session.verified_tracker()?, signer)?;
    // An upgrade is always signed, and the endpoint refuses another key's
    // signature on a connection bound to a key (design D.5.1).
    if let Some(signing) = signer.filter(|_| auth.signs())
        && session
            .conn
            .bound_key()
            .is_some_and(|k| k != signing.verifying_key().to_bytes())
    {
        session.reconnect_pinned().await?;
    }
    let mut key = [0u8; 16];
    crate::evidence::os_random(&mut key)?;
    let ws_key = vopenshell_protocol::bytes::b64_encode(&key);
    let mut builder = http::Request::builder()
        .method(http::Method::GET)
        .uri(path)
        .header(http::header::UPGRADE, "websocket")
        .header(http::header::CONNECTION, "Upgrade")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-key", &ws_key);
    if let Some(signing) = signer.filter(|_| auth.signs()) {
        let signed = CallV2 {
            kind: CallKind::Websocket,
            method: "GET",
            path,
            body_len: 0,
            body_sha256: vopenshell_protocol::sha256(b""),
            nonce: fresh_call_nonce()?,
            ts: now_unix(),
        };
        for (k, v) in sign_call_v2(&signed, signing, &auth, &session.conn.peer_spki_sha256)? {
            builder = builder.header(k, v);
        }
    }
    let req = builder.body(empty_body())?;
    let deadline = tokio::time::Instant::now() + timeout;
    let mut resp = session.request_streaming(req, deadline).await?;
    if resp.status() != http::StatusCode::SWITCHING_PROTOCOLS {
        let status = resp.status();
        let body = read_prefix(resp.into_body(), MAX_REFUSAL_BYTES, deadline).await;
        let reason = crate::conn::BufferedResponse {
            status,
            headers: http::HeaderMap::new(),
            body,
        }
        .error_reason();
        // The endpoint's own refusals and the agent's answers look alike.
        return Err(SessionRefused {
            status: status.as_u16(),
            reason,
        }
        .into());
    }
    check_upgrade_answer(resp.headers(), &ws_key)?;
    let upgraded = tokio::time::timeout_at(deadline, hyper::upgrade::on(&mut resp))
        .await
        .map_err(|_| anyhow::anyhow!("the upgrade did not complete in time"))?
        .map_err(|e| anyhow::anyhow!("the upgrade failed: {e}"))?;
    let config = WebSocketConfig::default()
        .max_message_size(Some(MAX_MESSAGE_BYTES))
        .max_frame_size(Some(MAX_MESSAGE_BYTES));
    let ws =
        WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Client, Some(config)).await;
    Ok((ws, target))
}

/// Reads `body` until it ends, fails, `deadline` passes or `max` bytes
/// arrived, and returns what arrived (at most `max` bytes).
async fn read_prefix<B>(mut body: B, max: usize, deadline: tokio::time::Instant) -> bytes::Bytes
where
    B: hyper::body::Body<Data = bytes::Bytes> + Unpin,
{
    let mut out = Vec::new();
    while out.len() < max {
        let Ok(Some(Ok(frame))) = tokio::time::timeout_at(deadline, body.frame()).await else {
            break;
        };
        if let Ok(data) = frame.into_data() {
            let n = data.len().min(max - out.len());
            out.extend_from_slice(&data[..n]);
        }
    }
    out.into()
}

/// Checks the headers of the 101 answer to an upgrade that sent `ws_key`
/// and offered no subprotocol or extension (RFC 6455 4.1).
fn check_upgrade_answer(headers: &http::HeaderMap, ws_key: &str) -> anyhow::Result<()> {
    let single = |name: &str| {
        let mut v = headers.get_all(name).iter();
        match (v.next(), v.next()) {
            (Some(v), None) => v.to_str().ok(),
            _ => None,
        }
    };
    anyhow::ensure!(
        single("upgrade").is_some_and(|u| u.eq_ignore_ascii_case("websocket")),
        "the 101 answer is not a WebSocket upgrade"
    );
    anyhow::ensure!(
        headers
            .get_all(http::header::CONNECTION)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .any(|t| t.trim().eq_ignore_ascii_case("upgrade")),
        "the 101 answer does not name upgrade in Connection"
    );
    anyhow::ensure!(
        single("sec-websocket-accept") == Some(derive_accept_key(ws_key.as_bytes()).as_str()),
        "the agent's Sec-WebSocket-Accept does not match the key sent"
    );
    for (name, what) in [
        ("sec-websocket-protocol", "subprotocol"),
        ("sec-websocket-extensions", "extension"),
    ] {
        anyhow::ensure!(
            !headers.contains_key(name),
            "the agent selected a WebSocket {what} the client did not offer"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upgrade_answers_are_checked() {
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        let answer = |extra: &[(&'static str, &'static str)]| {
            let mut h = http::HeaderMap::new();
            for (k, v) in [
                ("upgrade", "websocket"),
                ("connection", "Upgrade"),
                ("sec-websocket-accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
            ]
            .iter()
            .chain(extra)
            {
                h.append(*k, http::HeaderValue::from_static(v));
            }
            h
        };
        check_upgrade_answer(&answer(&[]), key).unwrap();
        // Other spellings of the same answer.
        let mut h = answer(&[]);
        h.insert("upgrade", http::HeaderValue::from_static("WebSocket"));
        h.insert(
            "connection",
            http::HeaderValue::from_static("keep-alive, upgrade"),
        );
        check_upgrade_answer(&h, key).unwrap();
        let refused = |h: http::HeaderMap, why: &str| {
            let e = check_upgrade_answer(&h, key).unwrap_err().to_string();
            assert!(e.contains(why), "{e}");
        };
        // A subprotocol or an extension the client did not offer.
        refused(
            answer(&[("sec-websocket-protocol", "chat")]),
            "subprotocol the client did not offer",
        );
        refused(
            answer(&[("sec-websocket-extensions", "permessage-deflate")]),
            "extension the client did not offer",
        );
        // No upgrade token in Connection.
        let mut h = answer(&[]);
        h.insert("connection", http::HeaderValue::from_static("keep-alive"));
        refused(h, "Connection");
        let mut h = answer(&[]);
        h.remove("connection");
        refused(h, "Connection");
        // Another protocol, or two Upgrade lines.
        let mut h = answer(&[]);
        h.insert("upgrade", http::HeaderValue::from_static("h2c"));
        refused(h, "not a WebSocket upgrade");
        refused(
            answer(&[("upgrade", "websocket")]),
            "not a WebSocket upgrade",
        );
        // An accept for another key.
        let mut h = answer(&[]);
        h.insert(
            "sec-websocket-accept",
            http::HeaderValue::from_static("AAAAAAAAAAAAAAAAAAAAAAAAAAA="),
        );
        refused(h, "does not match the key sent");
    }

    /// An answer that does not upgrade is read up to [`MAX_REFUSAL_BYTES`]
    /// and no further, and what arrived is kept when the deadline passes or
    /// the body fails. (Regression: the whole answer was collected until
    /// the deadline, and nothing was kept when it passed.)
    #[tokio::test]
    async fn a_refusal_is_read_up_to_its_limit() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use futures_util::StreamExt as _;
        use http_body_util::{Full, StreamBody};
        use hyper::body::Frame;

        type Item = Result<Frame<bytes::Bytes>, &'static str>;
        // Not a divisor of the limit: the last frame is cut.
        const FRAME: usize = 10_000;
        const REASON: &[u8] = br#"{"error":"too many calls in progress for this caller"}"#;
        let far = tokio::time::Instant::now() + Duration::from_secs(10);
        // An endless answer: only the limit is read.
        let pulled = Arc::new(AtomicUsize::new(0));
        let p = pulled.clone();
        let endless = StreamBody::new(futures_util::stream::repeat_with(move || -> Item {
            p.fetch_add(1, Ordering::Relaxed);
            Ok(Frame::data(bytes::Bytes::from_static(&[b'x'; FRAME])))
        }));
        let got = read_prefix(endless, MAX_REFUSAL_BYTES, far).await;
        assert_eq!(got.len(), MAX_REFUSAL_BYTES);
        assert_eq!(
            pulled.load(Ordering::Relaxed),
            MAX_REFUSAL_BYTES.div_ceil(FRAME)
        );
        // An answer still open at the deadline keeps what arrived.
        let held = StreamBody::new(
            futures_util::stream::iter([Ok::<_, &str>(Frame::data(bytes::Bytes::from_static(
                REASON,
            )))])
            .chain(futures_util::stream::pending()),
        );
        let soon = tokio::time::Instant::now() + Duration::from_millis(100);
        assert_eq!(
            &read_prefix(held, MAX_REFUSAL_BYTES, soon).await[..],
            REASON
        );
        // So does an answer cut after its start.
        let cut = StreamBody::new(futures_util::stream::iter([
            Ok(Frame::data(bytes::Bytes::from_static(REASON))),
            Err("cut"),
        ]));
        assert_eq!(&read_prefix(cut, MAX_REFUSAL_BYTES, far).await[..], REASON);
        // A short answer is read whole.
        let short = Full::new(bytes::Bytes::from_static(REASON));
        assert_eq!(
            &read_prefix(short, MAX_REFUSAL_BYTES, far).await[..],
            REASON
        );
    }

    #[test]
    fn resize_is_json() {
        let m: serde_json::Value = serde_json::from_str(&resize_message(120, 40)).unwrap();
        assert_eq!(
            m,
            serde_json::json!({"type": "resize", "cols": 120, "rows": 40})
        );
        // Clamped to the sizes the terminal servers accept.
        let m: serde_json::Value = serde_json::from_str(&resize_message(1500, 65535)).unwrap();
        assert_eq!(
            m,
            serde_json::json!({"type": "resize", "cols": 1000, "rows": 1000})
        );
        let m: serde_json::Value = serde_json::from_str(&resize_message(0, 1000)).unwrap();
        assert_eq!(
            m,
            serde_json::json!({"type": "resize", "cols": 1, "rows": 1000})
        );
        // The RFC 6455 example.
        assert_eq!(
            derive_accept_key(b"dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }
}
