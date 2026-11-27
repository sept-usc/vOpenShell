// SPDX-License-Identifier: Apache-2.0

//! Request routing for the endpoint.
//!
//! - `POST /v1/evidence`: decode `EvidenceRequest` (body at most 4 KiB,
//!   read within 10 s from the control budget; typed, so a second encoding
//!   such as `"include_ccel": false` is a 400), check nonce bounds, wait
//!   at most [`super::EVIDENCE_SLOT_WAIT`] in all for one of the client
//!   IP's turns ([`super::EVIDENCE_REQUESTS_PER_PEER`]) and then for one
//!   of the evidence slots (503 otherwise; the request is not
//!   authenticated, so no slot is kept for the owner), ask attestd for a
//!   bundle bound to this endpoint's SPKI hash (attestd reads and masks
//!   `live` itself), remove the gcp-tdx CC event log unless the request
//!   set `include_ccel` (`strip_unrequested`), and send the bundle with
//!   a reservation in the evidence response budget that lasts until hyper
//!   has written it (no room in the budget or the client IP's share: 503
//!   at once).
//! - `POST /v1/deploy`: see [`super::deploy`].
//! - `GET /v1/status`: `EndpointStatus` (from attestd's ledger tracker;
//!   `deploy_open` also needs the endpoint's deploy gate open).
//! - `/agent/<sandbox>[--<service>][/<rest>][?query]` (any method but
//!   CONNECT): see [`super::agent`].
//! - CONNECT: 405, whatever the target. Anything else: 404 `ApiError`;
//!   wrong method: 405.
//!
//! An upgrade attempt (`super::agent::is_upgrade_attempt`) that is not
//! answered with 101 gets `Connection: close`: hyper keeps such a
//! connection reserved for the upgrade, so it must not carry another
//! request.

use std::convert::Infallible;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::StatusCode;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::{Method, Request, Response};
use serde::Serialize;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, SemaphorePermit};
use vopenshell_protocol::EvidenceBundle;
use vopenshell_protocol::canonical::from_typed_json_slice;
use vopenshell_protocol::endpoint_api::{
    ApiError, EVIDENCE_BUSY, EndpointStatus, EvidenceRequest, PATH_DEPLOY, PATH_EVIDENCE,
    PATH_STATUS,
};

use super::EndpointState;
use super::limits::{
    BodyError, BudgetBody, BudgetPermit, ByteBudget, ConnSlot, PeerLines, collect_body,
    owning_reservation,
};
use crate::facts::LedgerFacts;

/// Maximum `POST /v1/evidence` body.
pub const MAX_EVIDENCE_REQUEST_BYTES: usize = 4096;
/// Time allowed to receive a `POST /v1/evidence` body.
pub const EVIDENCE_BODY_TIMEOUT: Duration = Duration::from_secs(10);

/// The JSON encoding of `body`, without the encoder's spare capacity (an
/// evidence bundle can take megabytes).
fn json_bytes<T: Serialize>(body: &T) -> Bytes {
    let bytes = serde_json::to_vec(body).unwrap_or_else(|_| b"{\"error\":\"encoding\"}".to_vec());
    Bytes::from(bytes.into_boxed_slice())
}

/// A JSON response.
pub fn json_response<T: Serialize>(status: StatusCode, body: &T) -> Response<Full<Bytes>> {
    encoded_json_response(status, json_bytes(body))
}

/// A JSON response whose body is already encoded.
fn encoded_json_response(status: StatusCode, bytes: Bytes) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/json")
        .header(http::header::CACHE_CONTROL, "no-store")
        .body(Full::new(bytes))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

/// An `ApiError` response.
pub fn api_error(status: StatusCode, msg: impl Into<String>) -> Response<Full<Bytes>> {
    json_response(status, &ApiError { error: msg.into() })
}

/// Reads a whole body of at most `limit` bytes within `deadline` and
/// `budget`. The permit holds the bytes' reservation.
pub async fn read_body(
    budget: &ByteBudget,
    headers: &http::HeaderMap,
    body: Incoming,
    limit: usize,
    deadline: Duration,
) -> Result<(Bytes, Option<BudgetPermit>), Response<Full<Bytes>>> {
    if let Some(len) = headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        && len > limit as u64
    {
        return Err(api_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request body too large",
        ));
    }
    collect_body(body, limit, budget, deadline)
        .await
        .map_err(|e| match e {
            BodyError::TooLarge => {
                api_error(StatusCode::PAYLOAD_TOO_LARGE, "request body too large")
            }
            BodyError::Timeout => api_error(
                StatusCode::REQUEST_TIMEOUT,
                "the request body did not arrive in time",
            ),
            BodyError::Busy => api_error(StatusCode::SERVICE_UNAVAILABLE, "busy; retry later"),
            BodyError::Read => {
                api_error(StatusCode::BAD_REQUEST, "could not read the request body")
            }
        })
}

/// Handles one request from `peer` on the connection holding `conn`.
pub async fn handle(
    state: Arc<EndpointState>,
    conn: Arc<ConnSlot>,
    peer: IpAddr,
    req: Request<Incoming>,
) -> Result<Response<BudgetBody>, Infallible> {
    let upgrade_attempt = super::agent::is_upgrade_attempt(&req);
    let mut resp = route(&state, &conn, peer, req).await;
    if upgrade_attempt && resp.status() != StatusCode::SWITCHING_PROTOCOLS {
        resp.headers_mut().insert(
            http::header::CONNECTION,
            http::HeaderValue::from_static("close"),
        );
    }
    Ok(resp)
}

async fn route(
    state: &Arc<EndpointState>,
    conn: &Arc<ConnSlot>,
    peer: IpAddr,
    req: Request<Incoming>,
) -> Response<BudgetBody> {
    if req.method() == Method::CONNECT {
        return api_error(StatusCode::METHOD_NOT_ALLOWED, "CONNECT is not supported")
            .map(BudgetBody::from);
    }
    if req.uri().scheme().is_some() || req.uri().authority().is_some() {
        return api_error(StatusCode::BAD_REQUEST, "use origin-form request targets")
            .map(BudgetBody::from);
    }
    let path = req.uri().path().to_string();
    match (req.method().clone(), path.as_str()) {
        (Method::POST, PATH_EVIDENCE) => evidence(state, peer, req).await.map(BudgetBody::from),
        (Method::POST, PATH_DEPLOY) => super::deploy::handle(state.clone(), req)
            .await
            .map(BudgetBody::from),
        (Method::GET, PATH_STATUS) => status(state).await.map(BudgetBody::from),
        (_, PATH_EVIDENCE | PATH_DEPLOY | PATH_STATUS) => {
            api_error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed").map(BudgetBody::from)
        }
        _ if path == "/agent" || path.starts_with("/agent/") => {
            super::agent::handle(state, conn, peer, req).await
        }
        _ => api_error(StatusCode::NOT_FOUND, "not found").map(BudgetBody::from),
    }
}

async fn status(state: &EndpointState) -> Response<Full<Bytes>> {
    match state.status().await {
        Ok(s) => json_response(
            StatusCode::OK,
            &EndpointStatus {
                platform: s.platform,
                boot_id: s.boot_id,
                phase: s.phase,
                ledger_len: s.ledger_len,
                access: s.access,
                deploy_open: s.deploy_open && state.deploy_gate.is_open(),
                serving_sandbox: s.serving_sandbox,
            },
        ),
        Err(e) => {
            tracing::warn!(error = %e, "status failed");
            api_error(StatusCode::SERVICE_UNAVAILABLE, "attestd unavailable")
        }
    }
}

/// What an evidence request holds while attestd builds its bundle: its
/// client IP's turn and an evidence slot.
type EvidenceSlot<'a> = (OwnedSemaphorePermit, SemaphorePermit<'a>);

/// Waits at most `wait` in all, first for one of `peer`'s turns in
/// `lines`, then for one of `slots`; 503 when either does not come in
/// time ([`EVIDENCE_BUSY`], which the client retries). An IP with all its
/// turns taken waits in its own line, so other IPs' requests wait behind
/// at most that many of its requests however many connections it has.
async fn evidence_slot<'a>(
    lines: &PeerLines,
    slots: &'a Semaphore,
    peer: IpAddr,
    wait: Duration,
) -> Result<EvidenceSlot<'a>, Response<Full<Bytes>>> {
    let deadline = tokio::time::Instant::now() + wait;
    let busy = || api_error(StatusCode::SERVICE_UNAVAILABLE, EVIDENCE_BUSY);
    let closed = || api_error(StatusCode::SERVICE_UNAVAILABLE, "shutting down");
    let turn = match tokio::time::timeout_at(deadline, lines.acquire(peer)).await {
        Ok(Some(turn)) => turn,
        Ok(None) => return Err(closed()),
        Err(_) => return Err(busy()),
    };
    match tokio::time::timeout_at(deadline, slots.acquire()).await {
        Ok(Ok(permit)) => Ok((turn, permit)),
        Ok(Err(_)) => Err(closed()),
        Err(_) => Err(busy()),
    }
}

async fn evidence(
    state: &EndpointState,
    peer: IpAddr,
    req: Request<Incoming>,
) -> Response<Full<Bytes>> {
    let (parts, body) = req.into_parts();
    // The body and its budget reservation are released once the request is
    // parsed, before waiting for an evidence slot.
    let request: EvidenceRequest = {
        let (body, _budget) = match read_body(
            &state.control_budget,
            &parts.headers,
            body,
            MAX_EVIDENCE_REQUEST_BYTES,
            EVIDENCE_BODY_TIMEOUT,
        )
        .await
        {
            Ok(x) => x,
            Err(r) => return r,
        };
        match from_typed_json_slice(&body) {
            Ok(r) => r,
            Err(_) => {
                return api_error(
                    StatusCode::BAD_REQUEST,
                    "body must be {\"nonce_b64\": ...} with an optional \"include_ccel\": true",
                );
            }
        }
    };
    if let Err(e) = vopenshell_protocol::binding::check_nonce(request.nonce_b64.as_slice()) {
        return api_error(StatusCode::BAD_REQUEST, e.to_string());
    }
    let _slot = match evidence_slot(
        &state.evidence_peers,
        &state.evidence_slots,
        peer,
        super::EVIDENCE_SLOT_WAIT,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return r,
    };
    let mut bundle = match state
        .attestd_call(
            state
                .attestd
                .evidence(request.nonce_b64.clone(), state.identity.spki_sha256),
        )
        .await
    {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(error = %format!("{e:#}"), "evidence failed");
            return api_error(StatusCode::SERVICE_UNAVAILABLE, "evidence unavailable");
        }
    };
    strip_unrequested(&mut bundle, &request);
    match LedgerFacts::from_bundle(&bundle) {
        Ok(f) => {
            state.update_facts(f);
        }
        Err(e) => {
            tracing::error!(error = %e, "attestd returned an invalid ledger");
            return api_error(StatusCode::INTERNAL_SERVER_ERROR, "invalid ledger");
        }
    }
    // The response's bytes own their reservation, so it lasts until hyper
    // has written them or the connection is gone. It is taken without
    // waiting: no room is a 503 at once, which holds up no evidence slot.
    let bytes = json_bytes(&bundle);
    match state.evidence_responses.try_reserve(peer, bytes.len()) {
        Ok(permit) => {
            encoded_json_response(StatusCode::OK, owning_reservation(bytes, Some(permit)))
        }
        Err(BodyError::TooLarge) => {
            tracing::error!(
                bytes = bytes.len(),
                "an evidence response is larger than a client's evidence budget"
            );
            api_error(StatusCode::INTERNAL_SERVER_ERROR, "evidence too large")
        }
        Err(_) => api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "too many evidence responses in flight; retry later",
        ),
    }
}

/// Removes from `bundle` what `request` did not ask for: the gcp-tdx CC
/// event log without `include_ccel`. A client that does not know the field
/// refuses a bundle that carries it, so the log goes only to clients that
/// ask. Neither rd nor qd covers the log (the verifier authenticates it by
/// replaying it to the quote's RTMRs), so removing it changes no binding.
fn strip_unrequested(bundle: &mut EvidenceBundle, request: &EvidenceRequest) {
    if !request.include_ccel
        && let Some(tdx) = bundle.tdx.as_mut()
    {
        tdx.ccel_b64 = None;
    }
}

/// A request header read as text: `Ok(None)` if absent, `Ok(Some(text))`
/// if present exactly once with visible ASCII text, and an error if it is
/// present but unusable: a value that is not visible ASCII (HTTP/1 allows
/// other bytes, which `HeaderValue::to_str` refuses), or the header given
/// more than once. Callers for which absence has a meaning must not read a
/// malformed header as absent.
pub(super) fn text_header<'a>(
    headers: &'a http::HeaderMap,
    name: &str,
) -> anyhow::Result<Option<&'a str>> {
    let mut values = headers.get_all(name).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    anyhow::ensure!(values.next().is_none(), "{name} is given more than once");
    value
        .to_str()
        .map(Some)
        .map_err(|_| anyhow::anyhow!("{name} is not visible ASCII"))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::endpoint::auth::tests::sign_call;
    use crate::testing::{owner_key, public};
    use vopenshell_protocol::Digest32;
    use vopenshell_protocol::call::CallKind;
    use vopenshell_protocol::endpoint_api::{HDR_KEY, format_key_header};

    /// An endpoint whose ledger serves sandbox `demo` (the deployment closed
    /// in `access` mode), proxying to a fake service route that records
    /// what reaches it.
    pub(crate) struct AgentFixture {
        pub(crate) _tmp: crate::testing::TempDir,
        pub(crate) _mock: crate::testing::MockAttestd,
        pub(crate) state: Arc<EndpointState>,
        pub(crate) seen: crate::endpoint::proxy::tests::Seen,
    }

    pub(crate) async fn agent_fixture(access: vopenshell_protocol::AccessMode) -> AgentFixture {
        use crate::testing::{ENDPOINT_TOKEN, MockAttestd, TempDir, sample_request};
        let tmp = TempDir::new("ep-routes");
        let mock = MockAttestd::start(tmp.path(), &owner_key(), access);
        std::fs::write(tmp.path().join("endpoint.token"), ENDPOINT_TOKEN).unwrap();
        let seen = crate::endpoint::proxy::tests::Seen::default();
        let service = crate::endpoint::proxy::tests::fake_service(seen.clone()).await;
        let config = crate::endpoint::tests::config(&tmp, &mock, service);
        let (state, _listener) = crate::endpoint::start(config).await.unwrap();
        mock.gateway_ready();
        mock.deploy(&sample_request(access));
        AgentFixture {
            _tmp: tmp,
            _mock: mock,
            state,
            seen,
        }
    }

    /// Sends `head` (the request line and headers, raw bytes) and then
    /// `body`, if any, on an in-memory HTTP/1.1 connection served by
    /// [`handle`], and returns the response status. Without a body the
    /// request stays incomplete, so a response shows that the endpoint
    /// answered before reading the body.
    pub(crate) async fn raw_status(
        state: &Arc<EndpointState>,
        head: &[u8],
        body: Option<&[u8]>,
    ) -> u16 {
        raw_response(state, head, body).await.0
    }

    /// [`raw_status`] with the response head's lowercase header lines.
    pub(crate) async fn raw_response(
        state: &Arc<EndpointState>,
        head: &[u8],
        body: Option<&[u8]>,
    ) -> (u16, String) {
        use hyper_util::rt::TokioIo;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let (mut io, server) = tokio::io::duplex(1 << 16);
        let state = state.clone();
        let svc = hyper::service::service_fn(move |req| {
            let state = state.clone();
            async move {
                handle(
                    state,
                    Arc::new(ConnSlot::detached()),
                    IpAddr::from([127, 0, 0, 1]),
                    req,
                )
                .await
            }
        });
        tokio::spawn(async move {
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(server), svc)
                .with_upgrades()
                .await;
        });
        io.write_all(head).await.unwrap();
        if let Some(body) = body {
            io.write_all(body).await.unwrap();
        }
        let read = async {
            let mut buf = Vec::new();
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                let mut chunk = [0u8; 1024];
                let n = io.read(&mut chunk).await.unwrap();
                assert!(n > 0, "connection closed before the response");
                buf.extend_from_slice(&chunk[..n]);
            }
            let text = String::from_utf8_lossy(&buf).into_owned();
            let status = text.split(' ').nth(1).unwrap().parse().unwrap();
            (status, text.to_ascii_lowercase())
        };
        tokio::time::timeout(Duration::from_secs(10), read)
            .await
            .expect("no response in time")
    }

    /// A raw request head for `POST path` with the given header lines
    /// (raw bytes, each without its CRLF) and a 2-byte body announced.
    pub(crate) fn head(path: &str, lines: &[&[u8]]) -> Vec<u8> {
        let mut h = format!("POST {path} HTTP/1.1\r\nhost: vopenshell\r\n").into_bytes();
        for l in lines {
            h.extend_from_slice(l);
            h.extend_from_slice(b"\r\n");
        }
        h.extend_from_slice(b"content-length: 2\r\n\r\n");
        h
    }

    /// The owner-signed v2 header lines for `POST path` with body `hi`.
    pub(crate) fn owner_signed(spki: &Digest32, path: &str) -> Vec<Vec<u8>> {
        sign_call(
            &owner_key(),
            CallKind::Request,
            "POST",
            path,
            b"hi",
            crate::now_unix(),
            spki,
        )
        .into_iter()
        .map(|(k, v)| format!("{k}: {v}").into_bytes())
        .collect()
    }

    /// Regression: a malformed `x-vos-key` was read as absent, which
    /// selects the owner key, so an owner-signed call with a key selector
    /// that is not visible ASCII (a raw byte HTTP/1 accepts and
    /// `HeaderValue::to_str` refuses) was authorized as the owner. Every
    /// malformed or repeated signature header is refused with 401 before
    /// the body is read; only an absent `x-vos-key` selects the owner key.
    /// Public mode still ignores the signature headers.
    #[tokio::test]
    async fn malformed_signature_headers_are_refused_before_the_body() {
        use vopenshell_protocol::AccessMode;
        let fx = agent_fixture(AccessMode::Restricted).await;
        let spki = fx.state.identity.spki_sha256;
        let forwarded = || fx.seen.lock().unwrap().len();
        let refs = |v: &[Vec<u8>]| -> Vec<Vec<u8>> { v.to_vec() };
        let send = |lines: Vec<Vec<u8>>, path: String, body: Option<&'static [u8]>| {
            let state = fx.state.clone();
            async move {
                let lines: Vec<&[u8]> = lines.iter().map(Vec::as_slice).collect();
                raw_status(&state, &head(&path, &lines), body).await
            }
        };

        // Control: absent x-vos-key, owner-signed: forwarded.
        let path = "/agent/demo/run?case=absent".to_string();
        let status = send(owner_signed(&spki, &path), path, Some(b"hi")).await;
        assert_eq!((status, forwarded()), (201, 1));

        // The reviewer's case: owner-signed, complete body, key selector
        // `\x80`: refused, nothing forwarded.
        let path = "/agent/demo/run?case=raw-byte".to_string();
        let mut lines = owner_signed(&spki, &path);
        lines.push(b"x-vos-key: \x80".to_vec());
        let status = send(lines, path, Some(b"hi")).await;
        assert_eq!((status, forwarded()), (401, 1));

        // Malformed or repeated selectors, each owner-signed, with the
        // body withheld: answered (401) without waiting for the body.
        let owner_b64 = format_key_header(&public(&owner_key()));
        let owner_line = format!("{HDR_KEY}: {owner_b64}").into_bytes();
        let short = format!(
            "{HDR_KEY}: {}",
            vopenshell_protocol::bytes::b64_encode(&[7u8; 31])
        )
        .into_bytes();
        let cases: Vec<(&str, Vec<Vec<u8>>)> = vec![
            ("raw byte", vec![b"x-vos-key: \x80".to_vec()]),
            (
                "raw bytes around a key",
                vec![b"x-vos-key: \xffAAAA\xfe".to_vec()],
            ),
            ("not base64", vec![b"x-vos-key: not base64!".to_vec()]),
            ("wrong length", vec![short.clone()]),
            ("empty", vec![b"x-vos-key: ".to_vec()]),
            ("repeated", vec![owner_line.clone(), owner_line.clone()]),
        ];
        for (i, (what, extra)) in cases.iter().enumerate() {
            let path = format!("/agent/demo/run?case={i}");
            let mut lines = owner_signed(&spki, &path);
            lines.extend(refs(extra));
            let status = send(lines, path, None).await;
            assert_eq!(status, 401, "{what}");
        }
        // The same for each malformed or repeated signature header.
        let path = "/agent/demo/run?case=each".to_string();
        let signed = owner_signed(&spki, &path);
        for i in 0..signed.len() {
            let name = String::from_utf8_lossy(&signed[i])
                .split(':')
                .next()
                .unwrap()
                .to_string();
            let mut raw = signed.clone();
            raw[i] = format!("{name}: \x7f").into_bytes();
            raw[i].pop();
            raw[i].push(0x80);
            assert_eq!(send(raw, path.clone(), None).await, 401, "raw {name}");
            let mut repeated = signed.clone();
            repeated.push(signed[i].clone());
            assert_eq!(
                send(repeated, path.clone(), None).await,
                401,
                "repeated {name}"
            );
        }
        assert_eq!(forwarded(), 1);
        // An explicit owner key once is still accepted.
        let path = "/agent/demo/run?case=explicit".to_string();
        let mut lines = owner_signed(&spki, &path);
        lines.push(owner_line);
        let status = send(lines, path, Some(b"hi")).await;
        assert_eq!((status, forwarded()), (201, 2));

        // Public mode takes no signature: the headers are ignored and
        // stripped.
        let fx = agent_fixture(AccessMode::Public).await;
        let lines: [&[u8]; 2] = [b"x-vos-key: \x80", b"x-vos-ts: \x80"];
        let status = raw_status(&fx.state, &head("/agent/demo/run", &lines), Some(b"hi")).await;
        assert_eq!(status, 201);
        let seen = fx.seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert!(seen[0].2.keys().all(|k| !k.as_str().starts_with("x-vos-")));
    }

    /// CONNECT is 405 for any target and closes the connection; a request
    /// for an undeclared route of a serving sandbox is 404 before the
    /// body.
    #[tokio::test]
    async fn connect_and_undeclared_routes() {
        use vopenshell_protocol::AccessMode;
        let fx = agent_fixture(AccessMode::Public).await;
        for target in ["/agent/demo/", "127.0.0.1:443", "/v1/status"] {
            let head = format!("CONNECT {target} HTTP/1.1\r\nhost: x\r\n\r\n");
            let (status, text) = raw_response(&fx.state, head.as_bytes(), None).await;
            assert_eq!(status, 405, "{target}");
            assert!(text.contains("connection: close"), "{text}");
        }
        // Only the admitted routes (here the default one) are served.
        for path in [
            "/agent/demo--term/run",
            "/agent/demo--x",
            "/agent/demo---x/run",
        ] {
            let status = raw_status(&fx.state, &head(path, &[]), None).await;
            assert_eq!(status, 404, "{path}");
        }
        assert!(fx.seen.lock().unwrap().is_empty());
        let status = raw_status(&fx.state, &head("/agent/demo/run", &[]), Some(b"hi")).await;
        assert_eq!(status, 201);
    }

    #[test]
    fn text_header_tells_absent_from_malformed() {
        use http::{HeaderMap, HeaderValue};
        let mut h = HeaderMap::new();
        assert_eq!(text_header(&h, HDR_KEY).unwrap(), None);
        h.insert(HDR_KEY, HeaderValue::from_static("abc"));
        assert_eq!(text_header(&h, HDR_KEY).unwrap(), Some("abc"));
        h.insert(HDR_KEY, HeaderValue::from_static(""));
        assert_eq!(text_header(&h, HDR_KEY).unwrap(), Some(""));
        h.insert(HDR_KEY, HeaderValue::from_bytes(b"a\x80").unwrap());
        let e = text_header(&h, HDR_KEY).unwrap_err().to_string();
        assert!(e.contains("not visible ASCII"), "{e}");
        h.insert(HDR_KEY, HeaderValue::from_static("abc"));
        h.append(HDR_KEY, HeaderValue::from_static("abc"));
        let e = text_header(&h, HDR_KEY).unwrap_err().to_string();
        assert!(e.contains("more than once"), "{e}");
    }

    #[tokio::test]
    async fn evidence_slot_wait_is_bounded() {
        let lines = PeerLines::new(2);
        let ip = IpAddr::from([192, 0, 2, 1]);
        let short = Duration::from_millis(50);
        let slots = Semaphore::new(1);
        let held = evidence_slot(&lines, &slots, ip, short).await.unwrap();
        // All slots busy: 503 after the wait instead of queueing forever.
        let start = tokio::time::Instant::now();
        let r = evidence_slot(&lines, &slots, ip, short).await.unwrap_err();
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(start.elapsed() < Duration::from_secs(5));
        // The text the client retries, and only on this answer.
        assert_eq!(api_error_text(r).await, EVIDENCE_BUSY);
        // A slot freed during the wait is taken.
        let waiter = evidence_slot(&lines, &slots, ip, Duration::from_secs(5));
        let release = async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            drop(held);
        };
        let (got, ()) = tokio::join!(waiter, release);
        let got = got.unwrap();
        // With both of the IP's turns taken (by `got` and `other`), its
        // next request gets 503 after the wait, although slots are free.
        let more = Semaphore::new(4);
        let other = evidence_slot(&lines, &more, ip, short).await.unwrap();
        let r = evidence_slot(&lines, &more, ip, short).await.unwrap_err();
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(api_error_text(r).await, EVIDENCE_BUSY);
        assert_eq!(more.available_permits(), 3);
        drop((got, other));
        // A closed semaphore (shutdown) is a 503 too, but not a busy one:
        // the client does not retry it.
        let closed = Semaphore::new(1);
        closed.close();
        let r = evidence_slot(&lines, &closed, ip, short).await.unwrap_err();
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(api_error_text(r).await, "shutting down");
    }

    /// The CC event log in a gcp-tdx bundle reaches only a client that
    /// asked for it with `include_ccel: true`; without the field the
    /// bundle is what an older client can parse, and an explicit `false`
    /// is refused as a second encoding.
    #[tokio::test]
    async fn the_cc_event_log_goes_only_to_clients_that_ask() {
        use crate::integration_tests::TestClient;
        use crate::testing::{ENDPOINT_TOKEN, MockAttestd, TempDir};
        use vopenshell_protocol::{AccessMode, Base64Bytes, Platform};
        let tmp = TempDir::new("ep-ccel");
        let mock = MockAttestd::start_on(
            tmp.path(),
            &owner_key(),
            AccessMode::Public,
            Platform::GcpTdx,
        );
        let log = b"a CC event log".to_vec();
        mock.state.lock().unwrap().tdx_ccel = Some(log.clone());
        std::fs::write(tmp.path().join("endpoint.token"), ENDPOINT_TOKEN).unwrap();
        let service = crate::endpoint::proxy::tests::fake_service(Default::default()).await;
        let config = crate::endpoint::tests::config(&tmp, &mock, service);
        let (state, listener) = crate::endpoint::start(config).await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(crate::endpoint::serve(state.clone(), listener));
        let mut c = TestClient::connect(addr).await;
        let nonce = Base64Bytes(vec![0x5a; 32]);
        let mut ask = async |body: serde_json::Value| {
            let (code, bytes) = c
                .call("POST", PATH_EVIDENCE, &[], Bytes::from(body.to_string()))
                .await;
            let bundle = (code == 200).then(|| {
                // The client's parse: typed, unknown fields refused.
                let b: EvidenceBundle = from_typed_json_slice(&bytes).unwrap();
                b.check_shape().unwrap();
                b
            });
            (code, bundle)
        };
        // Without the field: the log is removed.
        let (code, b) = ask(serde_json::json!({ "nonce_b64": nonce })).await;
        assert_eq!(code, 200);
        let b = b.unwrap();
        assert_eq!(b.platform, Platform::GcpTdx);
        let tdx = b.tdx.unwrap();
        assert_eq!(tdx.ccel_b64, None);
        assert!(!tdx.quote_b64.is_empty());
        // With it: the log as attestd sent it.
        let (code, b) = ask(serde_json::json!({ "nonce_b64": nonce, "include_ccel": true })).await;
        assert_eq!(code, 200);
        assert_eq!(b.unwrap().tdx.unwrap().ccel_b64, Some(Base64Bytes(log)));
        // An explicit false, or another type: 400, and attestd is not asked.
        let calls = mock.state.lock().unwrap().evidence_calls;
        for bad in [
            serde_json::json!({ "nonce_b64": nonce, "include_ccel": false }),
            serde_json::json!({ "nonce_b64": nonce, "include_ccel": "true" }),
            serde_json::json!({ "nonce_b64": nonce, "include_ccel": null }),
            serde_json::json!([nonce, true]),
        ] {
            assert_eq!(ask(bad.clone()).await.0, 400, "{bad}");
        }
        assert_eq!(mock.state.lock().unwrap().evidence_calls, calls);
    }

    /// Only the CC event log is removed, and only when it was not asked for.
    #[test]
    fn strip_unrequested_removes_only_the_unrequested_log() {
        let tdx_bundle = |ccel: Option<Vec<u8>>| {
            let mut b = crate::testing::bundle_with(vec![]);
            b.platform = vopenshell_protocol::Platform::GcpTdx;
            b.mock = None;
            b.tdx = Some(vopenshell_protocol::TdxEvidence {
                quote_b64: vopenshell_protocol::Base64Bytes(vec![1; 8]),
                ccel_b64: ccel.map(vopenshell_protocol::Base64Bytes),
            });
            b
        };
        let request = |include_ccel| EvidenceRequest {
            nonce_b64: vopenshell_protocol::Base64Bytes(vec![0; 16]),
            include_ccel,
        };
        let mut b = tdx_bundle(Some(vec![2; 4]));
        strip_unrequested(&mut b, &request(true));
        assert_eq!(b, tdx_bundle(Some(vec![2; 4])));
        strip_unrequested(&mut b, &request(false));
        assert_eq!(b, tdx_bundle(None));
        // A bundle without a TDX section is left as it is.
        let mut m = crate::testing::bundle_with(vec![]);
        let before = m.clone();
        strip_unrequested(&mut m, &request(false));
        assert_eq!(m, before);
    }

    /// The `error` text of an `ApiError` response.
    async fn api_error_text(r: Response<Full<Bytes>>) -> String {
        use http_body_util::BodyExt as _;
        let body = r.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice::<ApiError>(&body).unwrap().error
    }

    /// Regression (audit A19): evidence requests waited for the slots in
    /// one queue, so one client IP with many connections could keep that
    /// queue longer than the wait, and every other client's evidence
    /// request (the owner's before each call or deploy included) got 503.
    /// Now an IP waits for or holds at most its turns; its other requests
    /// wait in its own line, and another IP's request is served next.
    #[tokio::test]
    async fn one_ip_cannot_fill_the_evidence_queue() {
        let lines = Arc::new(PeerLines::new(super::super::EVIDENCE_REQUESTS_PER_PEER));
        let slots = Arc::new(Semaphore::new(super::super::MAX_CONCURRENT_EVIDENCE));
        let flood = IpAddr::from([192, 0, 2, 1]);
        let owner = IpAddr::from([192, 0, 2, 2]);
        let wait = Duration::from_secs(2);
        // The flooding IP holds both slots...
        let a = evidence_slot(&lines, &slots, flood, wait).await.unwrap();
        let b = evidence_slot(&lines, &slots, flood, wait).await.unwrap();
        // ...and sends 30 more, each holding its slot for long once it
        // has one.
        let queued: Vec<_> = (0..30)
            .map(|_| {
                let (lines, slots) = (lines.clone(), slots.clone());
                tokio::spawn(async move {
                    if let Ok(_held) = evidence_slot(&lines, &slots, flood, wait).await {
                        tokio::time::sleep(Duration::from_secs(60)).await;
                    }
                })
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(50)).await;
        // A slot freed now goes to the other IP, not to the 30.
        let release = async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            drop(a);
        };
        let (got, ()) = tokio::join!(evidence_slot(&lines, &slots, owner, wait), release);
        assert!(
            got.is_ok(),
            "another IP's request waited behind the flooding IP's queue"
        );
        drop((got, b));
        for t in queued {
            t.abort();
        }
    }
}
