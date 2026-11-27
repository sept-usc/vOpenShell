// SPDX-License-Identifier: Apache-2.0

//! `/agent/<sandbox>[--<service>]/<rest>` (design D.3, D.5, D.6, D.9, D.10).
//!
//! The checks run in this order, and each refusal is answered before the
//! body is read:
//! 1. route: the target parses (`parse_agent_target`, byte-exact, no
//!    percent-decoding), else 404;
//! 2. serving: the ledger is not faulted (503) and the sandbox is the
//!    serving one (the admitted sandbox once CLOSED is recorded; none
//!    before, none after a FAULT), else 404;
//! 3. declared route: the route is one of the admitted spec's routes
//!    (`SandboxSpec::services`), else 404;
//! 4. classification ([`classify`]): HTTP/1.1 only (505); a `Connection`
//!    header of more than `proxy::MAX_CONNECTION_TOKENS` elements is 400;
//!    a request is an upgrade attempt if it has an `Upgrade` header or an
//!    `upgrade` token in `Connection` (CONNECT is refused with 405 before
//!    routing), and an upgrade attempt is accepted only as an exact
//!    WebSocket upgrade (400 otherwise); everything else is a call;
//! 5. a WebSocket upgrade needs a route declared with `websocket` (403);
//! 6. restricted mode: the v2 signature headers
//!    ([`super::auth::read_headers`]; malformed or missing headers 401), the framing of a call (`Transfer-Encoding` 400,
//!    `Content-Length` present and equal to `x-vos-body-len`, else 400; a
//!    declared length above the route's `max_request_bytes` 413), the
//!    timestamp's skew, the key allowed by the ledger, the signature
//!    (401), a connection proof `x-vos-conn-sig` if present (design
//!    D.5.1: malformed, repeated, on an upgrade or an unsigned request, on
//!    a connection without an exporter value, or not verifying with the
//!    call's key over this connection's exporter value: 401), and the
//!    replay cache (401, or 503 when full). A signed call on a connection
//!    bound to another key is 401. A call with no signature header at all
//!    is accepted on a connection bound to a key the ledger allows: it
//!    counts for that key and is framed like a public call (a declared
//!    length above the route's limit is 413). A WebSocket upgrade always
//!    needs its own signature.
//!    Public mode:
//!    `Content-Length` above the route's limit is 413; signature headers
//!    are not read (every request counts for its client IP);
//! 7. activity slots ([`super::activity`]), else 503;
//! 8. the body and the gateway: a signed call with a valid connection
//!    proof binds the connection to its key (if it is not bound yet) when
//!    it is forwarded, and the answer to
//!    a call by the bound key carries `x-vos-conn-key`; a signed body of at most
//!    `MAX_BUFFERED_REQUEST_BYTES` is read whole and must hash to the
//!    signed SHA-256 before anything is forwarded (an empty one must
//!    declare SHA-256 of nothing); a larger one and every public body is
//!    streamed ([`super::stream::ForwardBody`]). The response streams back
//!    ([`super::stream::StreamBody`]); a WebSocket upgrade becomes a
//!    session ([`super::relay`]) once the gateway answered 101.

use std::net::IpAddr;
use std::sync::Arc;

use bytes::Bytes;
use http::header::{self, HeaderValue};
use http::{StatusCode, Version};
use http_body_util::{BodyExt as _, Empty, Full};
use hyper::body::{Body as _, Incoming};
use hyper::{Method, Request, Response};
use tokio::time::Instant;
use vopenshell_protocol::call::CallKind;
use vopenshell_protocol::deploy::ServiceSpec;
use vopenshell_protocol::endpoint_api::{
    HDR_CONN_KEY, HDR_CONN_SIG, format_key_header, parse_agent_target,
};
use vopenshell_protocol::{Digest32, sha256};

use super::EndpointState;
use super::activity::{ActivityRequest, ActivitySlot, Caller};
use super::auth::{CallRefusal, check_call, check_conn_proof, read_headers};
use super::limits::{
    BodyError, BudgetBody, ConnSlot, Meter, ProgressFloor, ReplayError, owning_reservation,
};
use super::proxy::{self, Forward, GatewayBody, MAX_BUFFERED_REQUEST_BYTES, ProxyError, ResetFlag};
use super::relay::{self, Session, SessionHold, SessionLimits};
use super::routes::{api_error, text_header};
use super::stream::{Coalesce, FailureSlot, ForwardBody, ForwardPlan, StreamBody, StreamLimits};
use crate::facts::LedgerFacts;

fn refuse(status: StatusCode, msg: &str) -> Response<BudgetBody> {
    api_error(status, msg).map(BudgetBody::from)
}

/// True if `name` lists `token` (comma-separated, case-insensitive) in
/// any of its values.
fn lists_token(headers: &http::HeaderMap, name: header::HeaderName, token: &str) -> bool {
    headers.get_all(name).iter().any(|v| {
        v.to_str()
            .is_ok_and(|s| s.split(',').any(|t| t.trim().eq_ignore_ascii_case(token)))
    })
}

/// True for an upgrade attempt: an `Upgrade` header, an `upgrade` token in
/// `Connection`, or CONNECT (design D.6.1). hyper hands such a connection
/// over after a 101; every other answer to one closes the connection.
pub fn is_upgrade_attempt<B>(req: &Request<B>) -> bool {
    req.method() == Method::CONNECT
        || req.headers().contains_key(header::UPGRADE)
        || lists_token(req.headers(), header::CONNECTION, "upgrade")
}

/// Classifies an `/agent` request (design D.6.1): a call, or an exact
/// WebSocket upgrade (HTTP/1.1, GET, one `Upgrade: websocket`, `upgrade`
/// in `Connection`, one `Sec-WebSocket-Version: 13`, one valid
/// `Sec-WebSocket-Key`, no body framing). Anything else is refused, and so
/// is a `Connection` header of more than `proxy::MAX_CONNECTION_TOKENS`
/// elements.
pub fn classify<B>(req: &Request<B>) -> Result<CallKind, (StatusCode, &'static str)> {
    if req.version() != Version::HTTP_11 {
        return Err((
            StatusCode::HTTP_VERSION_NOT_SUPPORTED,
            "agent routes need HTTP/1.1",
        ));
    }
    if !proxy::connection_within(req.headers(), proxy::MAX_CONNECTION_TOKENS) {
        return Err((
            StatusCode::BAD_REQUEST,
            "the Connection header lists too many elements",
        ));
    }
    if !is_upgrade_attempt(req) {
        return Ok(CallKind::Request);
    }
    let h = req.headers();
    let bad = Err((
        StatusCode::BAD_REQUEST,
        "only a WebSocket upgrade (GET, Upgrade: websocket, Sec-WebSocket-Version: 13) is accepted",
    ));
    let single = |name: &str| {
        let mut values = h.get_all(name).iter();
        match (values.next(), values.next()) {
            (Some(v), None) => v.to_str().ok(),
            _ => None,
        }
    };
    let key_ok = single("sec-websocket-key").is_some_and(|k| {
        k.len() == 24 && vopenshell_protocol::bytes::b64_decode(k).is_ok_and(|raw| raw.len() == 16)
    });
    let content_length_ok = match h.get_all(header::CONTENT_LENGTH).iter().next() {
        None => true,
        Some(v) => v.as_bytes() == b"0",
    };
    if req.method() != Method::GET
        || !single("upgrade").is_some_and(|u| u.eq_ignore_ascii_case("websocket"))
        || !lists_token(h, header::CONNECTION, "upgrade")
        || single("sec-websocket-version") != Some("13")
        || !key_ok
        || !content_length_ok
        || h.contains_key(header::TRANSFER_ENCODING)
    {
        return bad;
    }
    Ok(CallKind::Websocket)
}

/// How a request was authorized.
#[derive(Debug, Clone)]
struct Authorized {
    /// Whose activity slots it uses.
    caller: Caller,
    /// `x-vos-caller` for the agent (restricted mode).
    caller_header: Option<String>,
    /// The signed body (restricted mode, a signed request).
    signed_body: Option<(u64, Digest32)>,
    /// The key a forwarded call binds its connection to (restricted mode,
    /// a signed call; design D.5.1).
    bind: Option<[u8; 32]>,
}

/// Step 6 of the module docs. `Err` is the refusal.
fn authorize(
    state: &EndpointState,
    conn: &ConnSlot,
    facts: &LedgerFacts,
    req: &Request<Incoming>,
    kind: CallKind,
    route: &ServiceSpec,
    peer: IpAddr,
) -> Result<Authorized, Box<Response<BudgetBody>>> {
    let refuse = |status: StatusCode, msg: &str| Box::new(refuse(status, msg));
    // The target as received, as `handle` routed it.
    let path_and_query = req.uri().path_and_query().map_or("/", |p| p.as_str());
    let owner = facts.owner_pubkey;
    let spki = state.identity.spki_sha256;
    let now = crate::now_unix();
    let headers = req.headers();
    if !facts.access.requires_signature() {
        if kind == CallKind::Request
            && let Some(len) = req.body().size_hint().exact()
            && len > route.max_request_bytes
        {
            return Err(refuse(
                StatusCode::PAYLOAD_TOO_LARGE,
                "the request body exceeds this route's limit",
            ));
        }
        // Public mode reads no signature: every request counts for its
        // client IP, the owner's as anyone's.
        return Ok(Authorized {
            caller: Caller::Public(peer),
            caller_header: None,
            signed_body: None,
            bind: None,
        });
    }
    let unauthorized = |msg: &str| refuse(StatusCode::UNAUTHORIZED, msg);
    // Design D.5.1: a connection proof, if present (once, well-formed),
    // must be valid; a malformed or repeated one is refused, never read as
    // absent.
    let conn_sig = match text_header(headers, HDR_CONN_SIG) {
        Ok(v) => v,
        Err(e) => {
            tracing::info!(error = %e, "agent call rejected: malformed connection proof");
            return Err(unauthorized("a valid connection proof is required"));
        }
    };
    let h = match read_headers(headers, &owner) {
        Ok(Some(h)) => h,
        Ok(None) if conn_sig.is_some() => {
            return Err(unauthorized("a connection proof needs a signed call"));
        }
        Ok(None) => {
            // Design D.5.1: no signature header at all, on a connection
            // a signed call of an allowed key with a valid connection proof
            // has bound. The ledger's
            // callers cannot change after CLOSED; the check is repeated
            // so the rule does not depend on that.
            let Some(key) = conn
                .bound_key()
                .filter(|k| kind == CallKind::Request && facts.tracker.call_key_allowed(k))
            else {
                return Err(unauthorized("a valid call signature is required"));
            };
            if let Some(len) = req.body().size_hint().exact()
                && len > route.max_request_bytes
            {
                return Err(refuse(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "the request body exceeds this route's limit",
                ));
            }
            return Ok(Authorized {
                caller: Caller::Key(key),
                caller_header: Some(format_key_header(&key)),
                signed_body: None,
                bind: None,
            });
        }
        Err(e) => {
            tracing::info!(error = %e, "agent call rejected before the body");
            return Err(unauthorized("a valid call signature is required"));
        }
    };
    if conn.bound_key().is_some_and(|k| k != h.key) {
        tracing::info!("agent call rejected: the connection is bound to another key");
        return Err(unauthorized(
            "this connection is bound to another caller key; open a new connection",
        ));
    }
    if kind == CallKind::Request {
        if headers.contains_key(header::TRANSFER_ENCODING) {
            return Err(refuse(
                StatusCode::BAD_REQUEST,
                "a signed call must not use Transfer-Encoding; send Content-Length",
            ));
        }
        let declared = text_header(headers, header::CONTENT_LENGTH.as_str())
            .ok()
            .flatten()
            .and_then(|v| vopenshell_protocol::call::parse_body_len(v).ok());
        if declared != Some(h.body_len) {
            return Err(refuse(
                StatusCode::BAD_REQUEST,
                "a signed call needs Content-Length equal to x-vos-body-len",
            ));
        }
        if h.body_len > route.max_request_bytes {
            return Err(refuse(
                StatusCode::PAYLOAD_TOO_LARGE,
                "the request body exceeds this route's limit",
            ));
        }
    }
    match check_call(
        &h,
        &facts.tracker,
        kind,
        req.method().as_str(),
        path_and_query,
        &spki,
        now,
    ) {
        Ok(()) => {}
        Err(CallRefusal::Expired) => {
            tracing::info!("agent call rejected: the timestamp is outside the allowed skew");
            return Err(unauthorized("the call signature expired; sign a new one"));
        }
        Err(CallRefusal::KeyNotAllowed) => {
            tracing::info!("agent call rejected: the key is not allowed to call agents");
            return Err(unauthorized("a valid call signature is required"));
        }
        Err(CallRefusal::BadSignature(e)) => {
            tracing::info!(error = %e, "agent call rejected");
            return Err(unauthorized("a valid call signature is required"));
        }
    }
    // Design D.5.1: only a call (never an upgrade) binds, and only with a
    // valid proof by the same key over this connection's exporter value.
    // Checked before the replay cache, so a refusal here leaves no state.
    let bind = match conn_sig {
        None => None,
        Some(_) if kind != CallKind::Request => {
            return Err(unauthorized(
                "a WebSocket upgrade takes no connection proof",
            ));
        }
        Some(v) => match check_conn_proof(v, &h.key, &spki, conn.exporter().as_ref()) {
            Ok(()) => Some(h.key),
            Err(e) => {
                tracing::info!(error = %format!("{e:#}"), "agent call rejected: connection proof");
                return Err(unauthorized("a valid connection proof is required"));
            }
        },
    };
    match admit(state, &h.key, &h.sig, h.ts, now) {
        Ok(()) => {}
        Err(ReplayError::Replayed) => {
            tracing::info!("agent call rejected: replayed signature");
            return Err(unauthorized(
                "this signed request was already used; sign a new one",
            ));
        }
        Err(ReplayError::Expired) => {
            return Err(unauthorized("the call signature expired; sign a new one"));
        }
        Err(ReplayError::Full) => {
            return Err(refuse(
                StatusCode::SERVICE_UNAVAILABLE,
                "too many calls; retry later",
            ));
        }
    }
    Ok(Authorized {
        caller: Caller::Key(h.key),
        caller_header: Some(format_key_header(&h.key)),
        signed_body: Some((h.body_len, h.body_sha256)),
        bind,
    })
}

fn admit(
    state: &EndpointState,
    key: &[u8; 32],
    sig: &[u8; 64],
    ts: u64,
    now: u64,
) -> Result<(), ReplayError> {
    state
        .replay
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .admit(*key, *sig, ts, now)
}

/// With per-caller isolation, refuses (403) a request for `sandbox` from
/// anyone but the caller key it belongs to
/// ([`vopenshell_protocol::LedgerTracker::sandbox_of`]). Without it, every
/// authorized caller reaches the one sandbox.
fn check_own_sandbox(
    tracker: &vopenshell_protocol::LedgerTracker,
    caller: &Caller,
    sandbox: &str,
) -> Result<(), Box<Response<BudgetBody>>> {
    if !tracker.is_per_caller() {
        return Ok(());
    }
    let own = match caller {
        Caller::Key(key) => tracker.sandbox_of(key),
        Caller::Public(_) => None,
    };
    if own.as_deref() == Some(sandbox) {
        return Ok(());
    }
    tracing::info!(%sandbox, "agent request refused: the sandbox belongs to another caller");
    Err(Box::new(refuse(
        StatusCode::FORBIDDEN,
        "this sandbox belongs to another caller",
    )))
}

/// What the rest of a request needs once the ledger facts are dropped.
struct Prepared {
    sandbox: String,
    service: String,
    forward: String,
    route: ServiceSpec,
    kind: CallKind,
    auth: Authorized,
}

/// Handles one `/agent` request from `peer` on connection `conn`.
pub async fn handle(
    state: &Arc<EndpointState>,
    conn: &Arc<ConnSlot>,
    peer: IpAddr,
    req: Request<Incoming>,
) -> Response<BudgetBody> {
    let deadline = Instant::now() + state.config.limits.call;
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let Some(target) = parse_agent_target(&path_and_query) else {
        return refuse(StatusCode::NOT_FOUND, "not found");
    };
    let facts = match state.fresh_facts().await {
        Ok(f) => f,
        Err(e) => {
            tracing::warn!(error = %format!("{e:#}"), "ledger facts unavailable");
            return refuse(StatusCode::SERVICE_UNAVAILABLE, "attestd unavailable");
        }
    };
    if facts.tracker.is_faulted() {
        return refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "the deployment has faulted",
        );
    }
    let Some(spec) = facts.tracker.serving_spec(target.sandbox) else {
        return refuse(StatusCode::NOT_FOUND, "no such sandbox");
    };
    let Some(route) = spec.route(target.route_name()).cloned() else {
        return refuse(StatusCode::NOT_FOUND, "no such route");
    };
    let kind = match classify(&req) {
        Ok(k) => k,
        Err((status, msg)) => return refuse(status, msg),
    };
    if kind == CallKind::Websocket && !route.websocket {
        return refuse(
            StatusCode::FORBIDDEN,
            "this route does not accept WebSocket sessions",
        );
    }
    let auth = match authorize(state, conn, &facts, &req, kind, &route, peer) {
        Ok(a) => a,
        Err(r) => return *r,
    };
    // Per-caller isolation: the authenticated key reaches its own sandbox
    // only. Every way into a sandbox (calls, named routes, WebSocket
    // sessions and terminals, reconnects) is a request through here,
    // authenticated either by its own signature over its full path or, for
    // a later unsigned request, by the key its connection is bound to, so
    // this one check covers them all; nothing below picks the sandbox
    // again.
    if let Err(r) = check_own_sandbox(&facts.tracker, &auth.caller, target.sandbox) {
        return *r;
    }
    let p = Prepared {
        sandbox: target.sandbox.to_string(),
        service: target.route_name().to_string(),
        forward: target.forward.clone(),
        route,
        kind,
        auth,
    };
    // No replayed ledger is held while the call runs.
    drop(facts);
    // A route's sessions count per sandbox: with per-caller isolation one
    // caller's sessions never use up another's.
    let route_key = format!("{}--{}", p.sandbox, p.service);
    let slot = match state.activity.try_acquire(&ActivityRequest {
        caller: p.auth.caller,
        route: &route_key,
        session: (p.kind == CallKind::Websocket).then_some(p.route.max_sessions),
    }) {
        Ok(s) => s,
        Err(full) => {
            tracing::info!(?full, sandbox = %p.sandbox, "agent request refused: activity slots full");
            return refuse(StatusCode::SERVICE_UNAVAILABLE, full.reason());
        }
    };
    match p.kind {
        CallKind::Request => call(state, conn, peer, req, &p, slot, deadline).await,
        CallKind::Websocket => session(state, conn, peer, req, &p, slot, deadline).await,
    }
}

fn empty() -> GatewayBody {
    Empty::<Bytes>::new().map_err(|e| match e {}).boxed_unsync()
}

fn full(b: Bytes) -> GatewayBody {
    Full::new(b).map_err(|e| match e {}).boxed_unsync()
}

fn stream_limits(state: &EndpointState, deadline: Instant) -> StreamLimits {
    let l = &state.config.limits;
    StreamLimits {
        coalesce: Coalesce {
            bytes: l.coalesce_bytes,
            delay: l.coalesce_delay,
        },
        upstream_silence: l.upstream_silence,
        deadline,
    }
}

/// The refusal for a failed proxy attempt.
fn proxy_refusal(
    state: &EndpointState,
    e: ProxyError,
    failure: &FailureSlot,
) -> Response<BudgetBody> {
    if let Some(f) = *failure.lock().unwrap_or_else(|e| e.into_inner()) {
        let (status, msg) = f.answer();
        let mut r = refuse(status, msg);
        // The rest of the body is not read.
        r.headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
        return r;
    }
    match e {
        ProxyError::Timeout => refuse(
            StatusCode::GATEWAY_TIMEOUT,
            "the agent did not answer within the call's time limit",
        ),
        ProxyError::Cancelled if state.faulted() => refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "the deployment has faulted",
        ),
        ProxyError::Cancelled => refuse(StatusCode::BAD_GATEWAY, "the agent did not answer"),
        ProxyError::Upstream(e) => {
            tracing::warn!(error = %format!("{e:#}"), "agent proxy failed");
            refuse(StatusCode::BAD_GATEWAY, "the agent did not answer")
        }
    }
}

/// A call: the body (design D.5), the gateway, the streamed response.
async fn call(
    state: &Arc<EndpointState>,
    conn: &Arc<ConnSlot>,
    peer: IpAddr,
    req: Request<Incoming>,
    p: &Prepared,
    slot: ActivitySlot,
    deadline: Instant,
) -> Response<BudgetBody> {
    let l = state.config.limits;
    let (parts, incoming) = req.into_parts();
    let cancel = state.fault.child_token();
    let failure = FailureSlot::default();
    let reset = ResetFlag::default();
    // The caller's budget: its own cap, then the whole.
    let budget = state.agent_budget.for_caller(p.auth.caller);
    /// How the body goes to the gateway.
    enum Plan {
        Empty,
        Buffered(u64, Digest32),
        Stream(ForwardPlan),
    }
    let stream_plan = |expected, sha256| ForwardPlan {
        expected,
        max: p.route.max_request_bytes,
        sha256,
        floor_bytes: l.body_progress_bytes,
        floor_window: l.body_progress_window,
    };
    let plan = match p.auth.signed_body {
        Some((0, declared)) => {
            if declared != sha256(b"") {
                return refuse(
                    StatusCode::BAD_REQUEST,
                    "the request body does not match its signed SHA-256",
                );
            }
            Plan::Empty
        }
        Some((len, declared)) if len <= MAX_BUFFERED_REQUEST_BYTES => Plan::Buffered(len, declared),
        Some((len, declared)) => Plan::Stream(stream_plan(Some(len), Some(declared))),
        None if incoming.is_end_stream() => Plan::Empty,
        None => Plan::Stream(stream_plan(incoming.size_hint().exact(), None)),
    };
    let body = match plan {
        Plan::Empty => empty(),
        Plan::Stream(plan) => ForwardBody::new(
            incoming,
            plan,
            Meter::new(budget.clone(), l.stream_window),
            failure.clone(),
            reset.clone(),
            cancel.clone(),
        )
        .boxed_unsync(),
        Plan::Buffered(len, declared) => {
            let floor = ProgressFloor::new(
                l.body_progress_window,
                l.body_progress_bytes,
                Some(len),
                Instant::now(),
            );
            let read =
                super::limits::collect_body_with_floor(incoming, len as usize, &budget, floor);
            let collected = tokio::select! {
                r = read => r,
                () = cancel.cancelled() => {
                    return refuse(StatusCode::SERVICE_UNAVAILABLE, "the deployment has faulted");
                }
                // The call's deadline covers the body too.
                () = tokio::time::sleep_until(deadline) => Err(BodyError::Timeout),
            };
            let refusal = |status, msg| {
                let mut r = refuse(status, msg);
                r.headers_mut()
                    .insert(header::CONNECTION, HeaderValue::from_static("close"));
                r
            };
            let (bytes, permit) = match collected {
                Ok(x) => x,
                Err(BodyError::TooLarge) => {
                    return refusal(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "the request body exceeds its declared length",
                    );
                }
                Err(BodyError::Timeout) => {
                    return refusal(
                        StatusCode::REQUEST_TIMEOUT,
                        "the request body arrived too slowly",
                    );
                }
                Err(BodyError::Busy) => {
                    return refusal(StatusCode::SERVICE_UNAVAILABLE, "busy; retry later");
                }
                Err(BodyError::Read) => {
                    return refusal(StatusCode::BAD_REQUEST, "could not read the request body");
                }
            };
            if bytes.len() as u64 != len || sha256(&bytes) != declared {
                tracing::info!("agent call rejected: the body does not match its signature");
                return refuse(
                    StatusCode::BAD_REQUEST,
                    "the request body does not match its signed SHA-256",
                );
            }
            // The reservation goes with the bytes: released once hyper has
            // written them to the gateway, not when the agent answers.
            full(owning_reservation(bytes, permit))
        }
    };
    let f = Forward {
        gateway: state.config.gateway_addr,
        sandbox: &p.sandbox,
        service: &p.service,
        kind: CallKind::Request,
        method: &parts.method,
        target: &p.forward,
        headers: &parts.headers,
        peer,
        caller: p.auth.caller_header.as_deref(),
        body_sha256: p.auth.signed_body.map(|(_, d)| d),
    };
    let Some(opening) = state.activity.try_relay_open() else {
        return refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "too many calls to the sandbox are opening; retry later",
        );
    };
    // Design D.5.1: a forwarded signed call with a valid connection proof
    // binds the connection. Bound to
    // another key is impossible here (`authorize` refused that, and an
    // HTTP/1.1 connection serves one request at a time).
    if let Some(key) = p.auth.bind {
        conn.bind(key);
    }
    let conn_key = match p.auth.caller {
        Caller::Key(k) if conn.bound_key() == Some(k) => Some(format_key_header(&k)),
        _ => None,
    };
    let opened = proxy::open(&f, body, reset, deadline, &cancel).await;
    drop(opening);
    let (resp, mut guard) = match opened {
        Ok(x) => x,
        Err(e) => return proxy_refusal(state, e, &failure),
    };
    if resp.status().is_informational() {
        tracing::warn!(status = %resp.status(), "the agent answered a call with an informational status");
        return refuse(StatusCode::BAD_GATEWAY, "the agent's answer is not valid");
    }
    let (parts, upstream) = resp.into_parts();
    let body = if upstream.is_end_stream() {
        guard.complete();
        BudgetBody::from(Full::new(Bytes::new()))
    } else {
        BudgetBody::stream(StreamBody::new(
            upstream,
            guard,
            Some(slot),
            Meter::new(budget, l.stream_window),
            stream_limits(state, deadline),
            cancel,
        ))
    };
    let mut out = Response::new(body);
    *out.status_mut() = parts.status;
    *out.headers_mut() = proxy::response_headers(&parts.headers);
    // After `response_headers`, which drops the agent's `x-vos-*`.
    if let Some(k) = conn_key
        && let Ok(v) = HeaderValue::from_str(&k)
    {
        out.headers_mut().insert(HDR_CONN_KEY, v);
    }
    out
}

/// A WebSocket upgrade: forwarded as an upgrade; on the gateway's 101 the
/// client gets 101 and a relay takes the session over (design D.10).
async fn session(
    state: &Arc<EndpointState>,
    conn: &Arc<ConnSlot>,
    peer: IpAddr,
    mut req: Request<Incoming>,
    p: &Prepared,
    slot: ActivitySlot,
    deadline: Instant,
) -> Response<BudgetBody> {
    let l = state.config.limits;
    let client_upgrade = hyper::upgrade::on(&mut req);
    let (parts, _body) = req.into_parts();
    let budget = state.agent_budget.for_caller(p.auth.caller);
    let buffers = match budget
        .reserve(l.coalesce_bytes + relay::UP_BUFFER_BYTES)
        .await
    {
        Ok(p) => p,
        Err(_) => return refuse(StatusCode::SERVICE_UNAVAILABLE, "busy; retry later"),
    };
    let cancel = state.fault.child_token();
    let f = Forward {
        gateway: state.config.gateway_addr,
        sandbox: &p.sandbox,
        service: &p.service,
        kind: CallKind::Websocket,
        method: &parts.method,
        target: &p.forward,
        headers: &parts.headers,
        peer,
        caller: p.auth.caller_header.as_deref(),
        body_sha256: None,
    };
    let Some(opening) = state.activity.try_relay_open() else {
        return refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "too many calls to the sandbox are opening; retry later",
        );
    };
    let opened = proxy::open(&f, empty(), ResetFlag::default(), deadline, &cancel).await;
    drop(opening);
    let (mut resp, guard) = match opened {
        Ok(x) => x,
        Err(e) => return proxy_refusal(state, e, &FailureSlot::default()),
    };
    if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
        let single = |name: &str| {
            let mut v = resp.headers().get_all(name).iter();
            match (v.next(), v.next()) {
                (Some(v), None) => Some(v.clone()),
                _ => None,
            }
        };
        let upgrade_ok =
            single("upgrade").is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"));
        let accept = single("sec-websocket-accept");
        let protocol = single("sec-websocket-protocol");
        let (true, Some(accept)) = (upgrade_ok, accept) else {
            tracing::warn!("the agent's 101 is not a WebSocket answer");
            return refuse(StatusCode::BAD_GATEWAY, "the agent's answer is not valid");
        };
        let gateway_upgrade = hyper::upgrade::on(&mut resp);
        let mut out = Response::new(BudgetBody::from(Full::new(Bytes::new())));
        *out.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
        let h = out.headers_mut();
        h.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        h.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
        h.insert("sec-websocket-accept", accept);
        if let Some(p) = protocol {
            h.insert("sec-websocket-protocol", p);
        }
        tokio::spawn(relay::run(Session {
            client: client_upgrade,
            gateway: gateway_upgrade,
            guard,
            hold: SessionHold {
                conn: conn.clone(),
                slot,
                buffers,
            },
            limits: SessionLimits {
                session: l.session,
                idle: l.session_idle,
                coalesce: Coalesce {
                    bytes: l.coalesce_bytes,
                    delay: l.coalesce_delay,
                },
            },
            cancel,
        }));
        return out;
    }
    if resp.status().is_informational() {
        return refuse(StatusCode::BAD_GATEWAY, "the agent's answer is not valid");
    }
    // Not upgraded: an ordinary answer, after which the connection closes
    // (`super::routes::handle`).
    drop(buffers);
    let (parts, upstream) = resp.into_parts();
    let body = BudgetBody::stream(StreamBody::new(
        upstream,
        guard,
        Some(slot),
        Meter::new(budget, l.stream_window),
        stream_limits(state, deadline),
        cancel,
    ));
    let mut out = Response::new(body);
    *out.status_mut() = parts.status;
    *out.headers_mut() = proxy::response_headers(&parts.headers);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(method: &str, version: Version, headers: &[(&str, &str)]) -> Request<()> {
        let mut b = Request::builder()
            .method(method)
            .uri("/agent/demo/ws")
            .version(version);
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        b.body(()).unwrap()
    }

    const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";

    fn ws(extra: &[(&'static str, &'static str)]) -> Vec<(&'static str, &'static str)> {
        let mut h = vec![
            ("upgrade", "websocket"),
            ("connection", "Upgrade"),
            ("sec-websocket-version", "13"),
            ("sec-websocket-key", KEY),
        ];
        h.extend_from_slice(extra);
        h
    }

    #[test]
    fn classification_is_total() {
        use CallKind::*;
        let ok = |m, h: &[(&str, &str)]| classify(&req(m, Version::HTTP_11, h));
        assert_eq!(ok("GET", &[]), Ok(Request));
        assert_eq!(ok("POST", &[("content-length", "3")]), Ok(Request));
        assert_eq!(ok("GET", &ws(&[])), Ok(Websocket));
        assert_eq!(
            ok(
                "GET",
                &ws(&[("connection", "keep-alive"), ("content-length", "0")])
            ),
            Ok(Websocket)
        );
        assert_eq!(
            ok(
                "GET",
                &[
                    ("upgrade", "WebSocket"),
                    ("connection", "keep-alive, upgrade"),
                    ("sec-websocket-version", "13"),
                    ("sec-websocket-key", KEY),
                ]
            ),
            Ok(Websocket)
        );
        // HTTP/1.0, with or without an upgrade.
        for h in [&[][..], &ws(&[])[..]] {
            assert_eq!(
                classify(&req("GET", Version::HTTP_10, h)).unwrap_err().0,
                StatusCode::HTTP_VERSION_NOT_SUPPORTED
            );
        }
        // Every inexact upgrade attempt is refused.
        let bad: Vec<Vec<(&str, &str)>> = vec![
            vec![("upgrade", "websocket")],
            vec![("connection", "upgrade")],
            vec![("upgrade", "h2c"), ("connection", "upgrade")],
            vec![
                ("upgrade", "websocket, h2c"),
                ("connection", "upgrade"),
                ("sec-websocket-version", "13"),
                ("sec-websocket-key", KEY),
            ],
            ws(&[("upgrade", "websocket")]),
            ws(&[("sec-websocket-version", "13")]),
            ws(&[("sec-websocket-key", KEY)]),
            vec![
                ("upgrade", "websocket"),
                ("connection", "upgrade"),
                ("sec-websocket-version", "8"),
                ("sec-websocket-key", KEY),
            ],
            vec![
                ("upgrade", "websocket"),
                ("connection", "upgrade"),
                ("sec-websocket-version", "13"),
                ("sec-websocket-key", "short"),
            ],
            vec![
                ("upgrade", "websocket"),
                ("connection", "upgrade"),
                ("sec-websocket-version", "13"),
            ],
            ws(&[("content-length", "5")]),
            ws(&[("transfer-encoding", "chunked")]),
        ];
        for h in &bad {
            assert_eq!(
                ok("GET", h).unwrap_err().0,
                StatusCode::BAD_REQUEST,
                "{h:?}"
            );
        }
        assert_eq!(ok("POST", &ws(&[])).unwrap_err().0, StatusCode::BAD_REQUEST);
        assert!(is_upgrade_attempt(&req("CONNECT", Version::HTTP_11, &[])));
        assert!(is_upgrade_attempt(&req(
            "GET",
            Version::HTTP_11,
            &[("connection", "close, Upgrade")]
        )));
        assert!(!is_upgrade_attempt(&req(
            "GET",
            Version::HTTP_11,
            &[("connection", "close")]
        )));
    }

    /// Regression (audit A44): stripping what `Connection` names compared
    /// every element with every other header, so one request with a
    /// `Connection` header of millions of empty elements kept a worker
    /// busy for a fraction of a second. A `Connection` header of more than
    /// 32 elements (all its lines together, empty ones counted) is now
    /// refused with 400, calls and upgrades alike.
    #[test]
    fn a_long_connection_header_is_refused() {
        use CallKind::*;
        let max = proxy::MAX_CONNECTION_TOKENS;
        assert_eq!(max, 32);
        let ok = |m, h: &[(&str, &str)]| classify(&req(m, Version::HTTP_11, h));
        let names = |n: usize| (0..n).map(|i| format!("x-h{i}")).collect::<Vec<_>>();
        // At the bound: accepted, as a call and in an upgrade.
        let at = names(max).join(",");
        assert_eq!(ok("GET", &[("connection", &at)]), Ok(Request));
        let at_upgrade = format!("upgrade,{}", names(max - 1).join(","));
        let mut upgrade: Vec<(&str, &str)> = ws(&[]);
        upgrade.retain(|h| h.0 != "connection");
        upgrade.push(("connection", &at_upgrade));
        assert_eq!(ok("GET", &upgrade), Ok(Websocket));
        // One more element: refused, however it is spelled.
        let over = names(max + 1).join(",");
        let empties = ",".repeat(max);
        let lines = vec![("connection", "keep-alive"); max + 1];
        let many_commas = ",".repeat(1 << 20);
        for h in [
            vec![("connection", over.as_str())],
            vec![("connection", empties.as_str())],
            lines,
            vec![("connection", many_commas.as_str())],
            {
                let mut h: Vec<(&str, &str)> = ws(&[]);
                h.push(("connection", &empties));
                h
            },
        ] {
            assert_eq!(
                ok("GET", &h).unwrap_err(),
                (
                    StatusCode::BAD_REQUEST,
                    "the Connection header lists too many elements"
                ),
                "{} lines",
                h.len()
            );
        }
    }
}
