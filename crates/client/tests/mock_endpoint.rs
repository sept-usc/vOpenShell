// SPDX-License-Identifier: Apache-2.0

//! End-to-end client tests against an in-process mock endpoint: a TLS
//! (rustls) + HTTP/1.1 (hyper) server with a software attester that keeps
//! a real ledger and signs `MockEvidence`. Every event the mock records is
//! applied to the shared `LedgerTracker` first, so the mock can only build
//! ledgers the ledger rules accept; the deployment goes through the shared
//! pre-ADMIT check and the policy rules before ADMIT, as the guest does;
//! agent calls are authorized by the tracker and their call signature v2
//! verified here independently, and the routes, streamed responses and
//! WebSocket sessions (an echo) the ledger declares are served. Appraisal
//! uses the real `vopenshell-verifier` with `allow_mock`.

#[path = "../src/testcert.rs"]
mod testcert;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use ::bytes::Bytes;
use ed25519_dalek::{Signer as _, SigningKey};
use futures_util::{SinkExt as _, StreamExt as _};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::body::{Frame, Incoming};
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::json;
use vopenshell_client::call::{
    AgentCall, CallAuth, CallBody, CallTimeout, call_agent, call_agent_with_timeout, call_auth,
    resolve_agent_path, start_call,
};
use vopenshell_client::collect::CollectOptions;
use vopenshell_client::conn::WRITE_ERROR_GRACE;
use vopenshell_client::deploy::{
    DeployOutcome, DeployPlan, HashedTar, ImageSource as PlanImage, deploy_secrets, get_status,
    run_deploy, sign_request, upload,
};
use vopenshell_client::evidence::{
    EVIDENCE_BUSY_ATTEMPTS, EVIDENCE_TIMEOUT, fetch_evidence, fresh_nonce,
};
use vopenshell_client::session::{SessionKind, open_session};
use vopenshell_client::tokio_tungstenite::WebSocketStream;
use vopenshell_client::tokio_tungstenite::tungstenite::Message;
use vopenshell_client::tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use vopenshell_client::tokio_tungstenite::tungstenite::protocol::Role;
use vopenshell_client::{AttestedConnection, Endpoint, StateDir, VerifyOptions, verify_endpoint};
use vopenshell_protocol::binding::{
    RdInput, compute_qd, compute_rd, mock_quote_message, mock_report_bytes,
};
use vopenshell_protocol::call::{
    CallKind, CallV2, call_v2_signing_message, check_call_skew, parse_body_len, parse_body_sha256,
    parse_call_ts, parse_nonce,
};
use vopenshell_protocol::canonical::canonical_bytes;
use vopenshell_protocol::claims::ids;
use vopenshell_protocol::deploy::{format_sha256_ref, provider_rule_key};
use vopenshell_protocol::endpoint_api::{
    DeployResponse, EVIDENCE_BUSY, EndpointStatus, EvidenceRequest, HDR_BODY_LEN, HDR_BODY_SHA256,
    HDR_CONN_KEY, HDR_CONN_SIG, HDR_DEPLOY, HDR_KEY, HDR_NONCE, HDR_SECRETS, HDR_SIG, HDR_TS,
    format_key_header, parse_agent_target, parse_key_header, service_host,
};
use vopenshell_protocol::events::CLOSED_DESTROYED;
use vopenshell_protocol::*;
use vopenshell_verifier::{LocalPolicy, Stage, TrustAnchors};

const RELEASE_ID: &str = "mock-release-1";
const GATEWAY_TOML_BASE: &str = "# mock gateway.toml\n[openshell]\nversion = 1\n";
const GATEWAY_VERSION: &str = "openshell-gateway 0.1.3-dev.61+g8719fc9f3";
/// A policy that passes the Landlock path rules (the mock images' working
/// directory is `/sandbox`).
const POLICY_YAML: &str = "version: 1\nnetwork_policies: {}\nfilesystem_policy:\n  include_workdir: true\n  read_write: [/sandbox]\nlandlock:\n  compatibility: hard_requirement\n";
/// The workspace root the mock's sandbox reads back.
const WORKSPACE_ROOT: &str = "/sandbox";

fn golden() -> BTreeMap<u8, Digest32> {
    GOLDEN_PCRS
        .iter()
        .map(|&p| (p, Digest32([p.wrapping_add(1); 32])))
        .collect()
}

fn supervisor_image_id() -> String {
    format_sha256_ref(&sha256(b"supervisor"))
}

fn manifest() -> ReleaseManifest {
    ReleaseManifest {
        version: 1,
        platform: Platform::Mock,
        release_id: RELEASE_ID.into(),
        image_name: "mock-image".into(),
        openshell_commit: "8719fc9f37a93dd96435cf6753ae53c8ee8809e6".into(),
        golden_pcrs: golden(),
        recorded_pcrs: BTreeMap::new(),
        artifacts: BTreeMap::from([
            (
                "gateway-toml".to_string(),
                sha256(GATEWAY_TOML_BASE.as_bytes()),
            ),
            (
                "openshell-supervisor-image".to_string(),
                sha256(b"supervisor"),
            ),
        ]),
        tcb_floor: Some(TcbVersion::default()),
        tdx: None,
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Knobs for negative tests.
#[derive(Default, Clone)]
struct Faults {
    /// Bind evidence to this nonce instead of the caller's (replay).
    replay_nonce: Option<Vec<u8>>,
    /// Report this SPKI hash in ENDPOINT_KEY and the bundle (relay).
    foreign_spki: Option<Digest32>,
    /// Change an event body after its digest was computed.
    tamper_ledger: bool,
    /// Answer the upload at ADMIT and finish on the next status poll.
    defer_close: bool,
    /// Answer the upload with a body that is not JSON (lost answer).
    garbled_deploy_reply: bool,
    /// Public mode: every activity slot that unsigned requests may use is
    /// taken, so only requests with a valid owner signature (the owner's
    /// reserve) are served; the others get 503 at once.
    public_slots_full: bool,
}

struct MockState {
    ledger: Vec<LedgerEvent>,
    tracker: LedgerTracker,
    /// Secrets of the admitted deployment.
    received_secrets: Vec<DeploySecrets>,
    /// A deployment answered at ADMIT, finished on the next status poll.
    pending: Option<DeployRequest>,
    /// Answer the next upload at ADMIT (as `Faults::defer_close`, once).
    defer_next: bool,
    /// Refuse the next upload before ADMIT with this reason (HTTP 409).
    refuse_next: Option<String>,
    /// Number of `POST /v1/deploy` requests received.
    deploy_requests: u32,
    /// Refuse the next upload with this reason as soon as its first bytes
    /// arrive, as the guest endpoint does when the controller refuses
    /// during the upload: answer 409 with `Connection: close` at once,
    /// without reading the rest of the body, and close the connection.
    refuse_early: Option<String>,
    /// Another deploy session runs (as an upload held open): status says
    /// deploy is not open, and every `POST /v1/deploy` is answered at once
    /// with the endpoint's own 409 (not a deploy response) and
    /// `Connection: close`, without reading the body. Counts status polls.
    busy: bool,
    status_polls: u32,
    /// Answer the next well-formed `POST /v1/evidence` requests with these
    /// refusals, one each, in order (an `ApiError` body, as the guest
    /// endpoint sends); then with evidence again.
    evidence_refusals: VecDeque<(StatusCode, String)>,
    /// Number of well-formed `POST /v1/evidence` requests received.
    evidence_requests: u32,
    /// The `include_ccel` of each well-formed `POST /v1/evidence`.
    include_ccel: Vec<bool>,
    /// Refuse `include_ccel` with 400, as the endpoint of a release before
    /// the CC event log did (its request type had no such field).
    refuse_include_ccel: bool,
}

struct Mock {
    boot_id: BootId,
    owner_pub: [u8; 32],
    access: AccessMode,
    spki: Digest32,
    signer: SigningKey,
    faults: Faults,
    state: Mutex<MockState>,
}

fn units() -> LiveUnits {
    LiveUnits {
        dockerd: "11".repeat(16),
        openshell_gateway: "22".repeat(16),
        vopenshell_guest: "33".repeat(16),
    }
}

fn empty_live() -> LiveState {
    LiveState {
        containers: vec![],
        units: units(),
    }
}

/// Records `body` after the shared ledger rules accepted it.
fn append(st: &mut MockState, body: EventBody) {
    if let Err(e) = st.tracker.apply(&body) {
        panic!(
            "the mock built an event the ledger rules refuse ({}): {e}",
            body.kind()
        );
    }
    let seq = st.ledger.len() as u64;
    st.ledger
        .push(LedgerEvent::new(seq, body.kind(), body.to_value().unwrap()).unwrap());
}

impl Mock {
    fn evidence(&self, nonce: &[u8]) -> EvidenceBundle {
        let st = self.state.lock().unwrap();
        let mut ledger = st.ledger.clone();
        let out = replay(&ledger).unwrap();
        let live = st
            .tracker
            .readback_live()
            .cloned()
            .unwrap_or_else(empty_live);
        if self.faults.tamper_ledger {
            ledger[1].body = json!({
                "owner_pubkey_b64": b64(&SigningKey::from_bytes(&[7; 32]).verifying_key().to_bytes()),
                "access": "private"
            });
        }
        let spki = self.faults.foreign_spki.unwrap_or(self.spki);
        let signer_pub = self.signer.verifying_key().to_bytes();
        let bound_nonce = self.faults.replay_nonce.clone().unwrap_or(nonce.to_vec());
        let rd = compute_rd(&RdInput {
            nonce: &bound_nonce,
            boot_id: self.boot_id,
            ak_public_sha256: sha256(&signer_pub),
            endpoint_spki_sha256: spki,
            live_hash: live.live_hash().unwrap(),
            ledger_len: out.len,
            ledger_head: out.head,
        })
        .unwrap();
        let report = mock_report_bytes(&rd);
        let qd = compute_qd(&rd, &report);
        let mut pcrs = golden();
        pcrs.insert(LEDGER_PCR, out.head);
        let sig = self
            .signer
            .sign(&mock_quote_message(&qd, &pcrs).unwrap())
            .to_bytes();
        EvidenceBundle {
            version: common::EVIDENCE_VERSION,
            platform: Platform::Mock,
            nonce_b64: Base64Bytes::new(nonce.to_vec()),
            boot_id: self.boot_id,
            endpoint_spki_sha256: spki,
            live,
            ledger,
            rd,
            tpm: None,
            snp: None,
            tdx: None,
            mock: Some(MockEvidence {
                signer_pubkey_b64: Base64Bytes::new(signer_pub.to_vec()),
                report_b64: Base64Bytes::new(report),
                pcrs,
                qd,
                signature_b64: Base64Bytes::new(sig.to_vec()),
            }),
        }
    }

    fn status(&self, st: &MockState) -> EndpointStatus {
        let t = &st.tracker;
        EndpointStatus {
            platform: Platform::Mock,
            boot_id: self.boot_id,
            phase: t.phase(),
            ledger_len: st.ledger.len() as u64,
            access: t.access(),
            deploy_open: t.deploy_open() && !st.busy,
            serving_sandbox: t.serving_sandbox().map(|s| s.name.clone()),
        }
    }

    fn finish_pending(&self) {
        let mut st = self.state.lock().unwrap();
        if let Some(req) = st.pending.take() {
            finish(&mut st, &req);
        }
    }
}

fn b64(b: &[u8]) -> String {
    vopenshell_protocol::bytes::b64_encode(b)
}

fn reply(status: StatusCode, body: impl serde::Serialize) -> Response<Full<Bytes>> {
    let mut r = Response::new(Full::new(Bytes::from(serde_json::to_vec(&body).unwrap())));
    *r.status_mut() = status;
    r.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    r
}

fn err(status: StatusCode, msg: &str) -> Response<Full<Bytes>> {
    reply(status, json!({ "error": msg }))
}

/// A response body of the mock: whole, or streamed.
type MockBody = UnsyncBoxBody<Bytes, Box<dyn std::error::Error + Send + Sync>>;

fn boxed(r: Response<Full<Bytes>>) -> Response<MockBody> {
    r.map(|b| b.map_err(|e| match e {}).boxed_unsync())
}

/// A connection's state for design D.5.1: its exporter value (TLS 1.3)
/// and the caller key it is bound to.
#[derive(Default)]
struct ConnState {
    exporter: Option<[u8; 32]>,
    key: Mutex<Option<[u8; 32]>>,
}
type Bound = Arc<ConnState>;

async fn handle(
    mock: Arc<Mock>,
    bound: Bound,
    req: Request<Incoming>,
) -> Result<Response<MockBody>, Infallible> {
    if req.uri().path().starts_with("/agent") {
        return Ok(agent(&mock, &bound, req).await);
    }
    handle_control(mock, req).await.map(boxed)
}

async fn handle_control(
    mock: Arc<Mock>,
    req: Request<Incoming>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let method = req.method().clone();
    let path = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_default();
    let headers = req.headers().clone();
    if (method.as_str(), path.as_str()) == ("POST", "/v1/deploy") {
        let early = {
            let mut st = mock.state.lock().unwrap();
            st.deploy_requests += 1;
            st.refuse_early.take()
        };
        if let Some(reason) = early {
            return Ok(refuse_early(&mock, req.into_body(), &reason).await);
        }
        if mock.state.lock().unwrap().busy {
            let mut r = err(StatusCode::CONFLICT, "another deploy session is running");
            r.headers_mut().insert(
                http::header::CONNECTION,
                http::HeaderValue::from_static("close"),
            );
            return Ok(r);
        }
    }
    if (method.as_str(), path.as_str()) == ("GET", "/v1/status") {
        mock.state.lock().unwrap().status_polls += 1;
    }
    let body = match Limited::new(req.into_body(), 64 * 1024 * 1024)
        .collect()
        .await
    {
        Ok(b) => b.to_bytes(),
        Err(_) => return Ok(err(StatusCode::PAYLOAD_TOO_LARGE, "body")),
    };
    let r = match (method.as_str(), path.as_str()) {
        ("POST", "/v1/evidence") => match serde_json::from_slice::<EvidenceRequest>(&body) {
            Ok(er) if er.include_ccel && mock.state.lock().unwrap().refuse_include_ccel => {
                err(StatusCode::BAD_REQUEST, "body must be {\"nonce_b64\": ...}")
            }
            Ok(er) if binding::check_nonce(er.nonce_b64.as_slice()).is_ok() => {
                let refusal = {
                    let mut st = mock.state.lock().unwrap();
                    st.evidence_requests += 1;
                    st.include_ccel.push(er.include_ccel);
                    st.evidence_refusals.pop_front()
                };
                match refusal {
                    Some((status, reason)) => err(status, &reason),
                    None => reply(StatusCode::OK, mock.evidence(er.nonce_b64.as_slice())),
                }
            }
            _ => err(StatusCode::BAD_REQUEST, "bad evidence request"),
        },
        ("GET", "/v1/status") => {
            mock.finish_pending();
            let st = mock.state.lock().unwrap();
            reply(StatusCode::OK, mock.status(&st))
        }
        ("POST", "/v1/deploy") => deploy(&mock, &headers, &body),
        _ => err(StatusCode::NOT_FOUND, "not found"),
    };
    Ok(r)
}

fn deploy_response(st: &MockState, ok: bool, error: Option<&str>) -> DeployResponse {
    DeployResponse {
        ok,
        phase: st.tracker.phase(),
        ledger_len: st.ledger.len() as u64,
        error: error.map(str::to_string),
    }
}

/// An upload the controller refuses while it arrives (a tar that does not
/// match): the answer goes out after the first bytes, the rest of the body
/// is never read, and hyper then closes the connection with unread data.
async fn refuse_early(mock: &Mock, mut body: Incoming, reason: &str) -> Response<Full<Bytes>> {
    let _ = body.frame().await;
    let st = mock.state.lock().unwrap();
    let mut r = reply(
        StatusCode::CONFLICT,
        deploy_response(&st, false, Some(reason)),
    );
    r.headers_mut().insert(
        http::header::CONNECTION,
        http::HeaderValue::from_static("close"),
    );
    r
}

/// `POST /v1/deploy`, as the guest's endpoint and controller handle it:
/// the shared pre-ADMIT check and the policy rules before the body, the
/// tar matched before ADMIT, then the whole deployment.
fn deploy(mock: &Mock, headers: &http::HeaderMap, body: &Bytes) -> Response<Full<Bytes>> {
    let mut st = mock.state.lock().unwrap();
    if !st.tracker.deploy_open() {
        return err(StatusCode::CONFLICT, "deploy is not open");
    }
    let Some(signed) = headers
        .get(HDR_DEPLOY)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| SignedDeployRequest::from_header(v).ok())
    else {
        return err(StatusCode::BAD_REQUEST, "bad deploy header");
    };
    let Some(secrets) = headers
        .get(HDR_SECRETS)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| DeploySecrets::from_header(v).ok())
    else {
        return err(StatusCode::BAD_REQUEST, "bad secrets header");
    };
    let plan = match admit_check(&st.tracker, &signed, &secrets, now()) {
        Ok(p) => p,
        Err(e) => return err(StatusCode::FORBIDDEN, &e.to_string()),
    };
    let req = signed.request.clone();
    let s = &req.sandbox;
    if let Err(e) = vopenshell_policy_check::admitted_policy(&s.policy_yaml)
        .map(drop)
        .and_then(|()| {
            vopenshell_policy_check::check_landlock(
                &s.policy_yaml,
                !req.providers.is_empty(),
                Some(WORKSPACE_ROOT),
            )
            .map(drop)
        })
    {
        return err(StatusCode::FORBIDDEN, &e);
    }
    if body.len() as u64 != plan.upload_len {
        return err(
            StatusCode::BAD_REQUEST,
            "Content-Length must equal the size of the image tar",
        );
    }
    // The controller: the tar received, hashed and matched before ADMIT.
    if let ImageSource::Upload { tar_sha256, .. } = &req.image
        && sha256(body) != *tar_sha256
    {
        let r = deploy_response(&st, false, Some("the tar does not match the request"));
        return reply(StatusCode::CONFLICT, r);
    }
    if let Some(reason) = st.refuse_next.take() {
        let r = deploy_response(&st, false, Some(&reason));
        return reply(StatusCode::CONFLICT, r);
    }
    let admit = AdmitBody {
        request_sha256: req.digest().unwrap(),
        request: req.clone(),
        signature_b64: signed.signature_b64.clone(),
    };
    append(&mut st, EventBody::Admit(Box::new(admit)));
    st.received_secrets.push(secrets);
    if mock.faults.defer_close || std::mem::take(&mut st.defer_next) {
        st.pending = Some(req);
        let r = deploy_response(
            &st,
            false,
            Some("the session ended before the deployment closed"),
        );
        return reply(StatusCode::INTERNAL_SERVER_ERROR, r);
    }
    finish(&mut st, &req);
    if mock.faults.garbled_deploy_reply {
        let mut r = Response::new(Full::new(Bytes::from_static(b"<html>bad gateway</html>")));
        *r.status_mut() = StatusCode::BAD_GATEWAY;
        return r;
    }
    let r = deploy_response(&st, true, None);
    reply(StatusCode::OK, r)
}

fn config_digest(tar_sha256: &Digest32) -> Digest32 {
    sha256(format!("mock image config {tar_sha256}").as_bytes())
}

fn container_id(kind: &str, name: &str) -> String {
    sha256(format!("mock container {kind} {name}").as_bytes()).to_hex()
}

/// The effective policy the mock's OpenShell reports: the admitted policy
/// after upstream's conversion plus each provider's rule.
fn effective_policy(req: &DeployRequest) -> serde_json::Value {
    let mut v = vopenshell_policy_check::admitted_policy(&req.sandbox.policy_yaml).unwrap();
    for p in &req.providers {
        let key = provider_rule_key(&p.name);
        v["network_policies"][&key] = json!({
            "name": key,
            "endpoints": [{"host": "api.github.com", "port": 443}],
            "binaries": [{"path": "/usr/bin/gh"}]
        });
    }
    v
}

fn live_container(
    id: &str,
    name: String,
    image_id: &str,
    role: ContainerRole,
    owner: &str,
) -> LiveContainer {
    LiveContainer {
        id: id.into(),
        name,
        running: true,
        started_at: format!("2026-10-06T00:00:00.{}Z", &id[..9]),
        restart_count: 0,
        image_id: image_id.into(),
        role,
        owner: owner.into(),
    }
}

/// The rest of the admitted deployment, as the controller records it:
/// IMAGE (an uploaded image gets an ID of its own), READBACK of the sandbox
/// and CLOSED.
fn finish(st: &mut MockState, req: &DeployRequest) {
    let image_id = match &req.image {
        ImageSource::Upload { tar_sha256, .. } => format_sha256_ref(&config_digest(tar_sha256)),
    };
    append(
        st,
        EventBody::Image(ImageBody {
            image_id: image_id.clone(),
            repo_digests: vec![],
        }),
    );
    let s = &req.sandbox;
    let mut live = empty_live();
    // One sandbox, or with per-caller isolation one per caller key.
    let mut entries = Vec::new();
    for name in req.sandbox_names() {
        let (w, sup) = (
            container_id("workload", &name),
            container_id("supervisor", &name),
        );
        live.containers.push(live_container(
            &w,
            format!("openshell-sandbox-{name}"),
            &image_id,
            ContainerRole::Workload,
            &name,
        ));
        live.containers.push(live_container(
            &sup,
            format!("openshell-supervisor-{name}"),
            &supervisor_image_id(),
            ContainerRole::Supervisor,
            &name,
        ));
        let effective = effective_policy(req);
        entries.push(SandboxReadback {
            sandbox: name.clone(),
            admission: AdmissionTuple {
                state: "accepted".into(),
                policy_version: 1,
                policy_hash: format!("sha256:{}", sha256(s.policy_yaml.as_bytes())),
                config_revision: 1,
                provider_env_revision: u64::from(!req.providers.is_empty()),
            },
            effective_policy_sha256: sha256(&canonical_bytes(&effective).unwrap()),
            effective_policy: effective,
            settings: json!({"settings": {
            "agent_policy_proposals_enabled": {"scope": "global", "value": "false"},
            "proposal_approval_mode": {"scope": "global", "value": "manual"}}}),
            workload: WorkloadProjection {
                container_id: w.clone(),
                image_id: image_id.clone(),
                network_mode: "none".into(),
                cap_drop: vec!["ALL".into()],
                cap_add: vec![],
                privileged: false,
                readonly_rootfs: false,
                no_new_privileges: true,
                security_opt: vec!["no-new-privileges:true".into()],
                pid_mode: String::new(),
                ipc_mode: "private".into(),
                uts_mode: String::new(),
                userns_mode: String::new(),
                cgroupns_mode: "private".into(),
                devices: vec![],
                device_requests: vec![],
                mounts: vec![],
                // Docker applies the signed limits; upstream's default PIDs limit.
                resources: s
                    .resources
                    .map(|r| vopenshell_protocol::ResourcesReadback::expected(&r, 2048)),
            },
            workload_container_id: w,
            supervisor_container_id: sup,
            supervisor_image_id: supervisor_image_id(),
            services: s.services.iter().map(ServiceReadback::expected).collect(),
            workspace_root: vopenshell_policy_check::include_workdir_effective(&s.policy_yaml)
                .unwrap()
                .then(|| WORKSPACE_ROOT.to_string()),
        });
    }
    live.normalize();
    let sandbox = entries.remove(0);
    let readback = ReadbackBody {
        settings_global: json!({"scope": "global", "settings": {
            "agent_policy_proposals_enabled": "false",
            "proposal_approval_mode": "manual"}}),
        sandbox,
        live,
        more_sandboxes: entries,
    };
    let closed = ClosedBody {
        destroyed: CLOSED_DESTROYED.iter().map(|s| s.to_string()).collect(),
        admin_rpc_without_cert_refused: true,
        server_cert_as_client_refused: true,
        sandbox: readback.sandbox.state().unwrap(),
        settings_global_sha256: readback.settings_global_sha256().unwrap(),
        more_sandboxes: readback
            .more_sandboxes
            .iter()
            .map(|e| e.state().unwrap())
            .collect(),
    };
    append(st, EventBody::Readback(Box::new(readback)));
    append(st, EventBody::Closed(Box::new(closed)));
}

fn header<'a>(headers: &'a http::HeaderMap, name: &str) -> Option<&'a str> {
    let mut v = headers.get_all(name).iter();
    match (v.next(), v.next()) {
        (Some(v), None) => v.to_str().ok(),
        _ => None,
    }
}

/// An agent request as the mock checks its signature.
struct SignedRequest<'a> {
    kind: CallKind,
    method: &'a str,
    path: &'a str,
    headers: &'a http::HeaderMap,
    body: &'a Bytes,
}

/// Checks the call signature v2 of an agent request (restricted mode) and
/// returns the
/// verified key: the declared body must be the body.
fn verify_agent_signature(
    mock: &Mock,
    st: &MockState,
    r: &SignedRequest<'_>,
) -> Result<[u8; 32], &'static str> {
    let SignedRequest {
        kind,
        method,
        path,
        headers,
        body,
    } = *r;
    let key = match headers.get(HDR_KEY) {
        None => mock.owner_pub,
        Some(v) => v
            .to_str()
            .ok()
            .and_then(|v| parse_key_header(v).ok())
            .ok_or("bad key")?,
    };
    if !st.tracker.call_key_allowed(&key) {
        return Err("unknown key");
    }
    let ts = header(headers, HDR_TS).ok_or("missing signature")?;
    let sig = header(headers, HDR_SIG).ok_or("missing signature")?;
    let ts = parse_call_ts(ts).map_err(|_| "bad ts")?;
    check_call_skew(ts, now()).map_err(|_| "skew")?;
    let len = header(headers, HDR_BODY_LEN)
        .and_then(|v| parse_body_len(v).ok())
        .ok_or("bad x-vos-body-len")?;
    let sha = header(headers, HDR_BODY_SHA256)
        .and_then(|v| parse_body_sha256(v).ok())
        .ok_or("bad x-vos-body-sha256")?;
    let nonce = header(headers, HDR_NONCE)
        .and_then(|v| parse_nonce(v).ok())
        .ok_or("bad x-vos-nonce")?;
    if kind == CallKind::Request
        && header(headers, "content-length").and_then(|v| v.parse::<u64>().ok()) != Some(len)
    {
        return Err("Content-Length must equal x-vos-body-len");
    }
    if len != body.len() as u64 || sha != sha256(body) {
        return Err("the body does not match its signature");
    }
    let msg = call_v2_signing_message(
        &CallV2 {
            kind,
            method,
            path,
            body_len: len,
            body_sha256: sha,
            nonce,
            ts,
        },
        &mock.spki,
    )
    .map_err(|_| "bad call")?;
    let ok = vopenshell_protocol::bytes::b64_decode(sig)
        .ok()
        .is_some_and(|s| keys::verify_signature("call signature", &key, &msg, &s).is_ok());
    if !ok {
        return Err("bad signature");
    }
    Ok(key)
}

/// A streamed body: `parts`, `gap` apart, then the end or (`fail`) an
/// error, so the endpoint cuts the response.
fn streamed(parts: Vec<Bytes>, gap: std::time::Duration, fail: bool) -> MockBody {
    type Item = Result<Frame<Bytes>, Box<dyn std::error::Error + Send + Sync>>;
    struct Channel(tokio::sync::mpsc::Receiver<Item>);
    impl hyper::body::Body for Channel {
        type Data = Bytes;
        type Error = Box<dyn std::error::Error + Send + Sync>;
        fn poll_frame(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Item>> {
            self.get_mut().0.poll_recv(cx)
        }
    }
    let (tx, rx) = tokio::sync::mpsc::channel(1);
    tokio::spawn(async move {
        for p in parts {
            tokio::time::sleep(gap).await;
            if tx.send(Ok(Frame::data(p))).await.is_err() {
                return;
            }
        }
        if fail {
            let _ = tx.send(Err("the agent failed".into())).await;
        }
    });
    Channel(rx).boxed_unsync()
}

/// Bytes a [`flood`] body handed to hyper.
static FLOODED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// `total` bytes in 16 KiB frames, counted in [`FLOODED`], then nothing
/// (the body stays open).
fn flood(total: usize) -> MockBody {
    let mut left = total;
    let frames = futures_util::stream::poll_fn(move |_| {
        if left == 0 {
            return std::task::Poll::Pending;
        }
        let n = left.min(16 * 1024);
        left -= n;
        FLOODED.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
        std::task::Poll::Ready(Some(Ok(Frame::data(Bytes::from(vec![b'x'; n])))))
    });
    http_body_util::StreamBody::new(frames).boxed_unsync()
}

/// Echoes a WebSocket session: text and binary messages come back as they
/// were; a resize control message (`{"type":"resize",...}`) is answered
/// with `resize:<cols>x<rows>`.
async fn ws_echo(upgrade: hyper::upgrade::OnUpgrade) {
    let Ok(up) = upgrade.await else {
        return;
    };
    let mut ws = WebSocketStream::from_raw_socket(TokioIo::new(up), Role::Server, None).await;
    while let Some(Ok(msg)) = ws.next().await {
        let reply = match msg {
            Message::Text(t) => match serde_json::from_str::<serde_json::Value>(&t) {
                Ok(v) if v["type"] == "resize" => {
                    Message::text(format!("resize:{}x{}", v["cols"], v["rows"]))
                }
                _ => Message::Text(t),
            },
            Message::Binary(b) => Message::Binary(b),
            _ => continue,
        };
        if ws.send(reply).await.is_err() {
            return;
        }
    }
}

/// `/agent/<sandbox>[--<service>]/...`, routed and authorized as the
/// endpoint does: only declared routes of the serving sandbox; in
/// restricted mode the key in `x-vos-key` (or the owner key) must be
/// allowed and must have signed. Echoes what the agent would see;
/// `/slow?ms=N` answers after N ms, `/stream?n=N&ms=M` streams N parts M
/// ms apart, `/truncate?n=N` sends N bytes and is cut, and a WebSocket
/// upgrade on a route declared with `websocket` opens an echo session (on
/// `/flood` it gets a long 502, on `/long-error` an `ApiError` of 8000
/// bytes).
///
/// In restricted mode a signed call with a valid connection proof
/// (`x-vos-conn-sig` over this connection's exporter value) binds the
/// connection to its key, as the endpoint does (design D.5.1): a later call there
/// without any signature header counts for that key, another key's
/// signature is refused, and answers to the bound key carry
/// `x-vos-conn-key`. The echo says whether the call was `signed`.
async fn agent(mock: &Mock, bound: &Bound, mut req: Request<Incoming>) -> Response<MockBody> {
    let method = req.method().as_str().to_string();
    let path = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_default();
    let headers = req.headers().clone();
    let refuse = |status, msg: &str| boxed(err(status, msg));
    let Some(target) = parse_agent_target(&path) else {
        return refuse(StatusCode::NOT_FOUND, "not found");
    };
    let route = {
        let st = mock.state.lock().unwrap();
        let Some(spec) = st.tracker.serving_spec(target.sandbox) else {
            return refuse(StatusCode::NOT_FOUND, "no such sandbox");
        };
        let Some(route) = spec.route(target.route_name()) else {
            return refuse(StatusCode::NOT_FOUND, "no such route");
        };
        route.clone()
    };
    let ws = header(&headers, "upgrade").is_some_and(|u| u.eq_ignore_ascii_case("websocket"));
    if ws && !route.websocket {
        return refuse(StatusCode::FORBIDDEN, "no WebSocket sessions on this route");
    }
    let upgrade = ws.then(|| hyper::upgrade::on(&mut req));
    let body = match Limited::new(req.into_body(), 64 * 1024 * 1024)
        .collect()
        .await
    {
        Ok(b) => b.to_bytes(),
        Err(_) => return refuse(StatusCode::PAYLOAD_TOO_LARGE, "body"),
    };
    if body.len() as u64 > route.max_request_bytes {
        return refuse(StatusCode::PAYLOAD_TOO_LARGE, "over the route's limit");
    }
    let kind = if ws {
        CallKind::Websocket
    } else {
        CallKind::Request
    };
    let signed = SignedRequest {
        kind,
        method: &method,
        path: &path,
        headers: &headers,
        body: &body,
    };
    let sig_headers = [
        HDR_TS,
        HDR_SIG,
        HDR_KEY,
        HDR_BODY_LEN,
        HDR_BODY_SHA256,
        HDR_NONCE,
    ];
    let has_sig = sig_headers.iter().any(|h| headers.contains_key(*h));
    let mut was_signed = false;
    let caller_key = if mock.access.requires_signature() {
        let st = mock.state.lock().unwrap();
        let bound_key = *bound.key.lock().unwrap();
        let key = match bound_key.filter(|k| !has_sig && !ws && st.tracker.call_key_allowed(k)) {
            Some(k) => k,
            None => match verify_agent_signature(mock, &st, &signed) {
                Ok(key) if bound_key.is_some_and(|b| b != key) => {
                    return refuse(StatusCode::UNAUTHORIZED, "bound to another caller key");
                }
                Ok(key) => {
                    was_signed = true;
                    key
                }
                Err(why) => return refuse(StatusCode::UNAUTHORIZED, why),
            },
        };
        // As the endpoint: with per-caller isolation a key reaches only its
        // own sandbox, whether it signed this call or the connection is
        // bound to it.
        if st.tracker.is_per_caller()
            && st.tracker.sandbox_of(&key).as_deref() != Some(target.sandbox)
        {
            return refuse(
                StatusCode::FORBIDDEN,
                "this sandbox belongs to another caller",
            );
        }
        Some(key)
    } else {
        None
    };
    if was_signed && let Some(proof) = header(&headers, HDR_CONN_SIG) {
        let key = caller_key.unwrap();
        let valid = !ws
            && bound.exporter.is_some_and(|e| {
                vopenshell_protocol::bytes::b64_decode(proof)
                    .ok()
                    .is_some_and(|s| {
                        keys::verify_signature(
                            "connection proof",
                            &key,
                            &vopenshell_protocol::call::conn_bind_signing_message(&mock.spki, &e),
                            &s,
                        )
                        .is_ok()
                    })
            });
        if !valid {
            return refuse(StatusCode::UNAUTHORIZED, "bad connection proof");
        }
        bound.key.lock().unwrap().get_or_insert(key);
    }
    let conn_key = caller_key
        .filter(|k| *bound.key.lock().unwrap() == Some(*k))
        .map(|k| format_key_header(&k));
    let caller = caller_key.map(|k| format_key_header(&k));
    // Public mode reads no signature: every request is an unsigned one.
    if mock.faults.public_slots_full && !mock.access.requires_signature() {
        return refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "too many calls in progress; retry later",
        );
    }
    if upgrade.is_some() && target.forward.starts_with("/flood") {
        // An agent that answers an upgrade with a long ordinary answer
        // (64 MiB, then held open).
        return Response::builder()
            .status(StatusCode::BAD_GATEWAY)
            .body(flood(64 << 20))
            .unwrap();
    }
    if upgrade.is_some() && target.forward.starts_with("/long-error") {
        // An agent's own refusal, in the endpoint's format.
        return refuse(StatusCode::SERVICE_UNAVAILABLE, &"y".repeat(8000));
    }
    if let Some(upgrade) = upgrade {
        let Some(key) = header(&headers, "sec-websocket-key") else {
            return refuse(StatusCode::BAD_REQUEST, "no Sec-WebSocket-Key");
        };
        tokio::spawn(ws_echo(upgrade));
        let mut r = Response::new(Full::new(Bytes::new()));
        *r.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
        let h = r.headers_mut();
        h.insert("upgrade", http::HeaderValue::from_static("websocket"));
        h.insert("connection", http::HeaderValue::from_static("Upgrade"));
        h.insert(
            "sec-websocket-accept",
            derive_accept_key(key.as_bytes()).parse().unwrap(),
        );
        return boxed(r);
    }
    let query = |key: &str| -> Option<u64> {
        let (_, q) = target.forward.split_once('?')?;
        q.split('&')
            .find_map(|kv| kv.strip_prefix(key)?.strip_prefix('=')?.parse().ok())
    };
    let route_path = target.forward.split('?').next().unwrap_or("/");
    match route_path {
        "/slow" => {
            tokio::time::sleep(std::time::Duration::from_millis(query("ms").unwrap_or(0))).await;
        }
        "/stream" => {
            let parts = (0..query("n").unwrap_or(1))
                .map(|i| Bytes::from(format!("part-{i}\n")))
                .collect();
            let gap = std::time::Duration::from_millis(query("ms").unwrap_or(0));
            let mut r = Response::new(streamed(parts, gap, false));
            r.headers_mut().insert(
                "content-type",
                http::HeaderValue::from_static("text/event-stream"),
            );
            if let Some(k) = &conn_key {
                r.headers_mut().insert(HDR_CONN_KEY, k.parse().unwrap());
            }
            return r;
        }
        "/truncate" => {
            let n = query("n").unwrap_or(1) as usize;
            return Response::new(streamed(
                vec![Bytes::from(vec![b'x'; n])],
                std::time::Duration::ZERO,
                true,
            ));
        }
        _ => {}
    }
    let mut r = reply(
        StatusCode::OK,
        json!({
            "method": method,
            "sandbox": target.sandbox,
            "host": service_host(target.sandbox, target.route_name()),
            "path": target.forward,
            "caller": caller,
            "signed": was_signed,
            "body": String::from_utf8_lossy(&body),
        }),
    );
    if let Some(k) = &conn_key {
        r.headers_mut().insert(HDR_CONN_KEY, k.parse().unwrap());
    }
    boxed(r)
}

struct Harness {
    endpoint: Endpoint,
    mock: Arc<Mock>,
    owner: SigningKey,
    state: StateDir,
    dir: PathBuf,
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn tmpdir(tag: &str) -> PathBuf {
    let mut r = [0u8; 8];
    vopenshell_client::evidence::os_random(&mut r).unwrap();
    let d = std::env::temp_dir().join(format!("vos-it-{tag}-{}", hex::encode(r)));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn caller(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[0x60 + n; 32])
}

async fn start(access: AccessMode, faults: Faults, tag: &str) -> Harness {
    let tc = testcert::TestCert::generate([0x42; 32]);
    let spki = sha256(&tc.spki_der);
    let owner = SigningKey::from_bytes(&[0x11; 32]);
    let signer = SigningKey::from_bytes(&[0x22; 32]);
    let boot_id = BootId([0x33; 16]);
    let mock = Arc::new(Mock {
        boot_id,
        owner_pub: owner.verifying_key().to_bytes(),
        access,
        spki,
        signer,
        faults: faults.clone(),
        state: Mutex::new(MockState {
            ledger: vec![],
            tracker: vopenshell_policy_check::ledger_tracker(),
            received_secrets: vec![],
            pending: None,
            defer_next: false,
            refuse_next: None,
            deploy_requests: 0,
            refuse_early: None,
            busy: false,
            status_polls: 0,
            evidence_refusals: VecDeque::new(),
            evidence_requests: 0,
            include_ccel: Vec::new(),
            refuse_include_ccel: false,
        }),
    });
    {
        let mut st = mock.state.lock().unwrap();
        let ledger_spki = faults.foreign_spki.unwrap_or(spki);
        append(
            &mut st,
            EventBody::Genesis(GenesisBody {
                boot_id,
                platform: Platform::Mock,
                release_id: RELEASE_ID.into(),
                pcr8_start: Digest32::ZERO,
                attestd_version: "test".into(),
            }),
        );
        append(
            &mut st,
            EventBody::OwnerKey(OwnerKeyBody {
                owner_pubkey_b64: Base64Bytes::new(mock.owner_pub.to_vec()),
                access,
            }),
        );
        append(
            &mut st,
            EventBody::EndpointKey(EndpointKeyBody {
                spki_sha256: ledger_spki,
            }),
        );
        append(
            &mut st,
            EventBody::GatewayReady(GatewayReadyBody {
                gateway_version: GATEWAY_VERSION.into(),
                gateway_toml_sha256: sha256(GATEWAY_TOML_BASE.as_bytes()),
                ca_cert_sha256: sha256(b"ca"),
                ca_key_destroyed: true,
                provision_cert_sha256: sha256(b"provision cert"),
                provision_cert_not_after: now() + 24 * 3600,
            }),
        );
    }
    let server_config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![rustls::pki_types::CertificateDer::from(tc.cert_der.clone())],
        rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
            tc.key_pkcs8_der.clone(),
        )),
    )
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let m = mock.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            let m = m.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let exporter = {
                    let c = tls.get_ref().1;
                    (c.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3))
                        .then(|| {
                            c.export_keying_material(
                                [0u8; 32],
                                vopenshell_protocol::call::CONN_BIND_EXPORTER_LABEL,
                                None,
                            )
                            .ok()
                        })
                        .flatten()
                };
                let bound = Arc::new(ConnState {
                    exporter,
                    key: Mutex::default(),
                });
                let svc =
                    hyper::service::service_fn(move |req| handle(m.clone(), bound.clone(), req));
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), svc)
                    .with_upgrades()
                    .await;
            });
        }
    });
    let dir = tmpdir(tag);
    Harness {
        endpoint: Endpoint {
            host: "127.0.0.1".into(),
            port,
        },
        mock,
        owner,
        state: StateDir::at(dir.join("state")),
        dir,
    }
}

fn sandbox(name: &str) -> SandboxSpec {
    SandboxSpec {
        name: name.into(),
        policy_yaml: POLICY_YAML.into(),
        command: vec!["python3".into(), "-m".into(), "http.server".into()],
        env: BTreeMap::new(),
        services: vec![ServiceSpec::default_route(8080)],
        interactive: false,
        resources: None,
    }
}

fn gh_credentials() -> BTreeMap<String, BTreeMap<String, String>> {
    [(
        "gh".to_string(),
        [("GITHUB_TOKEN".to_string(), "ghp_test_secret".to_string())].into(),
    )]
    .into()
}

impl Harness {
    fn opts(&self, stage: Stage) -> VerifyOptions {
        VerifyOptions {
            endpoint: self.endpoint.clone(),
            owner_pubkey: self.owner.verifying_key().to_bytes(),
            access: Some(self.mock.access),
            stage,
            manifest: manifest(),
            policy: LocalPolicy {
                allow_mock: true,
                ..LocalPolicy::default()
            },
            anchors: TrustAnchors {
                mock_signer_pubkeys: vec![self.mock.signer.verifying_key().to_bytes()],
                ..TrustAnchors::default()
            },
            collect: CollectOptions {
                fetch: false,
                ..CollectOptions::default()
            },
        }
    }

    fn tar(&self, image: &str) -> PathBuf {
        let p = self.dir.join(format!("{image}.tar"));
        std::fs::write(&p, format!("pretend this is a docker save tar of {image}")).unwrap();
        p
    }

    /// The deployment: the tar of image `agent`, provider `gh`, sandbox
    /// `demo`; in restricted mode the callers are the owner key and caller 1.
    fn plan(&self) -> DeployPlan {
        DeployPlan {
            access: self.mock.access,
            callers: if self.mock.access == AccessMode::Restricted {
                vec![
                    self.owner.verifying_key().to_bytes(),
                    caller(1).verifying_key().to_bytes(),
                ]
            } else {
                vec![]
            },
            image: PlanImage::Tar {
                path: self.tar("agent"),
            },
            providers: vec![ProviderRef {
                name: "gh".into(),
                provider_type: "github".into(),
            }],
            sandbox: sandbox("demo"),
            credentials: gh_credentials(),
            isolation: None,
        }
    }

    /// The image entry of `plan`'s request, and the deploy body.
    fn image_of(&self, plan: &DeployPlan) -> (ImageSource, Vec<u8>) {
        match &plan.image {
            PlanImage::Tar { path } => {
                let tar = std::fs::read(path).unwrap();
                (
                    ImageSource::Upload {
                        tar_sha256: sha256(&tar),
                        tar_size: tar.len() as u64,
                    },
                    tar,
                )
            }
        }
    }

    /// The request `plan` signs for this boot.
    fn request(&self, plan: &DeployPlan) -> DeployRequest {
        plan.request(self.mock.boot_id, self.image_of(plan).0)
    }

    /// Hands `plan`'s deployment to the mock's deploy handler without the
    /// client's network path (for verify-only tests). Returns the
    /// handler's status.
    fn direct_deploy(&self, plan: &DeployPlan) -> StatusCode {
        let (_, body) = self.image_of(plan);
        let signed = sign_request(self.request(plan), &self.owner).unwrap();
        let mut headers = http::HeaderMap::new();
        headers.insert(HDR_DEPLOY, signed.to_header().unwrap().parse().unwrap());
        let secrets = deploy_secrets(&plan.credentials);
        headers.insert(HDR_SECRETS, secrets.to_header().unwrap().parse().unwrap());
        deploy(&self.mock, &headers, &Bytes::from(body)).status()
    }

    /// [`Harness::direct_deploy`] of [`Harness::plan`] with `routes`, and
    /// the sandbox declared interactive or not.
    fn direct_deploy_routes(&self, routes: &[ServiceSpec], interactive: bool) -> StatusCode {
        let mut plan = self.plan();
        plan.sandbox.services = routes.to_vec();
        plan.sandbox.interactive = interactive;
        self.direct_deploy(&plan)
    }

    fn ledger_len(&self) -> usize {
        self.mock.state.lock().unwrap().ledger.len()
    }

    fn deploy_requests(&self) -> u32 {
        self.mock.state.lock().unwrap().deploy_requests
    }

    /// The digest of the request `plan` signs.
    fn request_digest(&self, plan: &DeployPlan) -> Digest32 {
        self.request(plan).digest().unwrap()
    }

    fn tracker(&self) -> LedgerTracker {
        self.mock.state.lock().unwrap().tracker.clone()
    }
}

fn quiet(_: &str) {}

async fn deploy_ok(
    h: &Harness,
    plan: &DeployPlan,
    opts: &VerifyOptions,
) -> Box<vopenshell_client::deploy::DeployCompleted> {
    match run_deploy(plan, &h.owner, opts, &h.state, &mut quiet)
        .await
        .unwrap()
    {
        DeployOutcome::Completed(d) => {
            assert!(d.final_session.passed(), "{}", d.final_session.tree);
            d
        }
        DeployOutcome::NotDeployed { session, reason } => {
            panic!("not deployed: {reason}\n{}", session.tree)
        }
    }
}

fn not_deployed_reason(outcome: DeployOutcome) -> String {
    match outcome {
        DeployOutcome::NotDeployed { reason, .. } => reason,
        DeployOutcome::Completed(d) => panic!("deployed:\n{}", d.final_session.tree),
    }
}

/// Asserts a real FAIL from the verifier (not a panic) in which at least
/// one of `ids` failed.
fn assert_fails(tree: &ClaimTree, expected: &[&str]) {
    assert_eq!(tree.verdict, Verdict::Fail, "{tree}");
    assert!(
        tree.find(vopenshell_client::verify::CLAIM_VERIFIER)
            .is_none(),
        "the verifier panicked:\n{tree}"
    );
    assert!(
        expected.iter().any(|id| tree
            .find(id)
            .is_some_and(|c| c.worst() == ClaimStatus::Fail)),
        "none of {expected:?} failed:\n{tree}"
    );
}

fn status_of(tree: &ClaimTree, id: &str) -> ClaimStatus {
    tree.find(id)
        .unwrap_or_else(|| panic!("no claim {id}:\n{tree}"))
        .status
}

fn agent_call(method: &str, path: &str, body: &'static [u8]) -> AgentCall {
    AgentCall {
        method: method.into(),
        path: path.into(),
        body: CallBody::from(body),
        headers: vec![("content-type".into(), "application/json".into())],
    }
}

#[tokio::test]
async fn private_deploy_then_signed_call() {
    let h = start(AccessMode::Restricted, Faults::default(), "private").await;
    let plan = h.plan();
    let done = deploy_ok(&h, &plan, &h.opts(Stage::Deployed)).await;
    assert_eq!(done.pre_tree.verdict, Verdict::Pass, "{}", done.pre_tree);
    let r = done.response.as_ref().unwrap();
    assert!(r.ok && r.phase == Phase::Closed, "{r:?}");
    assert!(done.record_path.is_some());
    // Deploy success comes after CLOSED, with ADMIT exactly this request.
    let tree = &done.final_session.tree;
    for id in [ids::DEPLOY_CLOSED, ids::DEPLOY_ADMIT, ids::DEPLOY_IMAGE] {
        assert_eq!(status_of(tree, id), ClaimStatus::Pass, "{id}\n{tree}");
    }
    let policy = &done.final_session.record.policy;
    assert_eq!(
        policy.expected_deploy,
        Some(done.signed.request.digest().unwrap())
    );
    assert_eq!(policy.expected_policy.as_deref(), Some(POLICY_YAML));
    // The secrets reached the endpoint intact.
    {
        let st = h.mock.state.lock().unwrap();
        assert_eq!(
            st.received_secrets[0].provider_credentials["gh"]["GITHUB_TOKEN"],
            "ghp_test_secret"
        );
    }
    let rec: serde_json::Value =
        serde_json::from_slice(&std::fs::read(done.record_path.as_ref().unwrap()).unwrap())
            .unwrap();
    assert_eq!(rec["final_verdict"], "PASS");
    assert_eq!(rec["sandbox"], "demo");
    assert!(rec["image"]["upload"]["tar_sha256"].is_string(), "{rec}");

    // Signed call on the final session, to sandbox demo.
    let mut session = done.final_session;
    let call = agent_call("POST", "/agent/demo/run?x=1", b"{\"q\":1}");
    let resp = call_agent(&mut session, &call, Some(&h.owner))
        .await
        .unwrap();
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body_text());
    let echoed: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(echoed["path"], "/run?x=1");
    assert_eq!(echoed["host"], "default--demo.openshell.localhost");
    assert_eq!(
        echoed["caller"],
        format_key_header(&h.owner.verifying_key().to_bytes())
    );

    // Private access refuses unsigned calls client-side, and a foreign key.
    let e = call_agent(&mut session, &call, None).await.unwrap_err();
    assert!(format!("{e:#}").contains("must be signed"), "{e:#}");
    let stranger = SigningKey::from_bytes(&[0x55; 32]);
    assert!(
        call_agent(&mut session, &call, Some(&stranger))
            .await
            .is_err()
    );
    // Another sandbox is refused before anything is sent.
    let other = agent_call("GET", "/agent/other/", b"");
    let e = call_agent(&mut session, &other, Some(&h.owner))
        .await
        .unwrap_err();
    assert!(
        format!("{e:#}").contains("sandbox other is not serving: this boot serves only demo"),
        "{e:#}"
    );
    // The legacy path form is refused.
    let legacy = agent_call("GET", "/agent/", b"");
    assert!(
        call_agent(&mut session, &legacy, Some(&h.owner))
            .await
            .is_err()
    );

    // After the connection drops, the session reconnects with the key pinned.
    session.reconnect_pinned().await.unwrap();
    let call = agent_call("POST", "/agent/demo/run?x=2", b"{\"q\":2}");
    let resp = call_agent(&mut session, &call, Some(&h.owner))
        .await
        .unwrap();
    assert_eq!(resp.status, StatusCode::OK);

    // The caller's timeout: an answer within it arrives; a later one is
    // given up on, with the sandbox and the timeout named.
    let slow = agent_call("GET", "/agent/demo/slow?ms=1500", b"");
    let resp = call_agent_with_timeout(
        &mut session,
        &slow,
        Some(&h.owner),
        CallTimeout::from_secs(5).unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(resp.status, StatusCode::OK);
    let slower = agent_call("GET", "/agent/demo/slow?ms=3000", b"");
    let started = std::time::Instant::now();
    let e = call_agent_with_timeout(
        &mut session,
        &slower,
        Some(&h.owner),
        CallTimeout::from_secs(1).unwrap(),
    )
    .await
    .unwrap_err();
    assert!(
        format!("{e:#}").contains("sandbox demo did not answer within the call timeout (1 s"),
        "{e:#}"
    );
    assert!(started.elapsed() < std::time::Duration::from_millis(2500));

    // A second deployment is refused before any upload: the boot is no
    // longer at stage pre-deploy.
    let len = h.ledger_len();
    let mut again = h.plan();
    again.sandbox.name = "demo-2".into();
    let reason = not_deployed_reason(
        run_deploy(
            &again,
            &h.owner,
            &h.opts(Stage::Deployed),
            &h.state,
            &mut quiet,
        )
        .await
        .unwrap(),
    );
    assert!(
        reason.contains("the verdict at stage pre-deploy is FAIL"),
        "{reason}"
    );
    assert_eq!(h.ledger_len(), len);
    assert_eq!(h.deploy_requests(), 1);
}

#[tokio::test]
async fn allowlist_deploy_and_callers() {
    let h = start(AccessMode::Restricted, Faults::default(), "allowlist").await;
    let (c1, c2, c3) = (caller(1), caller(2), caller(3));
    // The plan's own check refuses a caller listed twice before the boot
    // is used.
    let mut bad = h.plan();
    bad.callers.push(c1.verifying_key().to_bytes());
    let e = run_deploy(
        &bad,
        &h.owner,
        &h.opts(Stage::Deployed),
        &h.state,
        &mut quiet,
    )
    .await
    .unwrap_err();
    assert!(format!("{e:#}").contains("duplicate caller key"), "{e:#}");
    assert_eq!(h.ledger_len(), 4);
    assert_eq!(h.deploy_requests(), 0);

    // Callers 1 and 2.
    let mut plan = h.plan();
    plan.callers = vec![c1.verifying_key().to_bytes(), c2.verifying_key().to_bytes()];
    let done = deploy_ok(&h, &plan, &h.opts(Stage::Deployed)).await;
    assert_eq!(done.response.as_ref().unwrap().phase, Phase::Closed);
    let mut session = done.final_session;
    for c in [&c1, &c2] {
        let call = agent_call("POST", "/agent/demo/x", b"{}");
        let resp = call_agent(&mut session, &call, Some(c)).await.unwrap();
        assert_eq!(resp.status, StatusCode::OK, "{}", resp.body_text());
        let echoed: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(
            echoed["caller"],
            format_key_header(&c.verifying_key().to_bytes())
        );
        assert_eq!(echoed["sandbox"], "demo");
    }
    // A stranger is refused before sending; so is the owner, which this
    // deployment does not list; an unsigned call is refused.
    let call = agent_call("POST", "/agent/demo/x", b"{}");
    let e = call_agent(&mut session, &call, Some(&c3))
        .await
        .unwrap_err();
    assert!(
        format!("{e:#}").contains("is not a caller of the deployment"),
        "{e:#}"
    );
    let e = call_agent(&mut session, &call, Some(&h.owner))
        .await
        .unwrap_err();
    assert!(
        format!("{e:#}").contains("the owner key may call only if the deployment lists it"),
        "{e:#}"
    );
    assert!(call_agent(&mut session, &call, None).await.is_err());
    let t = h.tracker();
    assert!(t.is_closed());
    assert_eq!(
        t.callers(),
        vec![c1.verifying_key().to_bytes(), c2.verifying_key().to_bytes()]
    );

    // The expected callers hold (everyone who may call; the owner key is
    // not among them); another set fails access.callers.
    let mut opts = h.opts(Stage::Deployed);
    opts.policy.expected_callers = Some(
        [c1.verifying_key().to_bytes(), c2.verifying_key().to_bytes()]
            .into_iter()
            .collect::<BTreeSet<_>>(),
    );
    let s = verify_endpoint(&opts, &h.state).await.unwrap();
    assert!(s.passed(), "{}", s.tree);
    opts.policy.expected_callers = Some(BTreeSet::new());
    let s = verify_endpoint(&opts, &h.state).await.unwrap();
    assert_fails(&s.tree, &[ids::ACCESS_CALLERS]);

    // Nothing more after CLOSED.
    let mut more = h.plan();
    more.callers = vec![c3.verifying_key().to_bytes()];
    let reason = not_deployed_reason(
        run_deploy(
            &more,
            &h.owner,
            &h.opts(Stage::Deployed),
            &h.state,
            &mut quiet,
        )
        .await
        .unwrap(),
    );
    assert!(reason.contains("pre-deploy"), "{reason}");
    assert_eq!(h.deploy_requests(), 1);
}

#[tokio::test]
async fn per_caller_template_path_names_the_callers_sandbox() {
    let h = start(AccessMode::Restricted, Faults::default(), "percaller").await;
    let (c1, c2, c3) = (caller(1), caller(2), caller(3));
    let mut plan = h.plan();
    plan.callers = vec![c1.verifying_key().to_bytes(), c2.verifying_key().to_bytes()];
    plan.isolation = Some(Isolation::PerCaller);
    plan.sandbox.services = vec![
        ServiceSpec::default_route(8080),
        route("term", 7681, true, 1024),
    ];
    plan.sandbox.interactive = true;
    plan.sandbox.resources = Some(SandboxResources {
        cpu_millis: Some(500),
        memory_bytes: Some(256 << 20),
    });
    let done = deploy_ok(&h, &plan, &h.opts(Stage::Deployed)).await;
    assert_eq!(done.response.as_ref().unwrap().phase, Phase::Closed);
    assert_eq!(h.tracker().serving_names(), vec!["demo-1", "demo-2"]);

    // The owner's session has no caller key: nothing is rewritten.
    let (p, rewritten) = resolve_agent_path(&done.final_session, "/agent/demo/x").unwrap();
    assert_eq!((p.as_str(), rewritten), ("/agent/demo/x", false));

    for (c, own, other) in [(&c1, "demo-1", "demo-2"), (&c2, "demo-2", "demo-1")] {
        let key = c.verifying_key().to_bytes();
        let mut opts = h.opts(Stage::Deployed);
        opts.policy.caller_pubkey = Some(key);
        let mut session = verify_endpoint(&opts, &h.state).await.unwrap();
        assert!(session.passed(), "{}", session.tree);

        // The deployment's name, on the default route or a named one,
        // stands for the caller's own sandbox; the signed path is the
        // rewritten one, which the endpoint routes by the key.
        for (given, want) in [
            ("/agent/demo/x?q=1", format!("/agent/{own}/x?q=1")),
            ("/agent/demo", format!("/agent/{own}")),
            ("/agent/demo--term/ws", format!("/agent/{own}--term/ws")),
        ] {
            let (p, rewritten) = resolve_agent_path(&session, given).unwrap();
            assert_eq!((p.as_str(), rewritten), (want.as_str(), true), "{given}");
        }
        let (p, _) = resolve_agent_path(&session, "/agent/demo/x?q=1").unwrap();
        let resp = call_agent(&mut session, &agent_call("POST", &p, b"{}"), Some(c))
            .await
            .unwrap();
        assert_eq!(resp.status, StatusCode::OK, "{}", resp.body_text());
        let echoed: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(echoed["sandbox"], own);
        assert_eq!(echoed["caller"], format_key_header(&key));
        assert_eq!(echoed["path"], "/x?q=1");

        // A WebSocket session and a terminal on the named route, by the
        // deployment's name: the upgrade, signed over the rewritten path,
        // reaches the caller's own sandbox.
        for kind in [SessionKind::Session, SessionKind::Terminal] {
            let (p, _) = resolve_agent_path(&session, "/agent/demo--term/ws").unwrap();
            let (mut ws, target) = open_session(
                &mut session,
                &p,
                Some(c),
                kind,
                std::time::Duration::from_secs(10),
            )
            .await
            .unwrap();
            assert_eq!(target.sandbox, own);
            ws.send(Message::text("hello")).await.unwrap();
            assert_eq!(ws.next().await.unwrap().unwrap(), Message::text("hello"));
            ws.close(None).await.unwrap();
        }
        // Another caller's terminal is refused before sending.
        let e = open_session(
            &mut session,
            &format!("/agent/{other}--term/ws"),
            Some(c),
            SessionKind::Terminal,
            std::time::Duration::from_secs(10),
        )
        .await
        .unwrap_err();
        assert!(
            format!("{e:#}").contains("belongs to another caller"),
            "{e:#}"
        );

        // The caller's own sandbox and another caller's are left as they
        // are; the client refuses another caller's sandbox before sending,
        // and the unresolved deployment name too.
        for kept in [format!("/agent/{own}/y"), format!("/agent/{other}/y")] {
            let (p, rewritten) = resolve_agent_path(&session, &kept).unwrap();
            assert_eq!((p.as_str(), rewritten), (kept.as_str(), false));
        }
        let path = format!("/agent/{other}/y");
        let e = call_agent(&mut session, &agent_call("POST", &path, b"{}"), Some(c))
            .await
            .unwrap_err();
        assert!(
            format!("{e:#}").contains(&format!(
                "belongs to another caller: your key's sandbox on this boot is {own}"
            )),
            "{e:#}"
        );
        let e = call_agent(
            &mut session,
            &agent_call("POST", "/agent/demo/y", b"{}"),
            Some(c),
        )
        .await
        .unwrap_err();
        assert!(
            format!("{e:#}").contains(&format!("your key's sandbox on this boot is {own}")),
            "{e:#}"
        );
    }

    // A key that is not a caller fails verification, so no path is
    // resolved from its ledger.
    let mut opts = h.opts(Stage::Deployed);
    opts.policy.caller_pubkey = Some(c3.verifying_key().to_bytes());
    let session = verify_endpoint(&opts, &h.state).await.unwrap();
    assert!(!session.passed(), "{}", session.tree);
    assert!(resolve_agent_path(&session, "/agent/demo/x").is_err());
}

#[tokio::test]
async fn public_open_calls_and_policy_expectations() {
    let h = start(AccessMode::Public, Faults::default(), "public").await;
    let done = deploy_ok(&h, &h.plan(), &h.opts(Stage::Deployed)).await;
    // The tar's hash and size are in the evidence (ADMIT's request).
    let evidence = serde_json::to_string(&done.final_session.evidence).unwrap();
    let tar = std::fs::read(h.dir.join("agent.tar")).unwrap();
    assert!(evidence.contains(&sha256(&tar).to_hex()));

    // An end user verifies with the expected policy hash and calls
    // unsigned.
    let mut opts = h.opts(Stage::Deployed);
    opts.access = None;
    let hash = format!("sha256:{}", sha256(POLICY_YAML.as_bytes()));
    opts.policy.expected_policy_hash = Some(hash);
    let mut user = verify_endpoint(&opts, &h.state).await.unwrap();
    assert!(user.passed(), "{}", user.tree);
    assert_eq!(user.access, Some(AccessMode::Public));
    assert!(!user.access_pinned);
    assert_eq!(
        status_of(&user.tree, vopenshell_client::verify::CLAIM_ACCESS),
        ClaimStatus::Info
    );
    let call = agent_call("GET", "/agent/demo/", b"");
    let resp = call_agent(&mut user, &call, None).await.unwrap();
    assert_eq!(resp.status, StatusCode::OK);
    // A key given in public mode is not used.
    let resp = call_agent(&mut user, &call, Some(&caller(3)))
        .await
        .unwrap();
    let echoed: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(echoed["caller"], serde_json::Value::Null);

    // A different expected policy hash fails the read-back check, and the
    // verdict; so does another expected policy YAML.
    opts.policy.expected_policy_hash = Some("sha256:00".into());
    let user = verify_endpoint(&opts, &h.state).await.unwrap();
    assert_fails(&user.tree, &[ids::POLICY_READBACK]);
    assert!(
        user.tree
            .find(ids::POLICY_READBACK)
            .unwrap()
            .detail
            .contains("is not the expected sha256:00")
    );
    let mut opts = h.opts(Stage::Deployed);
    opts.policy.expected_policy = Some("version: 1\n".into());
    let user = verify_endpoint(&opts, &h.state).await.unwrap();
    assert_fails(&user.tree, &[ids::POLICY_EFFECTIVE]);
}

#[tokio::test]
async fn deploy_polls_status_until_closed() {
    let faults = Faults {
        defer_close: true,
        ..Faults::default()
    };
    let h = start(AccessMode::Restricted, faults, "poll").await;
    let plan = h.plan();
    let mut log = Vec::new();
    let out = run_deploy(
        &plan,
        &h.owner,
        &h.opts(Stage::Deployed),
        &h.state,
        &mut |m: &str| log.push(m.to_string()),
    )
    .await
    .unwrap();
    let DeployOutcome::Completed(done) = out else {
        panic!("not deployed")
    };
    assert_eq!(done.response.as_ref().unwrap().phase, Phase::Admitted);
    let st = done.status.as_ref().unwrap();
    assert_eq!(st.phase, Phase::Closed);
    assert_eq!(st.serving_sandbox.as_deref(), Some("demo"));
    assert!(done.final_session.passed(), "{}", done.final_session.tree);
    assert!(
        log.iter().any(|l| l.contains("ledger phase: closed")),
        "{log:?}"
    );
}

#[tokio::test]
async fn deploy_recovers_from_a_lost_answer() {
    let faults = Faults {
        garbled_deploy_reply: true,
        ..Faults::default()
    };
    let h = start(AccessMode::Public, faults, "lost").await;
    let plan = h.plan();
    let out = run_deploy(
        &plan,
        &h.owner,
        &h.opts(Stage::Deployed),
        &h.state,
        &mut quiet,
    )
    .await
    .unwrap();
    let DeployOutcome::Completed(done) = out else {
        panic!("not deployed")
    };
    assert!(done.response.is_none());
    assert!(done.upload_error.as_deref().unwrap().contains("502"));
    assert!(done.final_session.passed(), "{}", done.final_session.tree);
}

#[tokio::test]
async fn refusal_before_admission_records_nothing_and_reopens() {
    let h = start(AccessMode::Restricted, Faults::default(), "refuse").await;
    h.mock.state.lock().unwrap().refuse_next = Some("image config refused (test)".into());
    let plan = h.plan();
    let e = run_deploy(
        &plan,
        &h.owner,
        &h.opts(Stage::Deployed),
        &h.state,
        &mut quiet,
    )
    .await
    .unwrap_err();
    let e = format!("{e:#}");
    assert!(
        e.contains("refused before admission") && e.contains("image config refused (test)"),
        "{e}"
    );
    // Nothing was recorded and deploy is open again: the owner can retry.
    assert_eq!(h.ledger_len(), 4);
    assert!(h.tracker().deploy_open());
    deploy_ok(&h, &plan, &h.opts(Stage::Deployed)).await;
    assert_eq!(h.deploy_requests(), 2);
}

/// An explicit `--expect-deploy` pin is compared with the request before
/// anything is uploaded, and kept for the appraisal after the deployment.
#[tokio::test]
async fn deploy_pin_is_checked_before_upload() {
    let h = start(AccessMode::Restricted, Faults::default(), "pins").await;
    let plan = h.plan();
    let digest = h.request_digest(&plan);
    // A pin that is not this request: refused without contacting the
    // deploy route, nothing recorded.
    let mut opts = h.opts(Stage::Deployed);
    opts.policy.expected_deploy = Some(Digest32::ZERO);
    let reason = not_deployed_reason(
        run_deploy(&plan, &h.owner, &opts, &h.state, &mut quiet)
            .await
            .unwrap(),
    );
    assert!(reason.contains("you expect request sha256"), "{reason}");
    assert_eq!(h.ledger_len(), 4);
    assert_eq!(h.deploy_requests(), 0);
    // The right pin deploys, and the appraisal after the deployment checks
    // it.
    opts.policy.expected_deploy = Some(digest);
    let done = deploy_ok(&h, &plan, &opts).await;
    assert_eq!(done.signed.request.digest().unwrap(), digest);
    assert_eq!(h.deploy_requests(), 1);
    assert_eq!(
        status_of(&done.final_session.tree, ids::DEPLOY_ADMIT),
        ClaimStatus::Pass
    );
}

/// Regression (audit A15): expectations about the boot after the
/// deployment that the deployment already contradicts are refused before
/// anything is signed or sent. Before, the deployment was uploaded and
/// recorded for good, and only the appraisal after it failed.
#[tokio::test]
async fn contradicting_expectations_are_refused_before_signing() {
    let h = start(AccessMode::Restricted, Faults::default(), "contradict").await;
    let (c1, c2) = (
        caller(1).verifying_key().to_bytes(),
        caller(2).verifying_key().to_bytes(),
    );
    let plan = h.plan();
    let expect = |f: &dyn Fn(&mut LocalPolicy)| {
        let mut opts = h.opts(Stage::Deployed);
        f(&mut opts.policy);
        opts
    };
    let cases: [(VerifyOptions, &str); 2] = [
        (
            expect(&|p| p.expected_policy = Some("version: 1\n".into())),
            "differs from the policy of sandbox demo",
        ),
        (
            expect(&|p| p.expected_callers = Some([c2].into())),
            "the callers would differ from your expected set",
        ),
    ];
    for (opts, why) in &cases {
        let e = run_deploy(&plan, &h.owner, opts, &h.state, &mut quiet)
            .await
            .unwrap_err();
        assert!(format!("{e:#}").contains(why), "{why}: {e:#}");
        assert_eq!(h.ledger_len(), 4);
        assert_eq!(h.deploy_requests(), 0);
    }
    // Expectations that hold deploy, and hold after the deployment: the
    // expected callers are everyone who may call, the owner key included
    // because the plan lists it.
    let owner = h.owner.verifying_key().to_bytes();
    let opts = expect(&|p| {
        p.expected_policy = Some(POLICY_YAML.into());
        p.expected_callers = Some([owner, c1].into());
    });
    deploy_ok(&h, &plan, &opts).await;
    assert_eq!(h.deploy_requests(), 1);
}

/// A policy that attaches any network middleware (here upstream's
/// built-in `openshell/regex`) is refused before the boot is used.
#[tokio::test]
async fn middleware_policies_are_refused_before_the_boot_is_used() {
    let h = start(AccessMode::Restricted, Faults::default(), "middleware").await;
    let mut plan = h.plan();
    plan.sandbox.policy_yaml = format!(
        "{POLICY_YAML}network_middlewares:\n  guard:\n    middleware: openshell/regex\n    endpoints:\n      include: [api.example.com]\n"
    );
    let e = run_deploy(
        &plan,
        &h.owner,
        &h.opts(Stage::Deployed),
        &h.state,
        &mut quiet,
    )
    .await
    .unwrap_err();
    let e = format!("{e:#}");
    assert!(
        e.contains("network_middlewares") && e.contains("not deploying"),
        "{e}"
    );
    assert_eq!(h.ledger_len(), 4);
    assert_eq!(h.mock.state.lock().unwrap().evidence_requests, 0);
}

/// The endpoint refuses during the upload and closes the connection
/// without reading the rest: the client reports the controller's reason
/// (not a write error), nothing is recorded, and a retry deploys.
#[tokio::test]
async fn early_refusal_during_upload_reports_the_reason() {
    let h = start(AccessMode::Restricted, Faults::default(), "early").await;
    let plan = h.plan();
    let PlanImage::Tar { path } = &plan.image;
    // Much more than the socket buffers hold, so the client is still
    // writing when the endpoint answers and closes.
    std::fs::write(path, vec![0x5a; 24 << 20]).unwrap();
    for attempt in 0..3 {
        h.mock.state.lock().unwrap().refuse_early = Some(format!(
            "image agent does not match the request (test {attempt})"
        ));
        let e = run_deploy(
            &plan,
            &h.owner,
            &h.opts(Stage::Deployed),
            &h.state,
            &mut quiet,
        )
        .await
        .unwrap_err();
        let e = format!("{e:#}");
        assert!(
            e.contains("refused before admission")
                && e.contains(&format!("does not match the request (test {attempt})")),
            "{e}"
        );
        assert_eq!(h.ledger_len(), 4);
        assert!(h.tracker().deploy_open());
    }
    deploy_ok(&h, &plan, &h.opts(Stage::Deployed)).await;
    assert_eq!(h.deploy_requests(), 4);
}

/// Regression (real-hardware run, 2026-10-08): while another deploy
/// session runs, the endpoint refuses a second deploy with its own 409
/// before reading the upload. The client reports that at once: it does not
/// poll the status until deploy reopens (which waits for the other session
/// to end, minutes on the real run). The ledger is unchanged, but the
/// message does not claim that nothing was recorded: an identical signed
/// request may be admitted by another attempt.
#[tokio::test]
async fn refusal_while_another_session_runs_is_reported_at_once() {
    let h = start(AccessMode::Restricted, Faults::default(), "busy").await;
    let plan = h.plan();
    let PlanImage::Tar { path } = &plan.image;
    // Far more than the socket buffers hold: the client is still writing
    // when the endpoint answers and closes.
    std::fs::write(path, vec![0x5a; 24 << 20]).unwrap();
    h.mock.state.lock().unwrap().busy = true;
    let polls_before = h.mock.state.lock().unwrap().status_polls;
    let started = std::time::Instant::now();
    let e = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        run_deploy(
            &plan,
            &h.owner,
            &h.opts(Stage::Deployed),
            &h.state,
            &mut quiet,
        ),
    )
    .await
    .expect("the client waited for the other session instead of reporting the refusal")
    .unwrap_err();
    let e = format!("{e:#}");
    assert!(
        e.contains("refused by the endpoint before it reached the controller")
            && e.contains("HTTP 409")
            && e.contains("another deploy session is running")
            && e.contains("may still be admitted")
            && !e.contains("nothing recorded"),
        "{e}"
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(20));
    // Only the pre-deploy verification talked to the endpoint, no polling.
    assert_eq!(h.mock.state.lock().unwrap().status_polls, polls_before);
    assert_eq!(h.ledger_len(), 4);
    // Once the other session ends, the same plan deploys.
    h.mock.state.lock().unwrap().busy = false;
    deploy_ok(&h, &plan, &h.opts(Stage::Deployed)).await;
}

/// After an answer that arrived while the upload was still being written,
/// the connection whose write then failed is not reused: the next request
/// reconnects at once instead of waiting out the write error's grace
/// period.
#[tokio::test]
async fn a_connection_whose_upload_failed_is_not_reused() {
    let h = start(AccessMode::Restricted, Faults::default(), "early-reuse").await;
    let plan = h.plan();
    let PlanImage::Tar { path } = &plan.image;
    let tar = vec![0x5a; 24 << 20];
    std::fs::write(path, &tar).unwrap();
    let hashed = HashedTar {
        path: path.clone(),
        tar_sha256: sha256(&tar),
        tar_size: tar.len() as u64,
    };
    let mut session = verify_endpoint(&h.opts(Stage::PreDeploy), &h.state)
        .await
        .unwrap();
    assert!(session.passed(), "{}", session.tree);
    let signed = sign_request(h.request(&plan), &h.owner).unwrap();
    let secrets = deploy_secrets(&plan.credentials);
    h.mock.state.lock().unwrap().refuse_early = Some("refused during the upload (test)".into());
    let r = upload(&mut session, &signed, &secrets, Some(&hashed))
        .await
        .unwrap();
    assert!(!r.ok, "{r:?}");
    assert_eq!(r.error.as_deref(), Some("refused during the upload (test)"));
    let started = std::time::Instant::now();
    let st = get_status(&mut session).await.unwrap();
    assert!(
        started.elapsed() < WRITE_ERROR_GRACE / 2,
        "{:?}",
        started.elapsed()
    );
    assert!(st.deploy_open && st.ledger_len == 4);
}

#[tokio::test]
async fn deployment_in_progress_is_not_ready() {
    let h = start(AccessMode::Restricted, Faults::default(), "inprogress").await;
    // Admitted, not closed yet.
    h.mock.state.lock().unwrap().defer_next = true;
    assert_eq!(
        h.direct_deploy(&h.plan()),
        StatusCode::INTERNAL_SERVER_ERROR
    );
    let mut s = verify_endpoint(&h.opts(Stage::Deployed), &h.state)
        .await
        .unwrap();
    assert_eq!(s.tree.verdict, Verdict::NotReady, "{}", s.tree);
    assert_eq!(
        status_of(&s.tree, ids::LEDGER_STAGE),
        ClaimStatus::NotChecked
    );
    // Nothing is sent.
    let call = agent_call("GET", "/agent/demo/", b"");
    assert!(call_agent(&mut s, &call, Some(&h.owner)).await.is_err());
    // A deploy is not attempted while the deployment runs.
    let reason = not_deployed_reason(
        run_deploy(
            &h.plan(),
            &h.owner,
            &h.opts(Stage::Deployed),
            &h.state,
            &mut quiet,
        )
        .await
        .unwrap(),
    );
    assert!(
        reason.contains("the verdict at stage pre-deploy is"),
        "{reason}"
    );
    assert_eq!(h.deploy_requests(), 0);
    // Once closed, it verifies.
    h.mock.finish_pending();
    let s = verify_endpoint(&h.opts(Stage::Deployed), &h.state)
        .await
        .unwrap();
    assert!(s.passed(), "{}", s.tree);
}

#[tokio::test]
async fn upload_is_bound_to_the_appraised_boot_and_stage() {
    let h = start(AccessMode::Restricted, Faults::default(), "bound").await;
    let plan = h.plan();
    let PlanImage::Tar { path } = &plan.image;
    let tar = std::fs::read(path).unwrap();
    let hashed = HashedTar {
        path: path.clone(),
        tar_sha256: sha256(&tar),
        tar_size: tar.len() as u64,
    };
    let signed = sign_request(h.request(&plan), &h.owner).unwrap();
    let secrets = deploy_secrets(&plan.credentials);
    let mut pre = verify_endpoint(&h.opts(Stage::PreDeploy), &h.state)
        .await
        .unwrap();
    assert!(pre.passed(), "{}", pre.tree);
    // Each request below is refused by the client itself, before anything
    // is sent: its own reason, and no request reached the deploy route
    // (the mock would refuse them too, which `is_err()` alone could not
    // tell apart; audit A65).
    let refused = |r: anyhow::Result<DeployResponse>, why: &str| {
        let e = format!("{:#}", r.unwrap_err());
        assert!(e.contains(why), "{why}: {e}");
        assert_eq!(h.deploy_requests(), 0, "{why}: the request was sent");
    };
    // A request for another boot is not uploaded.
    let mut other_boot = signed.request.clone();
    other_boot.boot_id = BootId([0x44; 16]);
    let other_boot = sign_request(other_boot, &h.owner).unwrap();
    refused(
        upload(&mut pre, &other_boot, &secrets, Some(&hashed)).await,
        "the request is bound to boot",
    );
    // Credentials of a provider the request does not declare, a wrong tar,
    // or none.
    let mut bad = secrets.clone();
    bad.provider_credentials.insert("x".into(), BTreeMap::new());
    refused(
        upload(&mut pre, &signed, &bad, Some(&hashed)).await,
        "the request would be refused before admission",
    );
    let mut wrong = hashed.clone();
    wrong.tar_size += 1;
    refused(
        upload(&mut pre, &signed, &secrets, Some(&wrong)).await,
        "tar_size is not the tar's",
    );
    refused(
        upload(&mut pre, &signed, &secrets, None).await,
        "none was given",
    );
    assert_eq!(h.ledger_len(), 4);
    // The right request goes through.
    let r = upload(&mut pre, &signed, &secrets, Some(&hashed))
        .await
        .unwrap();
    assert!(r.ok && r.phase == Phase::Closed, "{r:?}");
    assert_eq!(h.deploy_requests(), 1);
    // A replay of the request is refused (by the client, before anything
    // is sent, on a fresh appraisal at stage deployed).
    let mut deployed = verify_endpoint(&h.opts(Stage::Deployed), &h.state)
        .await
        .unwrap();
    assert!(deployed.passed(), "{}", deployed.tree);
    let e = upload(&mut deployed, &signed, &secrets, Some(&hashed))
        .await
        .unwrap_err();
    assert!(format!("{e:#}").contains("pre-deploy is required"), "{e:#}");
    assert_eq!(h.deploy_requests(), 1);
}

#[tokio::test]
async fn wrong_owner_key_is_refused_before_upload() {
    let h = start(AccessMode::Restricted, Faults::default(), "owner").await;
    let mut opts = h.opts(Stage::PreDeploy);
    opts.owner_pubkey = SigningKey::from_bytes(&[0x77; 32])
        .verifying_key()
        .to_bytes();
    let s = verify_endpoint(&opts, &h.state).await.unwrap();
    assert_fails(&s.tree, &[ids::LEDGER_OWNER_KEY]);

    let stranger = SigningKey::from_bytes(&[0x77; 32]);
    let plan = h.plan();
    let out = run_deploy(
        &plan,
        &stranger,
        &h.opts(Stage::Deployed),
        &h.state,
        &mut quiet,
    )
    .await
    .unwrap();
    assert!(matches!(out, DeployOutcome::NotDeployed { .. }));
    assert_eq!(h.ledger_len(), 4);
    // Another access mode than the boot's is refused too.
    let mut plan = h.plan();
    plan.access = AccessMode::Public;
    plan.callers.clear();
    let out = run_deploy(
        &plan,
        &h.owner,
        &h.opts(Stage::Deployed),
        &h.state,
        &mut quiet,
    )
    .await
    .unwrap();
    assert!(matches!(out, DeployOutcome::NotDeployed { .. }));
    assert_eq!(h.ledger_len(), 4);
    assert_eq!(h.deploy_requests(), 0);
}

#[tokio::test]
async fn mock_evidence_needs_allow_mock() {
    let h = start(AccessMode::Restricted, Faults::default(), "nomock").await;
    let mut opts = h.opts(Stage::PreDeploy);
    opts.policy.allow_mock = false;
    let s = verify_endpoint(&opts, &h.state).await.unwrap();
    assert_fails(&s.tree, &[ids::PLATFORM_MOCK]);
    assert!(s.require_usable(Stage::PreDeploy).is_err());
}

#[tokio::test]
async fn deployed_stage_required_for_calls() {
    let h = start(AccessMode::Public, Faults::default(), "stage").await;
    // Pre-deploy: verifying at stage deployed fails.
    let s = verify_endpoint(&h.opts(Stage::Deployed), &h.state)
        .await
        .unwrap();
    assert_fails(&s.tree, &[ids::LEDGER_STAGE]);
    // Without an expected access mode, the ledger's mode is taken (and
    // the tree says so).
    let mut opts = h.opts(Stage::PreDeploy);
    opts.access = None;
    let s = verify_endpoint(&opts, &h.state).await.unwrap();
    assert!(s.passed(), "{}", s.tree);
    assert_eq!(s.access, Some(AccessMode::Public));
    // Another expected access mode fails access.mode.
    let mut opts = h.opts(Stage::PreDeploy);
    opts.access = Some(AccessMode::Restricted);
    let s = verify_endpoint(&opts, &h.state).await.unwrap();
    assert_fails(&s.tree, &[ids::ACCESS_MODE]);
    // Deployed: passes.
    assert_eq!(h.direct_deploy(&h.plan()), StatusCode::OK);
    let s = verify_endpoint(&h.opts(Stage::Deployed), &h.state)
        .await
        .unwrap();
    assert!(s.passed(), "{}", s.tree);
    s.require_usable(Stage::Deployed).unwrap();
    assert!(s.require_usable(Stage::PreDeploy).is_err());
}

#[tokio::test]
async fn relayed_evidence_fails_channel_binding() {
    // The endpoint presents one TLS key but its evidence (and ledger) name
    // another, as a relay would.
    let faults = Faults {
        foreign_spki: Some(Digest32([0x99; 32])),
        ..Faults::default()
    };
    let h = start(AccessMode::Restricted, faults, "relay").await;
    let s = verify_endpoint(&h.opts(Stage::PreDeploy), &h.state)
        .await
        .unwrap();
    assert_fails(&s.tree, &[ids::CHANNEL_ENDPOINT_KEY]);
    assert!(s.check_channel().is_err());
}

fn busy() -> (StatusCode, String) {
    (StatusCode::SERVICE_UNAVAILABLE, EVIDENCE_BUSY.to_string())
}

/// The endpoint's 503 "evidence is busy" (its evidence slots, or this
/// client IP's turns for them, stayed taken for its whole wait) produced
/// no evidence: the client sends the request again on the same connection
/// and uses the evidence that follows, in a fetch and in a verification.
#[tokio::test]
async fn busy_evidence_is_retried() {
    let h = start(AccessMode::Restricted, Faults::default(), "evidence-busy").await;
    h.mock
        .state
        .lock()
        .unwrap()
        .evidence_refusals
        .push_back(busy());
    let mut conn = AttestedConnection::connect(&h.endpoint).await.unwrap();
    let nonce = fresh_nonce().unwrap();
    let bundle = fetch_evidence(&mut conn, &nonce, false).await.unwrap();
    assert_eq!(bundle.nonce_b64.as_slice(), nonce);
    assert_eq!(h.mock.state.lock().unwrap().evidence_requests, 2);

    h.mock
        .state
        .lock()
        .unwrap()
        .evidence_refusals
        .push_back(busy());
    let s = verify_endpoint(&h.opts(Stage::PreDeploy), &h.state)
        .await
        .unwrap();
    assert!(s.passed(), "{}", s.tree);
    let st = h.mock.state.lock().unwrap();
    assert!(st.evidence_refusals.is_empty());
    assert_eq!(st.evidence_requests, 4);
}

/// An endpoint that stays busy: the client sends the request
/// EVIDENCE_BUSY_ATTEMPTS times in all, with growing random pauses (200 to
/// 400, 400 to 800, 800 to 1600 and 1600 to 2000 ms), well within its
/// evidence timeout, and then fails with the endpoint's own reason.
#[tokio::test]
async fn busy_evidence_retries_are_bounded() {
    let h = start(
        AccessMode::Restricted,
        Faults::default(),
        "evidence-busy-bound",
    )
    .await;
    h.mock
        .state
        .lock()
        .unwrap()
        .evidence_refusals
        .extend((0..10).map(|_| busy()));
    let mut conn = AttestedConnection::connect(&h.endpoint).await.unwrap();
    let t0 = std::time::Instant::now();
    let e = fetch_evidence(&mut conn, &fresh_nonce().unwrap(), false)
        .await
        .unwrap_err()
        .to_string();
    let took = t0.elapsed();
    assert_eq!(
        e,
        format!(
            "evidence request refused: 503 Service Unavailable: {EVIDENCE_BUSY} \
             ({EVIDENCE_BUSY_ATTEMPTS} attempts)"
        )
    );
    let st = h.mock.state.lock().unwrap();
    assert_eq!(st.evidence_requests, EVIDENCE_BUSY_ATTEMPTS);
    assert_eq!(
        st.evidence_refusals.len(),
        10 - EVIDENCE_BUSY_ATTEMPTS as usize
    );
    assert!(
        took >= std::time::Duration::from_millis(3000)
            && took < std::time::Duration::from_secs(10)
            && took < EVIDENCE_TIMEOUT,
        "{took:?}"
    );
}

/// Every other refusal ends the fetch at once, with one request: a 500
/// (also with the busy text), and a 503 with another reason (attestd
/// failed, no room for the answer, shutting down).
#[tokio::test]
async fn other_evidence_refusals_are_not_retried() {
    let h = start(
        AccessMode::Restricted,
        Faults::default(),
        "evidence-refused",
    )
    .await;
    for (status, reason) in [
        (StatusCode::INTERNAL_SERVER_ERROR, "invalid ledger"),
        (StatusCode::INTERNAL_SERVER_ERROR, EVIDENCE_BUSY),
        (StatusCode::SERVICE_UNAVAILABLE, "evidence unavailable"),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "too many evidence responses in flight; retry later",
        ),
        (StatusCode::SERVICE_UNAVAILABLE, "shutting down"),
    ] {
        let before = {
            let mut st = h.mock.state.lock().unwrap();
            st.evidence_refusals.push_back((status, reason.to_string()));
            st.evidence_requests
        };
        let mut conn = AttestedConnection::connect(&h.endpoint).await.unwrap();
        let e = fetch_evidence(&mut conn, &fresh_nonce().unwrap(), false)
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(e, format!("evidence request refused: {status}: {reason}"));
        let st = h.mock.state.lock().unwrap();
        assert_eq!(st.evidence_requests, before + 1, "{status} {reason}");
        assert!(st.evidence_refusals.is_empty());
    }
}

/// A gcp-tdx release manifest with RTMR references (made-up values: the
/// mock's evidence fails an appraisal against it, which these tests do not
/// rely on).
fn rtmr_manifest() -> ReleaseManifest {
    let d = |l: &str| sha384(l.as_bytes());
    ReleaseManifest {
        platform: Platform::GcpTdx,
        tcb_floor: None,
        tdx: Some(TdxReference {
            mrtd: d("mrtd"),
            min_tcb_evaluation_data_number: 0,
            firmware_sha384: Some(d("fw")),
            rtmr1: Some(d("rtmr1")),
            rtmr2: Some(d("rtmr2")),
            rtmr0: Some(Rtmr0Reference {
                cfv: d("cfv"),
                secure_boot: [0, 1, 2, 3, 4].map(|i| d(&format!("sb{i}"))),
                db_authority: d("auth"),
                hosts: vec![TdxHostReference {
                    label: "c3-standard-4".into(),
                    td_hob: d("hob"),
                    acpi: vec![[d("a0"), d("a1"), d("a2")]],
                    boot_variables: vec![d("boot")],
                    td_attributes: 0x1000_0000.into(),
                    xfam: 0x6_02e7.into(),
                }],
            }),
        }),
        ..manifest()
    }
}

/// The client asks for the CC event log exactly when the appraisal's
/// manifest is gcp-tdx with RTMR references: never with a mock or Legacy
/// gcp-tdx manifest, whose request is the earlier releases' byte for byte.
/// An endpoint of such a release, which refuses `include_ccel` with 400,
/// still serves a client with its own (Legacy) manifest.
#[tokio::test]
async fn the_cc_event_log_is_asked_for_with_rtmr_references_only() {
    let h = start(AccessMode::Restricted, Faults::default(), "include-ccel").await;
    let s = verify_endpoint(&h.opts(Stage::PreDeploy), &h.state)
        .await
        .unwrap();
    assert!(s.passed(), "{}", s.tree);
    let mut with = h.opts(Stage::PreDeploy);
    with.manifest = rtmr_manifest();
    let s = verify_endpoint(&with, &h.state).await.unwrap();
    assert!(!s.passed());
    let mut legacy = with.clone();
    let t = legacy.manifest.tdx.as_mut().unwrap();
    (t.firmware_sha384, t.rtmr1, t.rtmr2, t.rtmr0) = (None, None, None, None);
    verify_endpoint(&legacy, &h.state).await.unwrap();
    // fetch_evidence sends what it is told.
    let mut conn = AttestedConnection::connect(&h.endpoint).await.unwrap();
    for include in [true, false] {
        fetch_evidence(&mut conn, &fresh_nonce().unwrap(), include)
            .await
            .unwrap();
    }
    assert_eq!(
        h.mock.state.lock().unwrap().include_ccel,
        [false, true, false, true, false]
    );

    // An endpoint that refuses the field.
    h.mock.state.lock().unwrap().refuse_include_ccel = true;
    let s = verify_endpoint(&h.opts(Stage::PreDeploy), &h.state)
        .await
        .unwrap();
    assert!(s.passed(), "{}", s.tree);
    let e = verify_endpoint(&with, &h.state)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        e.starts_with("evidence request refused: 400 Bad Request: body must be"),
        "{e}"
    );
}

#[tokio::test]
async fn replayed_nonce_fails_freshness() {
    let faults = Faults {
        replay_nonce: Some(vec![0xee; 32]),
        ..Faults::default()
    };
    let h = start(AccessMode::Restricted, faults, "replay").await;
    let s = verify_endpoint(&h.opts(Stage::PreDeploy), &h.state)
        .await
        .unwrap();
    assert_fails(
        &s.tree,
        &[
            ids::FRESHNESS_NONCE,
            ids::PLATFORM_SNP_BINDING,
            ids::PLATFORM_MOCK,
        ],
    );
}

#[tokio::test]
async fn tampered_ledger_fails() {
    let faults = Faults {
        tamper_ledger: true,
        ..Faults::default()
    };
    let h = start(AccessMode::Restricted, faults, "tamper").await;
    let s = verify_endpoint(&h.opts(Stage::PreDeploy), &h.state)
        .await
        .unwrap();
    assert_fails(&s.tree, &[ids::LEDGER_REPLAY]);
    assert!(s.verified_tracker().is_err());
}

#[tokio::test]
async fn wrong_golden_pcr_fails() {
    let h = start(AccessMode::Restricted, Faults::default(), "golden").await;
    let mut opts = h.opts(Stage::PreDeploy);
    opts.manifest.golden_pcrs.insert(7, Digest32([0xab; 32]));
    let s = verify_endpoint(&opts, &h.state).await.unwrap();
    assert_fails(&s.tree, &[ids::BOOT_GOLDEN_PCRS]);
}

#[tokio::test]
async fn pinned_connect_refuses_other_keys() {
    let h = start(AccessMode::Restricted, Faults::default(), "pin").await;
    let ok = AttestedConnection::connect(&h.endpoint).await.unwrap();
    assert_eq!(ok.peer_spki_sha256, h.mock.spki);
    assert!(!ok.pinned);
    let pinned = AttestedConnection::connect_pinned(&h.endpoint, h.mock.spki)
        .await
        .unwrap();
    assert!(pinned.pinned);
    let err = AttestedConnection::connect_pinned(&h.endpoint, Digest32([1; 32]))
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("handshake"), "{err:#}");
}

#[tokio::test]
async fn local_state_records_pins() {
    let h = start(AccessMode::Public, Faults::default(), "pins").await;
    assert_eq!(h.direct_deploy(&h.plan()), StatusCode::OK);
    let s1 = verify_endpoint(&h.opts(Stage::Deployed), &h.state)
        .await
        .unwrap();
    assert!(s1.passed(), "{}", s1.tree);
    assert_eq!(
        s1.pin,
        Some(vopenshell_client::state::PinStatus::FirstContact)
    );
    let s2 = verify_endpoint(&h.opts(Stage::Deployed), &h.state)
        .await
        .unwrap();
    assert_eq!(s2.pin, Some(vopenshell_client::state::PinStatus::SameBoot));
    let book = h.state.load_book().unwrap();
    let rec = &book.endpoints[&h.endpoint.authority()];
    assert_eq!(rec.pinned_boot_id, Some(h.mock.boot_id));
    assert_eq!(rec.pinned_spki_sha256, Some(h.mock.spki));
}

/// Regression: `vopenshell verify` (a fresh verification, no reuse) that
/// failed left a PASS saved by an earlier `--reuse-verification` command in
/// place, and the next command with reuse reused it. A fresh verification
/// that does not pass, or ends in an error, now forgets it.
#[tokio::test]
async fn failed_fresh_verification_forgets_the_saved_one() {
    let h = start(AccessMode::Public, Faults::default(), "forget").await;
    assert_eq!(h.direct_deploy(&h.plan()), StatusCode::OK);
    let endpoint = h.endpoint.authority();
    let s = vopenshell_client::verify_endpoint_reusing(&h.opts(Stage::Deployed), &h.state, 600)
        .await
        .unwrap();
    assert!(s.passed(), "{}", s.tree);
    assert!(h.state.load_verification(&endpoint).unwrap().is_some());
    // A fresh PASS keeps it.
    let s = verify_endpoint(&h.opts(Stage::Deployed), &h.state)
        .await
        .unwrap();
    assert!(s.passed(), "{}", s.tree);
    assert!(h.state.load_verification(&endpoint).unwrap().is_some());
    // A fresh FAIL (here another expected access mode) forgets it, so the
    // next command with reuse verifies afresh.
    let mut opts = h.opts(Stage::Deployed);
    opts.access = Some(AccessMode::Restricted);
    let s = verify_endpoint(&opts, &h.state).await.unwrap();
    assert_fails(&s.tree, &[ids::ACCESS_MODE]);
    assert!(h.state.load_verification(&endpoint).unwrap().is_none());
    let s = vopenshell_client::verify_endpoint_reusing(&h.opts(Stage::Deployed), &h.state, 600)
        .await
        .unwrap();
    assert!(
        !s.notes.iter().any(|n| n.starts_with("verification reused")),
        "{:?}",
        s.notes
    );
    assert!(h.state.load_verification(&endpoint).unwrap().is_some());
    // A verification that ends in an error forgets it too (nothing listens
    // on the discard port).
    let mut opts = h.opts(Stage::Deployed);
    opts.endpoint = Endpoint::parse("127.0.0.1:9").unwrap();
    h.state
        .save_verification(&opts.endpoint.authority(), b"saved")
        .unwrap();
    assert!(verify_endpoint(&opts, &h.state).await.is_err());
    assert!(
        h.state
            .load_verification(&opts.endpoint.authority())
            .unwrap()
            .is_none()
    );
}

fn route(name: &str, port: u16, websocket: bool, max_request_bytes: u64) -> ServiceSpec {
    ServiceSpec {
        name: name.into(),
        port,
        websocket,
        max_request_bytes,
        max_sessions: if websocket { 2 } else { 0 },
    }
}

/// Calls are signed (also by a caller key), go to named routes the ledger
/// declares, stream their responses, and WebSocket sessions open on routes
/// declared with `websocket`.
#[tokio::test]
async fn calls_stream_and_sessions_open() {
    let h = start(AccessMode::Restricted, Faults::default(), "calls").await;
    let routes = [
        route("", 8080, false, 1024 * 1024),
        route("api", 9090, false, 64),
        route("term", 7681, true, 1024),
    ];
    assert_eq!(h.direct_deploy_routes(&routes, true), StatusCode::OK);
    let mut session = verify_endpoint(&h.opts(Stage::Deployed), &h.state)
        .await
        .unwrap();
    assert!(session.passed(), "{}", session.tree);

    // Calls by the owner and by a caller; identical calls in the same
    // second are distinct signatures (the nonce).
    for key in [&h.owner, &caller(1)] {
        for _ in 0..2 {
            let call = agent_call("POST", "/agent/demo/run?x=1", b"{\"q\":1}");
            let resp = call_agent(&mut session, &call, Some(key)).await.unwrap();
            assert_eq!(resp.status, StatusCode::OK, "{}", resp.body_text());
            let echoed: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
            assert_eq!(
                echoed["caller"],
                format_key_header(&key.verifying_key().to_bytes())
            );
        }
    }
    // A named route.
    let call = agent_call("GET", "/agent/demo--api/x", b"");
    let resp = call_agent(&mut session, &call, Some(&h.owner))
        .await
        .unwrap();
    let echoed: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(echoed["host"], "default--demo--api.openshell.localhost");
    assert_eq!(echoed["path"], "/x");
    // Refused before anything is sent: an undeclared route, and a body
    // over the route's limit.
    let e = call_agent(
        &mut session,
        &agent_call("GET", "/agent/demo--nope/", b""),
        Some(&h.owner),
    )
    .await
    .unwrap_err();
    assert!(format!("{e:#}").contains("has no route"), "{e:#}");
    let big = AgentCall {
        body: CallBody::from(vec![b'x'; 65]),
        ..agent_call("POST", "/agent/demo--api/x", b"")
    };
    let e = call_agent(&mut session, &big, Some(&h.owner))
        .await
        .unwrap_err();
    assert!(
        format!("{e:#}").contains("larger than the route's limit"),
        "{e:#}"
    );

    // A streamed response arrives part by part.
    let call = agent_call("GET", "/agent/demo/stream?n=3&ms=200", b"");
    let started = std::time::Instant::now();
    let mut resp = start_call(&mut session, &call, Some(&h.owner), CallTimeout::default())
        .await
        .unwrap();
    assert_eq!(resp.status, StatusCode::OK);
    let mut parts = Vec::new();
    while let Some(chunk) = resp.next_chunk().await.unwrap() {
        parts.push((started.elapsed(), chunk));
    }
    let all: Vec<u8> = parts.iter().flat_map(|(_, c)| c.to_vec()).collect();
    assert_eq!(all, b"part-0\npart-1\npart-2\n");
    assert!(parts.len() >= 2, "{parts:?}");
    assert!(parts.last().unwrap().0 - parts[0].0 >= std::time::Duration::from_millis(300));
    // A cut response is an error and has no hash.
    let call = agent_call("GET", "/agent/demo/truncate?n=5", b"");
    let mut resp = start_call(&mut session, &call, Some(&h.owner), CallTimeout::default())
        .await
        .unwrap();
    let mut got = 0;
    let e = loop {
        match resp.next_chunk().await {
            Ok(Some(c)) => got += c.len(),
            Ok(None) => panic!("a cut body ended normally"),
            Err(e) => break e,
        }
    };
    assert_eq!(
        format!("{e:#}"),
        format!("response body truncated after {got} bytes")
    );
    // A file body is streamed.
    session.reconnect_pinned().await.unwrap();
    let file = h.dir.join("upload.json");
    std::fs::write(&file, b"{\"from\":\"file\"}").unwrap();
    let call = AgentCall {
        body: CallBody::file(&file).unwrap(),
        ..agent_call("POST", "/agent/demo/upload", b"")
    };
    let resp = call_agent(&mut session, &call, Some(&h.owner))
        .await
        .unwrap();
    let echoed: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(echoed["body"], "{\"from\":\"file\"}");

    // A WebSocket session on the `term` route, and a terminal (the
    // sandbox is declared interactive): an echo.
    for kind in [SessionKind::Session, SessionKind::Terminal] {
        let (mut ws, target) = open_session(
            &mut session,
            "/agent/demo--term/ws",
            Some(&caller(1)),
            kind,
            std::time::Duration::from_secs(10),
        )
        .await
        .unwrap();
        assert_eq!(target.sandbox, "demo");
        assert!(target.interactive && target.route.websocket);
        ws.send(Message::text("hello")).await.unwrap();
        assert_eq!(ws.next().await.unwrap().unwrap(), Message::text("hello"));
        ws.send(Message::binary(Bytes::from_static(&[0, 1, 255])))
            .await
            .unwrap();
        assert_eq!(
            ws.next().await.unwrap().unwrap(),
            Message::binary(Bytes::from_static(&[0, 1, 255]))
        );
        ws.send(Message::text(vopenshell_client::session::resize_message(
            80, 24,
        )))
        .await
        .unwrap();
        assert_eq!(
            ws.next().await.unwrap().unwrap(),
            Message::text("resize:80x24")
        );
        ws.close(None).await.unwrap();
    }
    // Not on a route without `websocket`.
    let e = open_session(
        &mut session,
        "/agent/demo/ws",
        Some(&h.owner),
        SessionKind::Session,
        std::time::Duration::from_secs(10),
    )
    .await
    .unwrap_err();
    assert!(
        format!("{e:#}").contains("does not accept WebSocket"),
        "{e:#}"
    );
    // The next call reconnects after the upgrade took the connection.
    let resp = call_agent(
        &mut session,
        &agent_call("GET", "/agent/demo/", b""),
        Some(&h.owner),
    )
    .await
    .unwrap();
    assert_eq!(resp.status, StatusCode::OK);
}

/// An answer to an upgrade that does not upgrade is read only up to
/// `MAX_REFUSAL_BYTES`, at once, however long the agent makes it; the
/// reason quotes its start, and of an agent's `ApiError` only a bounded
/// part. (Regression: the whole answer was read until the deadline.)
#[tokio::test]
async fn a_refused_session_reads_a_bounded_answer() {
    let h = start(AccessMode::Public, Faults::default(), "flood").await;
    let routes = [
        route("", 8080, false, 1024),
        route("term", 7681, true, 1024),
    ];
    assert_eq!(h.direct_deploy_routes(&routes, false), StatusCode::OK);
    let mut session = verify_endpoint(&h.opts(Stage::Deployed), &h.state)
        .await
        .unwrap();
    assert!(session.passed(), "{}", session.tree);
    let started = std::time::Instant::now();
    let e = open_session(
        &mut session,
        "/agent/demo--term/flood",
        None,
        SessionKind::Session,
        std::time::Duration::from_secs(10),
    )
    .await
    .unwrap_err();
    let e = format!("{e:#}");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    assert!(
        e.contains("the endpoint or the agent refused the session: 502 Bad Gateway: xxxx")
            && e.ends_with("..."),
        "{e}"
    );
    let flooded = FLOODED.load(std::sync::atomic::Ordering::Relaxed);
    assert!(flooded < 32 << 20, "{flooded}");
    // An agent's ApiError is quoted only in part.
    let e = open_session(
        &mut session,
        "/agent/demo--term/long-error",
        None,
        SessionKind::Session,
        std::time::Duration::from_secs(10),
    )
    .await
    .unwrap_err();
    let e = format!("{e:#}");
    assert!(
        e.contains("refused the session: 503 Service Unavailable: yyyy")
            && e.ends_with("...")
            && e.len() < 2000,
        "{e}"
    );
    // The next request reconnects.
    let resp = call_agent(&mut session, &agent_call("GET", "/agent/demo/", b""), None)
        .await
        .unwrap();
    assert_eq!(resp.status, StatusCode::OK);
}

/// A terminal needs the owner's interactive declaration.
#[tokio::test]
async fn terminals_need_an_interactive_sandbox() {
    let h = start(AccessMode::Public, Faults::default(), "term").await;
    let routes = [
        route("", 8080, false, 1024),
        route("term", 7681, true, 1024),
    ];
    assert_eq!(h.direct_deploy_routes(&routes, false), StatusCode::OK);
    let mut session = verify_endpoint(&h.opts(Stage::Deployed), &h.state)
        .await
        .unwrap();
    assert!(session.passed(), "{}", session.tree);
    let e = open_session(
        &mut session,
        "/agent/demo--term/",
        None,
        SessionKind::Terminal,
        std::time::Duration::from_secs(10),
    )
    .await
    .unwrap_err();
    assert!(
        format!("{e:#}").contains("not declared interactive"),
        "{e:#}"
    );
    // An unsigned session in public mode.
    let (mut ws, _) = open_session(
        &mut session,
        "/agent/demo--term/",
        None,
        SessionKind::Session,
        std::time::Duration::from_secs(10),
    )
    .await
    .unwrap();
    ws.send(Message::text("hi")).await.unwrap();
    assert_eq!(ws.next().await.unwrap().unwrap(), Message::text("hi"));
}

/// Public mode: no key signs anything, the owner's included, and the owner
/// has no reserve: when anonymous requests hold the slots, the owner's
/// calls and sessions are refused like anyone's.
#[tokio::test]
async fn public_mode_signs_nothing_and_keeps_no_owner_reserve() {
    let faults = Faults {
        public_slots_full: true,
        ..Faults::default()
    };
    let h = start(AccessMode::Public, faults, "public-owner").await;
    let routes = [
        route("", 8080, false, 1024),
        route("term", 7681, true, 1024),
    ];
    assert_eq!(h.direct_deploy_routes(&routes, true), StatusCode::OK);
    let mut session = verify_endpoint(&h.opts(Stage::Deployed), &h.state)
        .await
        .unwrap();
    assert!(session.passed(), "{}", session.tree);
    let tracker = session.verified_tracker().unwrap();
    for key in [Some(&h.owner), Some(&caller(3)), None] {
        assert_eq!(call_auth(tracker, key).unwrap(), CallAuth::Unsigned);
    }
    let call = agent_call("POST", "/agent/demo/run", b"{\"q\":1}");
    for key in [None, Some(&caller(3)), Some(&h.owner)] {
        let resp = call_agent(&mut session, &call, key).await.unwrap();
        assert_eq!(resp.status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            resp.body_text().contains("too many calls"),
            "{}",
            resp.body_text()
        );
    }
    for key in [None, Some(&h.owner)] {
        let e = open_session(
            &mut session,
            "/agent/demo--term/",
            key,
            SessionKind::Session,
            std::time::Duration::from_secs(10),
        )
        .await
        .unwrap_err();
        assert!(format!("{e:#}").contains("too many calls"), "{e:#}");
    }
}

/// A call the client refuses before sending it (a body over the route's
/// limit, a body file that cannot be read) fails with its reason, and a
/// closed connection reconnects pinned to the verified key.
#[tokio::test]
async fn calls_refused_before_sending_fail_with_their_reason() {
    let h = start(AccessMode::Restricted, Faults::default(), "record").await;
    let routes = [route("", 8080, false, 64)];
    assert_eq!(h.direct_deploy_routes(&routes, false), StatusCode::OK);
    let mut session = verify_endpoint(&h.opts(Stage::Deployed), &h.state)
        .await
        .unwrap();
    assert!(session.passed(), "{}", session.tree);
    let timeout = CallTimeout::default();
    // Over the route's limit.
    let big = AgentCall {
        body: CallBody::from(vec![b'x'; 65]),
        ..agent_call("POST", "/agent/demo/x", b"")
    };
    let e = start_call(&mut session, &big, Some(&h.owner), timeout)
        .await
        .unwrap_err();
    assert!(
        format!("{e:#}").contains("larger than the route's limit"),
        "{e:#}"
    );
    // A body file gone after it was hashed.
    let path = h.dir.join("gone.bin");
    std::fs::write(&path, b"short body").unwrap();
    let gone = AgentCall {
        body: CallBody::file(&path).unwrap(),
        ..agent_call("POST", "/agent/demo/x", b"")
    };
    std::fs::remove_file(&path).unwrap();
    let e = start_call(&mut session, &gone, Some(&h.owner), timeout)
        .await
        .unwrap_err();
    assert!(format!("{e:#}").contains("gone.bin"), "{e:#}");
    // Sent.
    let ok = agent_call("POST", "/agent/demo/x", b"fits");
    let resp = start_call(&mut session, &ok, Some(&h.owner), timeout)
        .await
        .unwrap();
    assert_eq!(resp.status, StatusCode::OK);
    resp.collect(1 << 20).await.unwrap();
    // The connection closes (the endpoint's 409 with `Connection: close` to
    // a deploy while another runs), and the pinned reconnect fails.
    h.mock.state.lock().unwrap().busy = true;
    let closing = Request::post("/v1/deploy")
        .body(vopenshell_client::conn::empty_body())
        .unwrap();
    let resp = session.conn.send(closing, 64 * 1024).await.unwrap();
    assert_eq!(resp.status, StatusCode::CONFLICT);
    h.mock.state.lock().unwrap().busy = false;
    let gone = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    session.conn.endpoint.port = gone.local_addr().unwrap().port();
    drop(gone);
    let e = start_call(&mut session, &ok, Some(&h.owner), timeout)
        .await
        .unwrap_err();
    assert!(format!("{e:#}").contains("connecting to"), "{e:#}");
    // With the endpoint reachable again, the same call reconnects (key
    // pinned).
    session.conn.endpoint = h.endpoint.clone();
    let resp = start_call(&mut session, &ok, Some(&h.owner), timeout)
        .await
        .unwrap();
    assert_eq!(resp.status, StatusCode::OK);
    assert!(session.conn.pinned);
}

/// Serves the mock endpoint for manual CLI runs (not run by default):
///
/// ```text
/// VOS_MOCK_DIR=/tmp/x VOS_MOCK_ACCESS=restricted VOS_MOCK_SECS=300 \
///   cargo test -p vopenshell-client --test mock_endpoint -- --ignored --nocapture serve_mock
/// ```
///
/// Writes `release.json`, `owner.key` (0600, a fixed test key), `owner.pub`,
/// `caller.key` and `caller.pub` (a listed caller), `signer.pub`,
/// `policy.yaml`, `deploy.toml`, `agent.tar`, `secrets.toml` and `endpoint`
/// (host:port) into `VOS_MOCK_DIR`.
#[tokio::test]
#[ignore = "manual: serves a mock endpoint for CLI runs"]
async fn serve_mock_for_manual_cli() {
    use ed25519_dalek::pkcs8::EncodePrivateKey as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let dir = PathBuf::from(std::env::var("VOS_MOCK_DIR").expect("VOS_MOCK_DIR"));
    let access = std::env::var("VOS_MOCK_ACCESS")
        .ok()
        .and_then(|a| AccessMode::from_wire(&a))
        .unwrap_or(AccessMode::Restricted);
    let secs: u64 = std::env::var("VOS_MOCK_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(120);
    std::fs::create_dir_all(&dir).unwrap();
    let h = start(access, Faults::default(), "manual").await;
    std::fs::write(
        dir.join("release.json"),
        serde_json::to_vec_pretty(&manifest()).unwrap(),
    )
    .unwrap();
    let write_key = |name: &str, key: &SigningKey| {
        let pem = key
            .to_pkcs8_pem(ed25519_dalek::pkcs8::spki::der::pem::LineEnding::LF)
            .unwrap();
        let path = dir.join(format!("{name}.key"));
        let _ = std::fs::remove_file(&path);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        std::io::Write::write_all(&mut f, pem.as_bytes()).unwrap();
        std::fs::write(
            dir.join(format!("{name}.pub")),
            b64(&key.verifying_key().to_bytes()),
        )
        .unwrap();
    };
    write_key("owner", &h.owner);
    write_key("caller", &caller(1));
    std::fs::write(
        dir.join("signer.pub"),
        b64(&h.mock.signer.verifying_key().to_bytes()),
    )
    .unwrap();
    std::fs::write(dir.join("policy.yaml"), POLICY_YAML).unwrap();
    std::fs::write(dir.join("agent.tar"), b"pretend this is a docker save tar").unwrap();
    let callers = if access == AccessMode::Restricted {
        "callers = [\"caller.pub\"]\n"
    } else {
        ""
    };
    std::fs::write(
        dir.join("deploy.toml"),
        format!(
            "format = 4\n\n[agent]\nname = \"demo\"\ncommand = [\"python3\", \"-m\", \"http.server\", \"8080\"]\n\n[agent.image]\ntar = \"agent.tar\"\n\n[policy]\naccess = \"{access}\"\n{callers}\n[[policy.routes]]\nname = \"\"\nport = 8080\n\n[[policy.providers]]\nname = \"gh\"\ntype = \"github\"\n\n[policy.openshell]\nfile = \"policy.yaml\"\n"
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("secrets.toml"),
        "[providers.gh]\nGITHUB_TOKEN = \"ghp_manual_test\"\n",
    )
    .unwrap();
    std::fs::write(dir.join("endpoint"), h.endpoint.authority()).unwrap();
    println!("mock endpoint {} ({access}) for {secs}s", h.endpoint);
    tokio::time::sleep(std::time::Duration::from_secs(secs)).await;
}

/// Design D.5.1: the first call on a connection is signed; once the
/// endpoint's answer says the connection is bound to that key, later calls
/// by the same key on it carry no signature. Another key gets a pinned
/// reconnect and signs again; a reconnect starts unbound.
#[tokio::test]
async fn calls_on_a_bound_connection_are_not_signed_again() {
    let h = start(AccessMode::Restricted, Faults::default(), "bound").await;
    let plan = h.plan();
    let done = deploy_ok(&h, &plan, &h.opts(Stage::Deployed)).await;
    let mut session = done.final_session;
    let owner = format_key_header(&h.owner.verifying_key().to_bytes());
    let signed = |resp: &vopenshell_client::conn::BufferedResponse| -> (bool, String) {
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        (
            v["signed"].as_bool().unwrap(),
            v["caller"].as_str().unwrap().to_string(),
        )
    };
    assert!(session.conn.bound_key().is_none());
    let call = agent_call("POST", "/agent/demo/run?n=1", b"{\"q\":1}");
    let resp = call_agent(&mut session, &call, Some(&h.owner))
        .await
        .unwrap();
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body_text());
    assert_eq!(signed(&resp), (true, owner.clone()));
    assert_eq!(
        session.conn.bound_key(),
        Some(h.owner.verifying_key().to_bytes())
    );
    for n in 2..5 {
        let call = agent_call("POST", &format!("/agent/demo/run?n={n}"), b"{\"q\":2}");
        let resp = call_agent(&mut session, &call, Some(&h.owner))
            .await
            .unwrap();
        assert_eq!(resp.status, StatusCode::OK, "{}", resp.body_text());
        assert_eq!(signed(&resp), (false, owner.clone()), "call {n}");
    }
    // Another listed key: a new connection, signed, then bound to it.
    let c1 = caller(1);
    let other = format_key_header(&c1.verifying_key().to_bytes());
    let call = agent_call("POST", "/agent/demo/run?n=5", b"{}");
    let resp = call_agent(&mut session, &call, Some(&c1)).await.unwrap();
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body_text());
    assert_eq!(signed(&resp), (true, other.clone()));
    let resp = call_agent(&mut session, &call, Some(&c1)).await.unwrap();
    assert_eq!(signed(&resp), (false, other));
    // A reconnect starts unbound: the next call is signed.
    session.reconnect_pinned().await.unwrap();
    assert!(session.conn.bound_key().is_none());
    let resp = call_agent(&mut session, &call, Some(&h.owner))
        .await
        .unwrap();
    assert_eq!(signed(&resp), (true, owner));
}
