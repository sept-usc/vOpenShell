// SPDX-License-Identifier: Apache-2.0

//! Test helpers: temporary directories, deploy requests, legal ledgers
//! built with the protocol's ledger tracker, a mock attestd speaking the
//! real UDS protocol (every append runs `vopenshell_protocol::LedgerTracker`,
//! the writer rules of each op apply, and `live` is read like attestd does
//! with the default-deny rules of `vopenshell_protocol::live`), and fake
//! executables.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::UnixListener;
use vopenshell_protocol::attestd_api::{AttestdRequest, ErrorResponse, encode_line};
use vopenshell_protocol::canonical::canonical_bytes;
use vopenshell_protocol::events::CLOSED_DESTROYED;
use vopenshell_protocol::evidence::{HashAlg, MockEvidence, TdxEvidence, TpmEvidence};
use vopenshell_protocol::live::assemble_live;
use vopenshell_protocol::{
    AccessMode, AdmissionTuple, AdmitBody, AppendResponse, Base64Bytes, BootId, ClosedBody,
    ContainerRole, DeployRequest, Digest32, Digest64, EndpointKeyBody, EventBody, EventKind,
    EvidenceBundle, EvidenceResponse, GatewayReadyBody, GenesisBody, ImageBody, ImageSource,
    LedgerEvent, LedgerResponse, LedgerTracker, LiveContainer, LiveResponse, LiveScope, LiveState,
    LiveUnits, OwnerKeyBody, Phase, Platform, ProviderRef, ReadbackBody, SandboxReadback,
    SandboxSpec, ServiceReadback, ServiceSpec, SignedDeployRequest, StatusResponse,
    WorkloadProjection, Writer, deploy_signing_message, pcr_extend, sha256,
};

use crate::docker::DockerCli;

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// A temporary directory removed on drop.
#[derive(Debug)]
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let mut rnd = [0u8; 4];
        crate::os_random(&mut rnd).unwrap();
        let path = std::env::temp_dir().join(format!(
            "vosg-{tag}-{}-{n}-{}",
            std::process::id(),
            hex::encode(rnd)
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Writes an executable shell script. A child process writes the file, so
/// this test process never holds a writable descriptor of it: a child
/// forked concurrently by another test would inherit one until its exec,
/// and running the script meanwhile would fail with ETXTBSY.
pub fn write_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    write_executable(&dir.join(name), &format!("#!/bin/sh\n{body}\n"))
}

/// Writes `content` to `path` through `/bin/sh` and makes it executable.
pub fn write_executable(path: &Path, content: &str) -> PathBuf {
    use std::io::Write as _;
    let mut child = std::process::Command::new("/bin/sh")
        .args(["-c", "cat > \"$1\" && chmod 0755 \"$1\"", "sh"])
        .arg(path)
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(content.as_bytes())
        .unwrap();
    assert!(child.wait().unwrap().success());
    path.to_path_buf()
}

/// A systemd InvocationID used for every unit in tests.
pub const UNIT: &str = "0123456789abcdef0123456789abcdef";

/// The pinned supervisor image ID in tests.
pub const SUPERVISOR_IMAGE_ID: &str =
    "sha256:2222222222222222222222222222222222222222222222222222222222222222";

/// `notAfter` of the provisioning certificate in mock ledgers (2096).
pub const MOCK_NOT_AFTER: u64 = 4_000_000_000;

/// The live units with [`UNIT`] everywhere.
pub fn fixed_units() -> LiveUnits {
    LiveUnits {
        dockerd: UNIT.into(),
        openshell_gateway: UNIT.into(),
        vopenshell_guest: UNIT.into(),
    }
}

/// `live` with [`UNIT`] for every unit and no containers.
pub fn fixed_live() -> LiveState {
    LiveState {
        containers: vec![],
        units: fixed_units(),
    }
}

/// How the mock attestd fails the next append of a chosen kind
/// ([`MockState::append_fault`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MockAppendFault {
    /// Answers `{"ok":false}` and records nothing.
    Reject,
    /// Never answers (the connection stays open) and records the event
    /// right after it answers the next `status` request: attestd finishing
    /// an append whose client timed out, after a `status` that took the
    /// ledger lock first.
    RecordAfterStatus,
    /// Records the event and closes the connection without a reply.
    RecordWithoutReply,
}

/// How the mock attestd reads `live`.
#[derive(Debug, Clone)]
pub enum MockLive {
    /// The record of the latest READBACK (or no containers before one):
    /// what `live` shows on an unchanged system.
    Ledger,
    /// Like attestd: `docker ps` / `docker container inspect` (a fake or
    /// the real `docker`) masked with the tracker's [`vopenshell_protocol::LiveMask`]
    /// plus the supervisor image, units fixed to [`UNIT`].
    Docker {
        /// Docker CLI.
        docker: DockerCli,
        /// Container scope.
        scope: LiveScope,
        /// The pinned supervisor image ID.
        supervisor_image_id: Option<String>,
    },
}

pub const ENDPOINT_TOKEN: &str = "endpoint-token-0123456789abcdef";
pub const CONTROLLER_TOKEN: &str = "controller-token-0123456789abcdef";
pub const BOOT_ID: BootId = BootId([0x42; 16]);

pub fn owner_key() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

pub fn other_key() -> SigningKey {
    SigningKey::from_bytes(&[9u8; 32])
}

pub fn caller_key() -> SigningKey {
    SigningKey::from_bytes(&[11u8; 32])
}

/// The raw public key of `key`.
pub fn public(key: &SigningKey) -> [u8; 32] {
    key.verifying_key().to_bytes()
}

/// The policy of the test sandbox: the Landlock path rules hold for it
/// (`hard_requirement`, and the working directory of the test images, the
/// default `/sandbox`, is its one read-write path).
pub const TEST_POLICY: &str = "version: 1\nfilesystem_policy:\n  include_workdir: true\n  read_write: [/sandbox]\nlandlock:\n  compatibility: hard_requirement\n";

/// The workspace root of the test images (`WORKDIR` unset: upstream's
/// default).
pub const TEST_WORKDIR: &str = "/sandbox";

/// [`TEST_POLICY`] followed by `sections`, top-level sections other than
/// `filesystem_policy` and `landlock` (network rules, the process
/// identity).
pub fn test_policy(sections: &str) -> String {
    format!("{TEST_POLICY}{sections}")
}

/// A sandbox spec with the demo command, [`TEST_POLICY`], one default
/// route to port 8080, not interactive.
pub fn sandbox_spec(name: &str) -> SandboxSpec {
    SandboxSpec {
        name: name.into(),
        policy_yaml: TEST_POLICY.into(),
        command: vec!["python3".into(), "-m".into(), "http.server".into()],
        env: BTreeMap::from([("LOG_LEVEL".to_string(), "info".to_string())]),
        services: vec![ServiceSpec::default_route(8080)],
        interactive: false,
        resources: None,
    }
}

/// The request of most tests: sandbox `demo` ([`sandbox_spec`]) with the
/// provider `gh` (github), uploading one 16-byte tar whose SHA-256 is that
/// of `tar`.
pub fn sample_request(access: AccessMode) -> DeployRequest {
    // Restricted: an owner-only deployment, its one caller the owner key.
    let callers = match access {
        AccessMode::Restricted => vec![Base64Bytes::new(public(&owner_key()).to_vec())],
        AccessMode::Public => vec![],
    };
    DeployRequest {
        version: vopenshell_protocol::common::DEPLOY_REQUEST_VERSION,
        boot_id: BOOT_ID,
        access,
        callers,
        image: ImageSource::Upload {
            tar_sha256: sha256(b"tar"),
            tar_size: 16,
        },
        providers: vec![ProviderRef {
            name: "gh".into(),
            provider_type: "github".into(),
        }],
        sandbox: sandbox_spec("demo"),
        isolation: None,
    }
}

/// The third caller of [`per_caller_request`].
pub fn third_key() -> SigningKey {
    SigningKey::from_bytes(&[13u8; 32])
}

/// A per-caller request (restricted): callers [`caller_key`],
/// [`other_key`] and [`third_key`], so sandboxes `demo-1`, `demo-2` and
/// `demo-3`, each limited to half a CPU and 256 MiB.
pub fn per_caller_request() -> DeployRequest {
    let mut req = sample_request(AccessMode::Restricted);
    req.callers = [caller_key(), other_key(), third_key()]
        .iter()
        .map(|k| Base64Bytes::new(public(k).to_vec()))
        .collect();
    req.sandbox.resources = Some(vopenshell_protocol::SandboxResources {
        cpu_millis: Some(500),
        memory_bytes: Some(256 << 20),
    });
    req.isolation = Some(vopenshell_protocol::Isolation::PerCaller);
    req
}

/// A service route.
pub fn route(name: &str, port: u16, websocket: bool, max_request_bytes: u64) -> ServiceSpec {
    ServiceSpec {
        name: name.into(),
        port,
        websocket,
        max_request_bytes,
        max_sessions: if websocket { 2 } else { 0 },
    }
}

/// `req` with the sandbox declaring `routes` (sorted by name) and
/// `interactive`.
pub fn with_routes(
    mut req: DeployRequest,
    routes: &[ServiceSpec],
    interactive: bool,
) -> DeployRequest {
    let mut routes = routes.to_vec();
    routes.sort_by(|a, b| a.name.cmp(&b.name));
    req.sandbox.services = routes;
    req.sandbox.interactive = interactive;
    req
}

pub fn sign(request: DeployRequest, key: &SigningKey) -> SignedDeployRequest {
    let msg = deploy_signing_message(&request).unwrap();
    SignedDeployRequest {
        request,
        signature_b64: Base64Bytes(key.sign(&msg).to_bytes().to_vec()),
    }
}

/// GENESIS as the mock attestd writes it.
pub fn genesis_body() -> EventBody {
    genesis_body_on(Platform::Mock)
}

/// GENESIS of a boot on `platform`.
pub fn genesis_body_on(platform: Platform) -> EventBody {
    EventBody::Genesis(GenesisBody {
        boot_id: BOOT_ID,
        platform,
        release_id: "unmeasured".into(),
        pcr8_start: Digest32::ZERO,
        attestd_version: "mock".into(),
    })
}

/// OWNER_KEY for [`owner_key`] and `access`.
pub fn owner_key_body(access: AccessMode) -> EventBody {
    EventBody::OwnerKey(OwnerKeyBody {
        owner_pubkey_b64: Base64Bytes(public(&owner_key()).to_vec()),
        access,
    })
}

/// A GATEWAY_READY body (the hashes are placeholders).
pub fn gateway_ready_body() -> EventBody {
    EventBody::GatewayReady(GatewayReadyBody {
        gateway_version: "openshell-gateway 0.1.3-test".into(),
        gateway_toml_sha256: Digest32([0x0a; 32]),
        ca_cert_sha256: Digest32([0x0b; 32]),
        ca_key_destroyed: true,
        provision_cert_sha256: Digest32([0x0c; 32]),
        provision_cert_not_after: MOCK_NOT_AFTER,
    })
}

/// GENESIS, OWNER_KEY and ENDPOINT_KEY (SPKI hash `[5; 32]`).
pub fn base_events(access: AccessMode) -> Vec<(EventKind, Value)> {
    [
        genesis_body(),
        owner_key_body(access),
        EventBody::EndpointKey(EndpointKeyBody {
            spki_sha256: Digest32([5; 32]),
        }),
    ]
    .into_iter()
    .map(|b| (b.kind(), b.to_value().unwrap()))
    .collect()
}

/// An evidence bundle carrying `events` as its ledger.
pub fn bundle_with(events: Vec<(EventKind, Value)>) -> EvidenceBundle {
    let ledger = events
        .into_iter()
        .enumerate()
        .map(|(i, (k, b))| LedgerEvent::new(i as u64, k, b).unwrap())
        .collect();
    EvidenceBundle {
        version: vopenshell_protocol::common::EVIDENCE_VERSION,
        platform: Platform::Mock,
        nonce_b64: Base64Bytes(vec![0; 16]),
        boot_id: BOOT_ID,
        endpoint_spki_sha256: Digest32([5; 32]),
        live: fixed_live(),
        ledger,
        rd: Digest64::ZERO,
        tpm: None,
        snp: None,
        tdx: None,
        mock: None,
    }
}

/// The workload and supervisor container IDs of `sandbox` in mock ledgers.
pub fn container_ids(sandbox: &str) -> (String, String) {
    (
        sha256(format!("w-{sandbox}").as_bytes()).to_hex(),
        sha256(format!("s-{sandbox}").as_bytes()).to_hex(),
    )
}

/// The IMAGE image ID of `req` in mock ledgers: a fixed ID.
pub fn mock_image_id(_req: &DeployRequest) -> String {
    format!("sha256:{}", sha256(b"id-upload").to_hex())
}

/// A live container of a mock ledger.
pub fn live_container(id: &str, role: ContainerRole, owner: &str, image_id: &str) -> LiveContainer {
    LiveContainer {
        id: id.to_string(),
        name: format!("{role}-{owner}"),
        running: true,
        started_at: "2026-10-06T00:00:00.000000001Z".into(),
        restart_count: 0,
        image_id: image_id.to_string(),
        role,
        owner: owner.to_string(),
    }
}

/// The READBACK of `req`'s sandbox in mock ledgers.
fn mock_readback(req: &DeployRequest) -> ReadbackBody {
    let image_id = mock_image_id(req);
    let mut live = fixed_live();
    let mut entries = Vec::new();
    for name in req.sandbox_names() {
        let sb = mock_sandbox(req, &name);
        live.containers.push(live_container(
            &sb.workload_container_id,
            ContainerRole::Workload,
            &name,
            &image_id,
        ));
        live.containers.push(live_container(
            &sb.supervisor_container_id,
            ContainerRole::Supervisor,
            &name,
            SUPERVISOR_IMAGE_ID,
        ));
        entries.push(sb);
    }
    live.normalize();
    let mut entries = entries.into_iter();
    ReadbackBody {
        settings_global: json!({"scope": "global", "settings": {}}),
        sandbox: entries.next().unwrap(),
        live,
        more_sandboxes: entries.collect(),
    }
}

/// The read-back of sandbox `name` of `req` as the mock gateway reports it.
fn mock_sandbox(req: &DeployRequest, name: &str) -> SandboxReadback {
    let s = &req.sandbox;
    let image_id = mock_image_id(req);
    let (w, sup) = container_ids(name);
    let policy = json!({"version": 1, "sandbox": s.name});
    SandboxReadback {
        sandbox: name.to_string(),
        admission: AdmissionTuple {
            state: "accepted".into(),
            policy_version: 1,
            policy_hash: "abc".into(),
            config_revision: 2,
            provider_env_revision: 3,
        },
        effective_policy_sha256: sha256(&canonical_bytes(&policy).unwrap()),
        effective_policy: policy,
        settings: json!({"sandbox": s.name, "settings": {}}),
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
        workload_container_id: w.clone(),
        supervisor_container_id: sup.clone(),
        supervisor_image_id: SUPERVISOR_IMAGE_ID.into(),
        // The admitted routes, and the workspace root when include_workdir
        // is in effect.
        services: s.services.iter().map(ServiceReadback::expected).collect(),
        workspace_root: vopenshell_policy_check::include_workdir_effective(&s.policy_yaml)
            .unwrap()
            .then(|| TEST_WORKDIR.to_string()),
    }
}

/// The events of the whole legal deployment of `req` after the ledger
/// state of `tracker` (signed by [`owner_key`]): ADMIT, IMAGE, READBACK and
/// CLOSED.
pub fn deployment_bodies(tracker: &LedgerTracker, req: &DeployRequest) -> Vec<EventBody> {
    let mut t = tracker.clone();
    let mut out = Vec::new();
    let mut push = |t: &mut LedgerTracker, b: EventBody| {
        t.apply(&b).unwrap_or_else(|e| panic!("{}: {e}", b.kind()));
        out.push(b);
    };
    let signed = sign(req.clone(), &owner_key());
    push(
        &mut t,
        EventBody::Admit(Box::new(AdmitBody {
            request_sha256: req.digest().unwrap(),
            request: req.clone(),
            signature_b64: signed.signature_b64,
        })),
    );
    push(
        &mut t,
        EventBody::Image(ImageBody {
            image_id: mock_image_id(req),
            repo_digests: vec![],
        }),
    );
    let rb = mock_readback(req);
    let settings_global_sha256 = rb.settings_global_sha256().unwrap();
    let state = rb.sandbox.state().unwrap();
    let more: Vec<_> = rb
        .more_sandboxes
        .iter()
        .map(|sb| sb.state().unwrap())
        .collect();
    push(&mut t, EventBody::Readback(Box::new(rb)));
    push(
        &mut t,
        EventBody::Closed(Box::new(ClosedBody {
            destroyed: CLOSED_DESTROYED.iter().map(|s| (*s).to_string()).collect(),
            admin_rpc_without_cert_refused: true,
            server_cert_as_client_refused: true,
            sandbox: state,
            settings_global_sha256,
            more_sandboxes: more,
        })),
    );
    out
}

/// Builds legal ledgers event by event (base events of [`base_events`]).
#[derive(Debug, Clone)]
pub struct LedgerBuilder {
    tracker: LedgerTracker,
    events: Vec<(EventKind, Value)>,
}

impl LedgerBuilder {
    /// GENESIS, OWNER_KEY and ENDPOINT_KEY.
    pub fn new(access: AccessMode) -> Self {
        let mut b = Self {
            tracker: vopenshell_policy_check::ledger_tracker(),
            events: Vec::new(),
        };
        for (kind, value) in base_events(access) {
            b.push(EventBody::from_event(kind, &value).unwrap());
        }
        b
    }

    fn push(&mut self, body: EventBody) {
        self.tracker.apply(&body).unwrap();
        self.events.push((body.kind(), body.to_value().unwrap()));
    }

    /// Appends GATEWAY_READY.
    pub fn gateway_ready(&mut self) {
        self.push(gateway_ready_body());
    }

    /// Appends the whole deployment of `req` ([`deployment_bodies`]).
    pub fn deploy(&mut self, req: &DeployRequest) {
        for b in deployment_bodies(&self.tracker, req) {
            self.push(b);
        }
    }

    /// The events so far.
    pub fn events(&self) -> Vec<(EventKind, Value)> {
        self.events.clone()
    }

    /// The facts of the ledger so far.
    pub fn facts(&self) -> crate::facts::LedgerFacts {
        crate::facts::LedgerFacts::from_bundle(&bundle_with(self.events())).unwrap()
    }
}

/// Mock attestd state.
#[derive(Debug)]
pub struct MockState {
    pub events: Vec<LedgerEvent>,
    pub head: Digest32,
    pub tracker: LedgerTracker,
    pub evidence_calls: usize,
    /// `status` requests answered.
    pub status_calls: usize,
    /// Bytes of the mock report in evidence (tests of large evidence).
    pub mock_report_bytes: usize,
    /// The platform GENESIS names and evidence claims: mock, or gcp-tdx
    /// with placeholder vTPM and TDX sections ([`MockAttestd::start_on`]).
    pub platform: Platform,
    /// The CC event log a gcp-tdx bundle carries, as attestd sends it
    /// whatever the client asked.
    pub tdx_ccel: Option<Vec<u8>>,
    /// A scripted failure of the next append of this kind (one-shot).
    pub append_fault: Option<(EventKind, MockAppendFault)>,
    /// The append held back by [`MockAppendFault::RecordAfterStatus`].
    held_append: Option<(EventKind, Value)>,
}

impl MockState {
    fn push(&mut self, kind: EventKind, body: Value) -> Result<AppendResponse, String> {
        let seq = self.events.len() as u64;
        let ev = LedgerEvent::new(seq, kind, body).map_err(|e| e.to_string())?;
        // The tracker is transactional: a refused event changes nothing.
        self.tracker.apply_event(&ev).map_err(|e| e.to_string())?;
        self.head = pcr_extend(&self.head, &ev.digest);
        self.events.push(ev);
        Ok(AppendResponse {
            ok: true,
            seq,
            head: self.head,
        })
    }
}

/// A mock attestd on a Unix socket.
pub struct MockAttestd {
    pub socket: PathBuf,
    pub state: Arc<Mutex<MockState>>,
    task: tokio::task::JoinHandle<()>,
}

/// The mock's shared state and its `live` source.
struct MockShared {
    state: Arc<Mutex<MockState>>,
    live: MockLive,
}

impl Drop for MockAttestd {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MockAttestd {
    /// Starts a mock attestd with GENESIS and OWNER_KEY recorded; `live` is
    /// the latest READBACK's ([`MockLive::Ledger`]).
    pub fn start(dir: &Path, owner: &SigningKey, access: AccessMode) -> Self {
        Self::start_with_live(dir, owner, access, MockLive::Ledger)
    }

    /// Like [`Self::start`], reading `live` from `live`.
    pub fn start_with_live(
        dir: &Path,
        owner: &SigningKey,
        access: AccessMode,
        live: MockLive,
    ) -> Self {
        Self::start_inner(dir, owner, access, live, Platform::Mock)
    }

    /// Like [`Self::start`] on `platform`: mock, or gcp-tdx, whose GENESIS
    /// names gcp-tdx and whose evidence has placeholder `tpm` and `tdx`
    /// sections (the shape a gcp-tdx bundle needs, nothing a verifier
    /// accepts) and [`MockState::tdx_ccel`] as its CC event log.
    pub fn start_on(
        dir: &Path,
        owner: &SigningKey,
        access: AccessMode,
        platform: Platform,
    ) -> Self {
        assert!(
            matches!(platform, Platform::Mock | Platform::GcpTdx),
            "the mock attestd does not emulate {platform}"
        );
        Self::start_inner(dir, owner, access, MockLive::Ledger, platform)
    }

    fn start_inner(
        dir: &Path,
        owner: &SigningKey,
        access: AccessMode,
        live: MockLive,
        platform: Platform,
    ) -> Self {
        let socket = dir.join("attestd.sock");
        let mut state = MockState {
            events: vec![],
            head: Digest32::ZERO,
            tracker: vopenshell_policy_check::ledger_tracker(),
            evidence_calls: 0,
            status_calls: 0,
            mock_report_bytes: 8,
            platform,
            tdx_ccel: None,
            append_fault: None,
            held_append: None,
        };
        let owner_body = EventBody::OwnerKey(OwnerKeyBody {
            owner_pubkey_b64: Base64Bytes(public(owner).to_vec()),
            access,
        });
        for b in [genesis_body_on(platform), owner_body] {
            state.push(b.kind(), b.to_value().unwrap()).unwrap();
        }
        let state = Arc::new(Mutex::new(state));
        let listener = UnixListener::bind(&socket).unwrap();
        let shared = Arc::new(MockShared {
            state: state.clone(),
            live,
        });
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let shared = shared.clone();
                tokio::spawn(async move {
                    let (r, mut w) = stream.into_split();
                    let mut r = BufReader::new(r);
                    let mut line = Vec::new();
                    if r.read_until(b'\n', &mut line).await.is_err() {
                        return;
                    }
                    let reply = match scripted_append(&shared, &line) {
                        Some(Scripted::Reply(reply)) => reply,
                        Some(Scripted::Close) => return,
                        Some(Scripted::Silent) => {
                            // Keep the connection open without an answer.
                            let _keep = w;
                            std::future::pending::<()>().await;
                            return;
                        }
                        None => handle(&shared, &line).await,
                    };
                    let _ = w.write_all(&reply).await;
                });
            }
        });
        Self {
            socket,
            state,
            task,
        }
    }

    /// Appends directly (test setup), bypassing tokens.
    pub fn push(&self, kind: EventKind, body: Value) {
        self.state
            .lock()
            .unwrap()
            .push(kind, body)
            .unwrap_or_else(|e| panic!("{kind}: {e}"));
    }

    /// Appends a typed body directly.
    pub fn push_body(&self, body: &EventBody) {
        self.push(body.kind(), body.to_value().unwrap());
    }

    /// Appends GATEWAY_READY ([`gateway_ready_body`]).
    pub fn gateway_ready(&self) {
        self.push_body(&gateway_ready_body());
    }

    /// Appends the whole legal deployment of `req` ([`deployment_bodies`]).
    pub fn deploy(&self, req: &DeployRequest) {
        push_deployment(&self.state, req);
    }

    /// A copy of the mock's ledger tracker.
    pub fn tracker(&self) -> LedgerTracker {
        self.state.lock().unwrap().tracker.clone()
    }

    pub fn phase(&self) -> Phase {
        self.state.lock().unwrap().tracker.phase()
    }

    pub fn kinds(&self) -> Vec<EventKind> {
        self.state
            .lock()
            .unwrap()
            .events
            .iter()
            .map(|e| e.kind)
            .collect()
    }

    /// The body of the last event of `kind`.
    pub fn event_body(&self, kind: EventKind) -> Option<Value> {
        self.state
            .lock()
            .unwrap()
            .events
            .iter()
            .rev()
            .find(|e| e.kind == kind)
            .map(|e| e.body.clone())
    }
}

/// Appends the whole legal deployment of `req` to a mock's state (for fake
/// controllers running in their own task).
pub fn push_deployment(state: &Arc<Mutex<MockState>>, req: &DeployRequest) {
    let mut st = state.lock().unwrap();
    for b in deployment_bodies(&st.tracker, req) {
        st.push(b.kind(), b.to_value().unwrap())
            .unwrap_or_else(|e| panic!("{}: {e}", b.kind()));
    }
}

/// The mock's answer to an append it fails on purpose.
enum Scripted {
    Reply(Vec<u8>),
    Close,
    Silent,
}

/// Applies [`MockState::append_fault`] to `line` if it is an append of
/// that kind.
fn scripted_append(shared: &MockShared, line: &[u8]) -> Option<Scripted> {
    let Ok(AttestdRequest::Append { kind, body, .. }) =
        vopenshell_protocol::attestd_api::decode_request(line)
    else {
        return None;
    };
    let mut st = shared.state.lock().unwrap();
    let (fault_kind, fault) = st.append_fault?;
    if fault_kind != kind {
        return None;
    }
    st.append_fault = None;
    Some(match fault {
        MockAppendFault::Reject => Scripted::Reply(error_line(format!("mock refuses {kind}"))),
        MockAppendFault::RecordAfterStatus => {
            st.held_append = Some((kind, body));
            Scripted::Silent
        }
        MockAppendFault::RecordWithoutReply => {
            st.push(kind, body)
                .unwrap_or_else(|e| panic!("{kind}: {e}"));
            Scripted::Close
        }
    })
}

fn error_line(msg: impl Into<String>) -> Vec<u8> {
    encode_line(&ErrorResponse::new(msg)).unwrap()
}

fn writer_of(token: Option<&str>) -> Option<Writer> {
    match token {
        Some(ENDPOINT_TOKEN) => Some(Writer::Endpoint),
        Some(CONTROLLER_TOKEN) => Some(Writer::Controller),
        _ => None,
    }
}

async fn read_live(shared: &MockShared) -> Result<LiveState, Vec<u8>> {
    let (mask, recorded) = {
        let st = shared.state.lock().unwrap();
        (
            st.tracker.live_mask(),
            st.tracker
                .readback_live()
                .cloned()
                .unwrap_or_else(fixed_live),
        )
    };
    match &shared.live {
        MockLive::Ledger => Ok(recorded),
        MockLive::Docker {
            docker,
            scope,
            supervisor_image_id,
        } => {
            let mut mask = mask;
            mask.supervisor_image_id = supervisor_image_id.clone();
            let read = async {
                let mut ids = docker.container_ids_with(&scope.ps_command()?).await?;
                ids.sort();
                ids.dedup();
                let inspect = if ids.is_empty() {
                    Value::Null
                } else {
                    Value::Array(docker.inspect_containers(&ids).await?)
                };
                Ok::<_, anyhow::Error>(assemble_live(&ids, &inspect, fixed_units(), &mask)?)
            };
            read.await.map_err(|e| error_line(format!("live: {e:#}")))
        }
    }
}

fn status_of(st: &MockState) -> StatusResponse {
    let t = &st.tracker;
    StatusResponse {
        ok: true,
        platform: Platform::Mock,
        boot_id: BOOT_ID,
        phase: t.phase(),
        ledger_len: st.events.len() as u64,
        head: st.head,
        access: t.access(),
        deploy_open: t.deploy_open(),
        serving_sandbox: t.serving_sandbox().map(|s| s.name.clone()),
    }
}

async fn handle(shared: &MockShared, line: &[u8]) -> Vec<u8> {
    let req: AttestdRequest = match vopenshell_protocol::attestd_api::decode_request(line) {
        Ok(r) => r,
        Err(e) => return error_line(format!("bad request: {e}")),
    };
    match req {
        AttestdRequest::Append { kind, body, token } => {
            let Some(writer) = writer_of(token.as_deref()) else {
                return error_line("unauthorized writer");
            };
            if !kind.may_be_written_by(writer) {
                return error_line(format!("{writer} may not write {kind}"));
            }
            match shared.state.lock().unwrap().push(kind, body) {
                Ok(r) => encode_line(&r).unwrap(),
                Err(e) => error_line(e),
            }
        }
        AttestdRequest::Evidence {
            nonce_b64,
            endpoint_spki_sha256,
            token,
        } => {
            if writer_of(token.as_deref()) != Some(Writer::Endpoint) {
                return error_line("evidence needs the endpoint token");
            }
            if vopenshell_protocol::binding::check_nonce(nonce_b64.as_slice()).is_err() {
                return error_line("bad nonce");
            }
            // Evidence renders unknown containers (the verifier fails them).
            let live = match read_live(shared).await {
                Ok(l) => l,
                Err(e) => return e,
            };
            let mut st = shared.state.lock().unwrap();
            st.evidence_calls += 1;
            if st.tracker.endpoint_spki_sha256() != Some(endpoint_spki_sha256) {
                return error_line("endpoint_spki_sha256 does not match ENDPOINT_KEY");
            }
            let (tpm, tdx, mock) = match st.platform {
                Platform::GcpTdx => (
                    Some(TpmEvidence {
                        ak_public_b64: Base64Bytes(vec![4; 8]),
                        ak_cert_der_b64: Base64Bytes(vec![5; 8]),
                        ak_intermediates_der_b64: vec![],
                        quote_attest_b64: Base64Bytes(vec![6; 8]),
                        quote_signature_b64: Base64Bytes(vec![7; 8]),
                        pcr_bank: HashAlg::Sha256,
                        pcrs: Default::default(),
                        event_log_b64: None,
                    }),
                    Some(TdxEvidence {
                        quote_b64: Base64Bytes(vec![8; 64]),
                        ccel_b64: st.tdx_ccel.clone().map(Base64Bytes),
                    }),
                    None,
                ),
                _ => (
                    None,
                    None,
                    Some(MockEvidence {
                        signer_pubkey_b64: Base64Bytes(vec![1; 32]),
                        report_b64: Base64Bytes(vec![2; st.mock_report_bytes]),
                        pcrs: Default::default(),
                        qd: Digest32::ZERO,
                        signature_b64: Base64Bytes(vec![3; 64]),
                    }),
                ),
            };
            let bundle = EvidenceBundle {
                version: vopenshell_protocol::common::EVIDENCE_VERSION,
                platform: st.platform,
                nonce_b64,
                boot_id: BOOT_ID,
                endpoint_spki_sha256,
                live,
                ledger: st.events.clone(),
                rd: Digest64::ZERO,
                tpm,
                snp: None,
                tdx,
                mock,
            };
            encode_line(&EvidenceResponse { ok: true, bundle }).unwrap()
        }
        AttestdRequest::Ledger { token } => {
            if writer_of(token.as_deref()).is_none() {
                return error_line("ledger needs a writer token");
            }
            let events = shared.state.lock().unwrap().events.clone();
            encode_line(&LedgerResponse { ok: true, events }).unwrap()
        }
        AttestdRequest::Live { token } => {
            if writer_of(token.as_deref()) != Some(Writer::Controller) {
                return error_line("live needs the controller token");
            }
            match read_live(shared).await {
                // Like attestd: READBACK never records an unknown container.
                Ok(live) => match live.ensure_classified() {
                    Ok(()) => encode_line(&LiveResponse { ok: true, live }).unwrap(),
                    Err(e) => error_line(format!("live: {e}")),
                },
                Err(e) => e,
            }
        }
        AttestdRequest::Status {} => {
            let mut st = shared.state.lock().unwrap();
            st.status_calls += 1;
            let reply = encode_line(&status_of(&st)).unwrap();
            // The held append lands after this answer (a refused one, after
            // a FAULT, records nothing).
            if let Some((kind, body)) = st.held_append.take() {
                let _ = st.push(kind, body);
            }
            reply
        }
    }
}
