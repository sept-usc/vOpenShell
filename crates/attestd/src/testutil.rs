// SPDX-License-Identifier: Apache-2.0

//! Test helpers: temporary directories, sample event bodies, the one
//! legal deployment of a boot ([`deploy`]) and a scripted platform for
//! failure injection. Compiled only for tests.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::{Value, json};
use vopenshell_protocol::common::DEPLOY_REQUEST_VERSION;
use vopenshell_protocol::deploy::format_sha256_ref;
use vopenshell_protocol::events::CLOSED_DESTROYED;
use vopenshell_protocol::{
    AccessMode, AdmissionTuple, AdmitBody, Base64Bytes, BootId, ClosedBody, ContainerRole,
    DeployRequest, Digest32, Digest64, EventBody, EventKind, ImageBody, ImageSource, LiveContainer,
    LiveState, LiveUnits, MountSummary, Platform, ReadbackBody, SandboxReadback, SandboxSpec,
    ServiceReadback, ServiceSpec, WorkloadProjection, Writer, canonical_bytes,
    deploy_signing_message, sha256,
};

use crate::ledger::Ledger;
use crate::platform::mock::MockPlatform;
use crate::platform::{AttestationPlatform, PlatformEvidence};

/// A temporary directory removed on drop.
pub struct TestDir(PathBuf);

impl TestDir {
    /// Creates a fresh private directory. Short paths are preferred so Unix
    /// socket paths stay under 108 bytes.
    pub fn new(tag: &str) -> Self {
        use std::os::unix::fs::PermissionsExt as _;
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::SeqCst);
        let rnd = hex::encode(crate::auth::random_bytes::<4>().unwrap());
        let name = format!("vos-at-{tag}-{}-{n}-{rnd}", std::process::id());
        let mut base = std::env::temp_dir();
        if base.as_os_str().len() > 40 {
            base = PathBuf::from("/tmp");
        }
        let path = base.join(name);
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }

    /// The directory.
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The boot ID used by the sample bodies.
pub const BOOT_ID: BootId = BootId([0x11; 16]);
/// The base gateway.toml whose hash GATEWAY_READY records.
pub const BASE_TOML: &str = "# base\n[openshell]\nversion = 1\n";
/// The gateway version GATEWAY_READY records.
pub const GATEWAY_VERSION: &str = "openshell-gateway 0.0.0-test";
/// `notAfter` of the provisioning certificate GATEWAY_READY records.
pub const NOT_AFTER: u64 = 1_760_086_400;
/// The time [`test_clock`] reports: an hour before [`NOT_AFTER`].
pub const NOW: u64 = NOT_AFTER - 3600;
/// The InvocationID of every unit in the sample `live` records.
pub const UNIT: &str = "0123456789abcdef0123456789abcdef";

/// A clock fixed at [`NOW`].
pub fn test_clock() -> Option<u64> {
    Some(NOW)
}

/// An empty ledger on [`test_clock`].
pub fn new_ledger() -> Ledger {
    Ledger::new().with_clock(test_clock)
}

/// The owner's signing key.
pub fn owner_key() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

/// A caller's signing key.
pub fn caller_key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[0x40 + n; 32])
}

/// The raw public key of `key`, base64.
pub fn public_b64(key: &SigningKey) -> Base64Bytes {
    Base64Bytes::new(key.verifying_key().to_bytes().to_vec())
}

/// The endpoint SPKI hash used by the sample bodies.
pub fn spki_hash() -> Digest32 {
    sha256(b"endpoint spki")
}

/// The pinned supervisor image ID of the sample bodies.
pub fn supervisor_image() -> String {
    format!("sha256:{}", "5".repeat(64))
}

/// A full container ID made from `n`.
pub fn container_id(n: u64) -> String {
    format!("{n:064x}")
}

/// A GENESIS body on the mock platform.
pub fn genesis_body() -> Value {
    genesis_body_for(Platform::Mock)
}

/// A GENESIS body for `platform` (the ledger only accepts the backend's own
/// platform).
pub fn genesis_body_for(platform: Platform) -> Value {
    json!({
        "boot_id": BOOT_ID,
        "platform": platform,
        "release_id": "unmeasured",
        "pcr8_start": Digest32::ZERO,
        "attestd_version": crate::VERSION,
    })
}

/// An OWNER_KEY body.
pub fn owner_body(owner: &SigningKey, access: AccessMode) -> Value {
    json!({
        "owner_pubkey_b64": public_b64(owner),
        "access": access,
    })
}

/// A GATEWAY_READY body for [`BASE_TOML`], valid until [`NOT_AFTER`].
pub fn gateway_ready() -> Value {
    json!({
        "gateway_version": GATEWAY_VERSION,
        "gateway_toml_sha256": sha256(BASE_TOML.as_bytes()),
        "ca_cert_sha256": sha256(b"ca"),
        "ca_key_destroyed": true,
        "provision_cert_sha256": sha256(b"provisioning certificate"),
        "provision_cert_not_after": NOT_AFTER,
    })
}

/// An uploaded image of 1024 bytes.
pub fn upload() -> ImageSource {
    ImageSource::Upload {
        tar_sha256: sha256(b"agent tar"),
        tar_size: 1024,
    }
}

/// The sandbox `name`, with one default route to port 8080 and without
/// providers. Its policy has no filesystem section, so `include_workdir` is
/// in effect and its READBACK records the workspace root
/// [`WORKSPACE_ROOT`].
pub fn sandbox(name: &str) -> SandboxSpec {
    SandboxSpec {
        name: name.into(),
        policy_yaml: "version: 1\n".into(),
        command: vec![
            "python3".into(),
            "-m".into(),
            "http.server".into(),
            "8080".into(),
        ],
        env: BTreeMap::from([("LOG_LEVEL".to_string(), "info".to_string())]),
        services: vec![ServiceSpec::default_route(8080)],
        interactive: false,
        resources: None,
    }
}

/// A request of this boot for sandbox `demo` on `image`, without
/// providers; in restricted mode its one caller is the owner key (an
/// owner-only deployment).
pub fn request(access: AccessMode, image: ImageSource) -> DeployRequest {
    let callers = match access {
        AccessMode::Restricted => vec![Base64Bytes::new(
            owner_key().verifying_key().to_bytes().to_vec(),
        )],
        AccessMode::Public => vec![],
    };
    DeployRequest {
        version: DEPLOY_REQUEST_VERSION,
        boot_id: BOOT_ID,
        access,
        callers,
        image,
        providers: vec![],
        sandbox: sandbox("demo"),
        isolation: None,
    }
}

/// The request of [`closed_ledger`]: sandbox `demo` on an uploaded image.
pub fn sample_request(access: AccessMode) -> DeployRequest {
    request(access, upload())
}

/// An ADMIT body for `request`, signed by `signer`.
pub fn admit_for(signer: &SigningKey, request: DeployRequest) -> Value {
    let sig = signer.sign(&deploy_signing_message(&request).unwrap());
    serde_json::to_value(AdmitBody {
        request_sha256: request.digest().unwrap(),
        request,
        signature_b64: Base64Bytes::new(sig.to_bytes().to_vec()),
    })
    .unwrap()
}

/// The image ID IMAGE records for `req`: a fixed `sha256:` ID.
pub fn image_id_for(_req: &DeployRequest) -> String {
    format_sha256_ref(&sha256(b"id-agent"))
}

/// The IMAGE body for `req`.
pub fn image_body(req: &DeployRequest) -> Value {
    EventBody::Image(ImageBody {
        image_id: image_id_for(req),
        repo_digests: vec![],
    })
    .to_value()
    .unwrap()
}

/// A `live` entry.
pub fn live_entry(id: &str, role: ContainerRole, owner: &str, image_id: &str) -> LiveContainer {
    LiveContainer {
        id: id.into(),
        name: format!("{role}-{owner}"),
        running: true,
        started_at: "2026-10-07T00:00:00.000000000Z".into(),
        restart_count: 0,
        image_id: image_id.into(),
        role,
        owner: owner.into(),
    }
}

/// Every unit running with [`UNIT`].
pub fn units() -> LiveUnits {
    LiveUnits {
        dockerd: UNIT.into(),
        openshell_gateway: UNIT.into(),
        vopenshell_guest: UNIT.into(),
    }
}

/// The workspace root the read-backs of [`sandbox`] record.
pub const WORKSPACE_ROOT: &str = "/sandbox";

/// The workload container of the sample deployment.
pub fn workload_container() -> String {
    container_id(0x100)
}

/// The supervisor container of the sample deployment.
pub fn supervisor_container() -> String {
    container_id(0x101)
}

/// The read-back of `spec` with the given containers and workload image:
/// its routes and, when its policy includes the working directory,
/// [`WORKSPACE_ROOT`].
pub fn sandbox_readback(
    spec: &SandboxSpec,
    workload_id: &str,
    supervisor_id: &str,
    image_id: &str,
) -> SandboxReadback {
    let effective_policy = json!({"version": 1});
    SandboxReadback {
        sandbox: spec.name.clone(),
        admission: AdmissionTuple {
            state: "accepted".into(),
            policy_version: 1,
            policy_hash: "abc".into(),
            config_revision: 2,
            provider_env_revision: 3,
        },
        effective_policy_sha256: sha256(&canonical_bytes(&effective_policy).unwrap()),
        effective_policy,
        settings: json!({"settings": {}}),
        workload: WorkloadProjection {
            container_id: workload_id.into(),
            image_id: image_id.into(),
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
            mounts: vec![MountSummary {
                kind: "volume".into(),
                destination: "/sandbox".into(),
                read_only: false,
                source: None,
                volume: None,
            }],
            resources: None,
        },
        workload_container_id: workload_id.into(),
        supervisor_container_id: supervisor_id.into(),
        supervisor_image_id: supervisor_image(),
        services: spec
            .services
            .iter()
            .map(ServiceReadback::expected)
            .collect(),
        workspace_root: vopenshell_policy_check::include_workdir_effective(&spec.policy_yaml)
            .unwrap()
            .then(|| WORKSPACE_ROOT.to_string()),
    }
}

/// The READBACK of `req`'s sandbox running IMAGE's image ID
/// ([`image_id_for`]) in [`workload_container`], with
/// [`supervisor_container`], and a `live` of exactly those two.
pub fn readback_for(req: &DeployRequest) -> ReadbackBody {
    let (w, sup) = (workload_container(), supervisor_container());
    let image_id = image_id_for(req);
    let name = &req.sandbox.name;
    let mut live = LiveState {
        containers: vec![
            live_entry(&w, ContainerRole::Workload, name, &image_id),
            live_entry(&sup, ContainerRole::Supervisor, name, &supervisor_image()),
        ],
        units: units(),
    };
    live.normalize();
    ReadbackBody {
        settings_global: json!({"settings": {"agent_policy_proposals_enabled": "false"}}),
        sandbox: sandbox_readback(&req.sandbox, &w, &sup, &image_id),
        live,
        more_sandboxes: Vec::new(),
    }
}

/// The READBACK body for `req` ([`readback_for`]).
pub fn readback_body(req: &DeployRequest) -> Value {
    EventBody::Readback(Box::new(readback_for(req)))
        .to_value()
        .unwrap()
}

/// The CLOSED body after the READBACK of `req`: its sandbox state and
/// global settings unchanged, every credential destroyed and both probes
/// refused.
pub fn closed_body(req: &DeployRequest) -> Value {
    let rb = readback_for(req);
    EventBody::Closed(Box::new(ClosedBody {
        destroyed: CLOSED_DESTROYED.iter().map(|s| s.to_string()).collect(),
        admin_rpc_without_cert_refused: true,
        server_cert_as_client_refused: true,
        sandbox: rb.sandbox.state().unwrap(),
        settings_global_sha256: rb.settings_global_sha256().unwrap(),
        more_sandboxes: Vec::new(),
    }))
    .to_value()
    .unwrap()
}

/// A FAULT body from `writer`.
pub fn fault(writer: Writer) -> Value {
    json!({"writer": writer, "reason": "test fault"})
}

/// The writer allowed to append `kind` (any for FAULT; the controller is
/// used).
pub fn writer_for(kind: EventKind) -> Writer {
    match kind {
        EventKind::Genesis | EventKind::OwnerKey => Writer::Attestd,
        EventKind::EndpointKey => Writer::Endpoint,
        _ => Writer::Controller,
    }
}

/// The bodies of the one legal ledger without a FAULT, in order, for
/// `req` signed by `owner` in `req`'s access mode.
pub fn ledger_bodies(owner: &SigningKey, req: &DeployRequest) -> Vec<(EventKind, Value)> {
    vec![
        (EventKind::Genesis, genesis_body()),
        (EventKind::OwnerKey, owner_body(owner, req.access)),
        (EventKind::EndpointKey, json!({"spki_sha256": spki_hash()})),
        (EventKind::GatewayReady, gateway_ready()),
        (EventKind::Admit, admit_for(owner, req.clone())),
        (EventKind::Image, image_body(req)),
        (EventKind::Readback, readback_body(req)),
        (EventKind::Closed, closed_body(req)),
    ]
}

/// A well-formed body for `kind`, independent of any ledger (used to probe
/// the phase and writer rules).
pub fn body_for(kind: EventKind, owner: &SigningKey) -> Value {
    if kind == EventKind::Fault {
        return fault(Writer::Controller);
    }
    ledger_bodies(owner, &sample_request(AccessMode::Restricted))
        .into_iter()
        .find_map(|(k, body)| (k == kind).then_some(body))
        .unwrap()
}

/// Appends every event after ADMIT of the deployment of `req`: IMAGE,
/// READBACK and CLOSED.
pub fn finish_deployment(p: &dyn AttestationPlatform, l: &mut Ledger, req: &DeployRequest) {
    let c = Writer::Controller;
    l.append(p, c, EventKind::Image, image_body(req)).unwrap();
    l.append(p, c, EventKind::Readback, readback_body(req))
        .unwrap();
    l.append(p, c, EventKind::Closed, closed_body(req)).unwrap();
}

/// Appends ADMIT (signed by `owner`) and every other event of the
/// deployment of `req`.
pub fn deploy(
    p: &dyn AttestationPlatform,
    l: &mut Ledger,
    owner: &SigningKey,
    req: &DeployRequest,
) {
    l.append(
        p,
        Writer::Controller,
        EventKind::Admit,
        admit_for(owner, req.clone()),
    )
    .unwrap();
    finish_deployment(p, l, req);
}

/// A ledger after GENESIS and OWNER_KEY.
pub fn started_ledger(
    p: &dyn AttestationPlatform,
    owner: &SigningKey,
    access: AccessMode,
) -> Ledger {
    let mut l = new_ledger();
    l.append(
        p,
        Writer::Attestd,
        EventKind::Genesis,
        genesis_body_for(p.kind()),
    )
    .unwrap();
    l.append(
        p,
        Writer::Attestd,
        EventKind::OwnerKey,
        owner_body(owner, access),
    )
    .unwrap();
    l
}

/// A ledger after GATEWAY_READY.
pub fn gateway_ready_ledger(
    p: &dyn AttestationPlatform,
    owner: &SigningKey,
    access: AccessMode,
) -> Ledger {
    let mut l = started_ledger(p, owner, access);
    l.append(
        p,
        Writer::Endpoint,
        EventKind::EndpointKey,
        json!({"spki_sha256": spki_hash()}),
    )
    .unwrap();
    l.append(
        p,
        Writer::Controller,
        EventKind::GatewayReady,
        gateway_ready(),
    )
    .unwrap();
    l
}

/// A ledger after the deployment of [`sample_request`] and CLOSED (8
/// events).
pub fn closed_ledger(
    p: &dyn AttestationPlatform,
    owner: &SigningKey,
    access: AccessMode,
) -> Ledger {
    let mut l = gateway_ready_ledger(p, owner, access);
    deploy(p, &mut l, owner, &sample_request(access));
    l
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NextExtend {
    Normal,
    /// Extend, but report a wrong read-back value.
    CorruptReadback,
    /// Fail without extending.
    FailBefore,
    /// Extend, then fail.
    FailAfter,
    /// Extend twice (PCR 8 matches neither head), then fail.
    FailScrambled,
}

/// A mock platform whose next extend can be scripted to fail, and whose
/// evidence can report a diverged PCR 8.
#[derive(Debug)]
pub struct ScriptedPlatform {
    inner: MockPlatform,
    next: Mutex<NextExtend>,
    diverge_pcr8: Mutex<bool>,
}

impl ScriptedPlatform {
    /// A fresh scripted platform with PCR 8 at zero.
    pub fn new() -> Self {
        Self {
            inner: MockPlatform::new(None).unwrap(),
            next: Mutex::new(NextExtend::Normal),
            diverge_pcr8: Mutex::new(false),
        }
    }

    /// The next extend reports a wrong read-back.
    pub fn corrupt_next_extend(&self) {
        *self.next.lock().unwrap() = NextExtend::CorruptReadback;
    }

    /// The next extend fails, either before or after extending.
    pub fn fail_next_extend(&self, after_extending: bool) {
        *self.next.lock().unwrap() = if after_extending {
            NextExtend::FailAfter
        } else {
            NextExtend::FailBefore
        };
    }

    /// The next extend leaves PCR 8 at an unknown value and fails.
    pub fn fail_next_extend_and_scramble(&self) {
        *self.next.lock().unwrap() = NextExtend::FailScrambled;
    }

    /// Evidence reports a PCR 8 that differs from the real one.
    pub fn diverge_evidence_pcr8(&self) {
        *self.diverge_pcr8.lock().unwrap() = true;
    }
}

impl AttestationPlatform for ScriptedPlatform {
    fn kind(&self) -> Platform {
        Platform::Mock
    }

    fn read_ledger_pcr(&self) -> anyhow::Result<Digest32> {
        self.inner.read_ledger_pcr()
    }

    fn extend_ledger_pcr(&self, digest: &Digest32) -> anyhow::Result<Digest32> {
        let mode = std::mem::replace(&mut *self.next.lock().unwrap(), NextExtend::Normal);
        match mode {
            NextExtend::Normal => self.inner.extend_ledger_pcr(digest),
            NextExtend::CorruptReadback => {
                let mut v = self.inner.extend_ledger_pcr(digest)?;
                v.0[0] ^= 0xff;
                Ok(v)
            }
            NextExtend::FailBefore => anyhow::bail!("injected failure before extend"),
            NextExtend::FailAfter => {
                self.inner.extend_ledger_pcr(digest)?;
                anyhow::bail!("injected failure after extend")
            }
            NextExtend::FailScrambled => {
                self.inner.extend_ledger_pcr(digest)?;
                self.inner.extend_ledger_pcr(digest)?;
                anyhow::bail!("injected failure with scrambled PCR")
            }
        }
    }

    fn ak_public_sha256(&self) -> Digest32 {
        self.inner.ak_public_sha256()
    }

    fn collect_evidence(&self, rd: &Digest64) -> anyhow::Result<PlatformEvidence> {
        let mut ev = self.inner.collect_evidence(rd)?;
        if *self.diverge_pcr8.lock().unwrap()
            && let PlatformEvidence::Mock(m) = &mut ev
        {
            m.pcrs.insert(8, Digest32([0xee; 32]));
        }
        Ok(ev)
    }
}
