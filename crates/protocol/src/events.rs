// SPDX-License-Identifier: Apache-2.0

//! Typed ledger event bodies (design section 2).
//!
//! Every body struct rejects unknown fields. attestd parses each appended
//! body with [`EventBody::from_event`] before extending PCR 8, and the
//! verifier parses the replayed events the same way. `from_event` checks
//! each body on its own: shape, the "must be" values, fixed vocabularies,
//! formats and size bounds. The rules that relate an event to earlier
//! events (bindings to GENESIS, OWNER_KEY, ADMIT, IMAGE and READBACK, and
//! the READBACK bound the admitted sandbox allows,
//! [`crate::tracker::readback_bound`]) are in
//! [`crate::tracker::LedgerTracker`], which every component runs after
//! `from_event`. The per-kind caps on the whole body are
//! [`crate::ledger::EventKind::max_body_bytes`], enforced by the tracker and
//! [`crate::ledger::replay`].

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::bytes::{Base64Bytes, BootId, Digest32};
use crate::canonical::{
    canonical_bytes, ensure_canonicalizable, ensure_typed_canonical, to_canonical_vec,
};
use crate::common::{AccessMode, Platform, Writer};
use crate::deploy::{
    DeployRequest, MAX_SERVICES_PER_SANDBOX, ServiceSpec, is_sandbox_name, parse_sha256_ref,
};
use crate::encoding::sha256;
use crate::error::{ProtocolError, Result};
use crate::keys::parse_public_key;
use crate::ledger::{EventKind, LedgerEvent};
use crate::live::{LiveState, is_container_id};

/// Maximum length of a FAULT reason, in bytes. FAULT is exempt from
/// [`crate::ledger::MAX_LEDGER_BYTES`] because of this bound.
pub const MAX_FAULT_REASON_BYTES: usize = 1024;
/// Maximum length of a recorded version string.
pub const MAX_VERSION_BYTES: usize = 256;
/// Maximum number of repo digests IMAGE records. Docker may report more
/// (one per repository the tar tags the image into); the controller records
/// the first ones that fit ([`is_recordable_repo_digest`]), sorted.
pub const MAX_REPO_DIGESTS: usize = 4;
/// Maximum length of one repo digest.
pub const MAX_REPO_DIGEST_BYTES: usize = 160;
/// Maximum length of the admission tuple's strings (`state`, `policy_hash`).
pub const MAX_ADMISSION_STRING_BYTES: usize = 128;
/// CLOSED `destroyed`, exactly: the provisioning CLI home and the on-disk
/// key and certificate files are shredded, and the provisioning identity
/// the controller held in memory is destroyed.
pub const CLOSED_DESTROYED: [&str; 3] = [
    "provision-cli-home",
    "provision-client-key",
    "provision-client-key-file",
];

/// GENESIS: written by attestd at start.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenesisBody {
    /// Kernel boot ID.
    pub boot_id: BootId,
    /// Platform attestd runs on.
    pub platform: Platform,
    /// Image release ID: the dm-verity root hash from the kernel command
    /// line (lowercase hex), or `unmeasured` on a dev image.
    pub release_id: String,
    /// PCR 8 value attestd read at start; must be all zero.
    pub pcr8_start: Digest32,
    /// attestd version string.
    pub attestd_version: String,
}

/// OWNER_KEY: written by attestd from instance metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerKeyBody {
    /// Raw 32-byte Ed25519 public key (canonical, not of small order).
    pub owner_pubkey_b64: Base64Bytes,
    /// Access mode from metadata `vopenshell-access`.
    pub access: AccessMode,
}

/// ENDPOINT_KEY: written by the endpoint through attestd.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointKeyBody {
    /// SHA-256 of the DER SubjectPublicKeyInfo of the per-boot TLS key.
    pub spki_sha256: Digest32,
}

/// GATEWAY_READY: written by the controller once the gateway runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayReadyBody {
    /// `openshell-gateway --version` output.
    pub gateway_version: String,
    /// SHA-256 of the gateway.toml the gateway was started with (the pinned
    /// file).
    pub gateway_toml_sha256: Digest32,
    /// SHA-256 of the per-boot CA certificate (DER).
    pub ca_cert_sha256: Digest32,
    /// True once the CA private key has been destroyed. Must be true.
    pub ca_key_destroyed: bool,
    /// SHA-256 of the provisioning client certificate (DER), the only admin
    /// credential the CA issued.
    pub provision_cert_sha256: Digest32,
    /// The provisioning certificate's `notAfter`, in Unix seconds (issue
    /// time + 24 h). Deploy requests are refused after it. The guest clock
    /// is influenced by the host, so this bound relies on it.
    pub provision_cert_not_after: u64,
}

/// ADMIT: the owner-signed request, signature verified against OWNER_KEY.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdmitBody {
    /// The request (contains no secrets).
    pub request: DeployRequest,
    /// `SHA-256(canonical(request))`.
    pub request_sha256: Digest32,
    /// The owner's 64-byte Ed25519 signature, so verifiers can re-check it.
    pub signature_b64: Base64Bytes,
}

/// IMAGE: the identity of the loaded image. The controller appends ADMIT
/// only after the image passed its checks (an upload's tar matched ADMIT's
/// hash), so IMAGE
/// records only what was loaded from them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImageBody {
    /// The image ID Docker reports for the loaded image (`sha256:<hex>`;
    /// under the appliance's containerd image store, the digest of the
    /// image's manifest or index, not of its config).
    pub image_id: String,
    /// The repo digests Docker reports (often empty after `docker load`),
    /// sorted: at most [`MAX_REPO_DIGESTS`] of them, those that pass
    /// [`is_recordable_repo_digest`]. The rest are left out, so this is not
    /// always every name the image has; the image's identity is `image_id`.
    pub repo_digests: Vec<String>,
}

/// True when IMAGE can record `digest` as a repo digest: 1 to
/// [`MAX_REPO_DIGEST_BYTES`] printable ASCII characters. The controller
/// leaves out the repo digests Docker reports that fail this, so a long
/// repository name cannot fail IMAGE after ADMIT.
pub fn is_recordable_repo_digest(digest: &str) -> bool {
    !digest.is_empty()
        && digest.len() <= MAX_REPO_DIGEST_BYTES
        && digest.bytes().all(|c| c.is_ascii_graphic())
}

/// The admission tuple OpenShell reports for a sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdmissionTuple {
    /// `configuration_admission.state` (for example `accepted`).
    pub state: String,
    /// `policy_version`.
    pub policy_version: u64,
    /// `policy_hash` as reported by OpenShell.
    pub policy_hash: String,
    /// `config_revision`.
    pub config_revision: u64,
    /// `provider_env_revision`.
    pub provider_env_revision: u64,
}

impl AdmissionTuple {
    fn check(&self, sandbox: &str) -> std::result::Result<(), String> {
        if self.state.is_empty()
            || self.state.len() > MAX_ADMISSION_STRING_BYTES
            || self.policy_hash.len() > MAX_ADMISSION_STRING_BYTES
        {
            return Err(format!(
                "admission strings of {sandbox} must be at most {MAX_ADMISSION_STRING_BYTES} bytes (state non-empty)"
            ));
        }
        Ok(())
    }
}

/// A mount of the workload container, summarized.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MountSummary {
    /// `bind`, `volume` or `tmpfs`.
    pub kind: String,
    /// Mount point inside the container.
    pub destination: String,
    /// Mounted read-only.
    pub read_only: bool,
    /// Bind mounts only: the host path (`Source`), so verifiers can refuse
    /// host paths such as the Docker socket. Absent for other kinds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Volume mounts only: the volume's name (`Name`), so that a reader can
    /// tell whether two sandboxes mount the same volume. Absent for other
    /// kinds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<String>,
}

impl MountSummary {
    /// What the mount shares with any other container mounting the same
    /// thing: `bind:<host path>` or `volume:<name>`; `None` for a mount
    /// private to its container (tmpfs).
    pub fn shared_identity(&self) -> Option<String> {
        match (self.kind.as_str(), &self.source, &self.volume) {
            ("bind", Some(src), _) => Some(format!("bind:{src}")),
            ("volume", _, Some(name)) => Some(format!("volume:{name}")),
            ("tmpfs", ..) => None,
            (kind, ..) => Some(format!("{kind}:{}", self.destination)),
        }
    }
}

/// Security-relevant projection of the workload container's inspect output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadProjection {
    /// Container ID.
    pub container_id: String,
    /// Image ID (`sha256:<hex>`; IMAGE's).
    pub image_id: String,
    /// `HostConfig.NetworkMode` (expected `none`).
    pub network_mode: String,
    /// `HostConfig.CapDrop`.
    pub cap_drop: Vec<String>,
    /// `HostConfig.CapAdd`.
    pub cap_add: Vec<String>,
    /// `HostConfig.Privileged`.
    pub privileged: bool,
    /// `HostConfig.ReadonlyRootfs`.
    pub readonly_rootfs: bool,
    /// `no-new-privileges` is in `HostConfig.SecurityOpt`.
    pub no_new_privileges: bool,
    /// `HostConfig.SecurityOpt`, sorted, exactly as Docker reports it
    /// (seccomp, AppArmor and other options).
    pub security_opt: Vec<String>,
    /// `HostConfig.PidMode` (empty: a private PID namespace).
    pub pid_mode: String,
    /// `HostConfig.IpcMode` (for example `private` or `shareable`).
    pub ipc_mode: String,
    /// `HostConfig.UTSMode` (empty: a private UTS namespace).
    pub uts_mode: String,
    /// `HostConfig.UsernsMode` (empty unless the container opts out).
    pub userns_mode: String,
    /// `HostConfig.CgroupnsMode` (for example `private`).
    pub cgroupns_mode: String,
    /// `HostConfig.Devices`, each as `host:container:permissions`, sorted.
    pub devices: Vec<String>,
    /// `HostConfig.DeviceRequests`, each as `driver:count:ids`, sorted.
    pub device_requests: Vec<String>,
    /// Mounts.
    pub mounts: Vec<MountSummary>,
    /// The container's resource limits as Docker reports them, recorded
    /// exactly when the sandbox's spec declares
    /// [`crate::deploy::SandboxSpec::resources`]; the tracker requires them
    /// to equal the signed limits. Absent otherwise, so read-backs of
    /// sandboxes without limits re-encode byte for byte as before this
    /// field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<ResourcesReadback>,
}

/// The resource limits of a workload container, from `docker inspect`.
/// Docker reports 0 for a CPU or memory limit that is not set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourcesReadback {
    /// `HostConfig.NanoCpus` (10^-9 CPUs; 0: no CPU limit).
    pub nano_cpus: i64,
    /// `HostConfig.Memory` in bytes (0: no memory limit).
    pub memory_bytes: i64,
    /// `HostConfig.PidsLimit`, set from upstream's gateway-wide
    /// `sandbox_pids_limit` (not per sandbox); 0 when Docker reports no
    /// limit (`null`, 0 or a negative value). The tracker requires a
    /// positive value.
    pub pids_limit: i64,
    /// The limits of the container's own cgroup as the kernel reports
    /// them; the tracker requires them to agree with the three values
    /// above.
    pub cgroup: CgroupLimits,
}

/// The limits of a workload container's own cgroup (cgroup v2), read from
/// `cpu.max`, `memory.max` and `pids.max` in the cgroup that
/// `/proc/<pid>/cgroup` names for the container's first process. `-1`
/// stands for the kernel's `max` (no limit at this cgroup).
///
/// Only this cgroup is read. An ancestor cgroup can only lower what the
/// container may use, never raise it, so these values bound the
/// container's processes from above; they are not its effective budget.
/// They do not cover the supervisor or other resources the container
/// shares with the VM's services, and which kernel work and memory count
/// against them follows the kernel's cgroup accounting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CgroupLimits {
    /// `cpu.max` quota in microseconds per period (`-1`: `max`).
    pub cpu_quota: i64,
    /// `cpu.max` period in microseconds.
    pub cpu_period: i64,
    /// `memory.max` in bytes (`-1`: `max`).
    pub memory_max: i64,
    /// `pids.max` (`-1`: `max`).
    pub pids_max: i64,
}

/// The largest page size by which the kernel may round `memory.max` down
/// from the value Docker wrote.
pub const CGROUP_MEMORY_ROUNDING: i64 = 65_536;

impl CgroupLimits {
    /// The cgroup limits Docker sets for these container limits: `cpu.max`
    /// in the ratio `nano_cpus` / 10^9, `memory.max` equal to the memory
    /// limit (rounded down by less than [`CGROUP_MEMORY_ROUNDING`]), and
    /// `pids.max` equal to the PIDs limit; `max` where no limit is set.
    pub fn check(&self, nano_cpus: i64, memory_bytes: i64, pids_limit: i64) -> Result<(), String> {
        if nano_cpus > 0 {
            let ok = self.cpu_quota > 0
                && self.cpu_period > 0
                && i128::from(self.cpu_quota) * 1_000_000_000
                    == i128::from(nano_cpus) * i128::from(self.cpu_period);
            if !ok {
                return Err(format!(
                    "cgroup cpu.max {} is not NanoCpus {nano_cpus}",
                    self.describe_cpu()
                ));
            }
        } else if self.cpu_quota != -1 {
            return Err(format!(
                "cgroup cpu.max {} limits a container with no CPU limit",
                self.describe_cpu()
            ));
        }
        if memory_bytes > 0 {
            if self.memory_max <= 0
                || self.memory_max > memory_bytes
                || memory_bytes - self.memory_max >= CGROUP_MEMORY_ROUNDING
            {
                return Err(format!(
                    "cgroup memory.max {} is not the memory limit {memory_bytes}",
                    describe_max(self.memory_max)
                ));
            }
        } else if self.memory_max != -1 {
            return Err(format!(
                "cgroup memory.max {} limits a container with no memory limit",
                self.memory_max
            ));
        }
        if pids_limit > 0 {
            if self.pids_max != pids_limit {
                return Err(format!(
                    "cgroup pids.max {} is not the PIDs limit {pids_limit}",
                    describe_max(self.pids_max)
                ));
            }
        } else if self.pids_max != -1 {
            return Err(format!(
                "cgroup pids.max {} limits a container with no PIDs limit",
                self.pids_max
            ));
        }
        Ok(())
    }

    fn describe_cpu(&self) -> String {
        format!("{} {}", describe_max(self.cpu_quota), self.cpu_period)
    }

    /// `cgroup cpu.max 150000 100000, memory.max 2147483648, pids.max 2048`.
    pub fn describe(&self) -> String {
        format!(
            "cgroup cpu.max {}, memory.max {}, pids.max {}",
            self.describe_cpu(),
            describe_max(self.memory_max),
            describe_max(self.pids_max)
        )
    }
}

fn describe_max(v: i64) -> String {
    if v == -1 {
        "max".to_string()
    } else {
        v.to_string()
    }
}

impl ResourcesReadback {
    /// What must be read back for the signed limits `r`, with the PIDs
    /// limit as read (it is not part of the signed spec) and the cgroup
    /// limits Docker sets for them (a period of 100000 microseconds, its
    /// default, and the memory limit unrounded).
    pub fn expected(r: &crate::deploy::SandboxResources, pids_limit: i64) -> Self {
        let nano_cpus = r.nano_cpus();
        let memory_bytes = r.memory();
        Self {
            nano_cpus,
            memory_bytes,
            pids_limit,
            cgroup: CgroupLimits {
                cpu_quota: if nano_cpus > 0 {
                    nano_cpus / 10_000
                } else {
                    -1
                },
                cpu_period: 100_000,
                memory_max: if memory_bytes > 0 { memory_bytes } else { -1 },
                pids_max: if pids_limit > 0 { pids_limit } else { -1 },
            },
        }
    }

    /// Whether the Docker-reported limits equal the signed `r` (the cgroup
    /// is checked by [`CgroupLimits::check`]).
    pub fn docker_matches(&self, r: &crate::deploy::SandboxResources) -> bool {
        self.nano_cpus == r.nano_cpus() && self.memory_bytes == r.memory()
    }

    /// `1500 millicores (NanoCpus 1500000000)`-style text of each limit.
    pub fn describe(&self) -> String {
        let cpu = if self.nano_cpus == 0 {
            "CPU not limited".to_string()
        } else if self.nano_cpus % 1_000_000 == 0 {
            format!(
                "CPU {} millicores (NanoCpus {})",
                self.nano_cpus / 1_000_000,
                self.nano_cpus
            )
        } else {
            format!("CPU NanoCpus {}", self.nano_cpus)
        };
        let memory = match u64::try_from(self.memory_bytes) {
            Ok(b) if b > 0 => format!(
                "memory {b} bytes ({})",
                crate::deploy::format_binary_bytes(b)
            ),
            _ => "memory not limited".to_string(),
        };
        let pids = if self.pids_limit > 0 {
            format!("PIDs limit {} (gateway-wide)", self.pids_limit)
        } else {
            "no PIDs limit".to_string()
        };
        format!("{cpu}, {memory}, {pids}")
    }
}

/// The `authorization_mode` upstream's `openshell service list -o json`
/// prints for a route that removes the request's `Authorization` header
/// before forwarding (`SERVICE_AUTHORIZATION_MODE_STRIP`, and also its
/// unspecified default; `service_authorization_mode_name` in
/// `crates/openshell-cli/src/run.rs` at the pinned commit). Every route of
/// the sandbox must read back with it.
pub const AUTHORIZATION_MODE_STRIP: &str = "strip";
/// Maximum length of a recorded `authorization_mode`.
pub const MAX_AUTHORIZATION_MODE_BYTES: usize = 32;
/// Maximum length of a recorded `workspace_root`, in bytes.
pub const MAX_WORKSPACE_ROOT_BYTES: usize = 1024;

/// One service route of the sandbox as upstream reports it (`openshell
/// service list <sandbox> -o json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceReadback {
    /// Service name; `""` is the unnamed (default) route.
    pub name: String,
    /// The sandbox port the gateway forwards the route to.
    pub target_port: u16,
    /// Upstream's authorization mode word, for example
    /// [`AUTHORIZATION_MODE_STRIP`].
    pub authorization_mode: String,
}

impl ServiceReadback {
    /// The read-back an admitted route must have: its name and port, and
    /// [`AUTHORIZATION_MODE_STRIP`].
    pub fn expected(route: &ServiceSpec) -> Self {
        Self {
            name: route.name.clone(),
            target_port: route.port,
            authorization_mode: AUTHORIZATION_MODE_STRIP.to_string(),
        }
    }
}

/// True for an absolute, normalized path (`/`, or `/` followed by
/// `/`-separated components that are neither empty, `.` nor `..`) of at
/// most [`MAX_WORKSPACE_ROOT_BYTES`] bytes without control characters.
pub fn is_normalized_absolute_path(path: &str) -> bool {
    if path.len() > MAX_WORKSPACE_ROOT_BYTES || path.chars().any(char::is_control) {
        return false;
    }
    match path.strip_prefix('/') {
        None => false,
        Some("") => true,
        Some(rest) => rest
            .split('/')
            .all(|c| !c.is_empty() && c != "." && c != ".."),
    }
}

/// The service routes of one read-back: at most
/// [`MAX_SERVICES_PER_SANDBOX`], names `""` or of the sandbox-name form,
/// strictly increasing (so distinct), ports non-zero, and an
/// `authorization_mode` of 1..=[`MAX_AUTHORIZATION_MODE_BYTES`] visible
/// ASCII characters.
fn check_service_readbacks(
    sandbox: &str,
    services: &[ServiceReadback],
) -> std::result::Result<(), String> {
    if services.len() > MAX_SERVICES_PER_SANDBOX {
        return Err(format!(
            "services of {sandbox} list more than {MAX_SERVICES_PER_SANDBOX} routes"
        ));
    }
    for s in services {
        if !s.name.is_empty() && !is_sandbox_name(&s.name) {
            return Err(format!(
                "service {:?} of {sandbox} is not a service name",
                s.name
            ));
        }
        if s.target_port == 0 {
            return Err(format!(
                "service {:?} of {sandbox} has target_port 0",
                s.name
            ));
        }
        let mode = s.authorization_mode.as_bytes();
        if mode.is_empty()
            || mode.len() > MAX_AUTHORIZATION_MODE_BYTES
            || !mode.iter().all(u8::is_ascii_graphic)
        {
            return Err(format!(
                "authorization_mode of service {:?} of {sandbox} must be 1-{MAX_AUTHORIZATION_MODE_BYTES} visible ASCII characters",
                s.name
            ));
        }
    }
    if services.windows(2).any(|w| w[0].name >= w[1].name) {
        return Err(format!(
            "services of {sandbox} must be distinct and sorted by name"
        ));
    }
    Ok(())
}

/// What READBACK recorded for the sandbox, which CLOSED must repeat.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxState {
    /// Sandbox name.
    pub sandbox: String,
    /// The admission tuple.
    pub admission: AdmissionTuple,
    /// `SHA-256(canonical(effective_policy))`.
    pub effective_policy_sha256: Digest32,
    /// `SHA-256(canonical(settings))` of the sandbox-scope settings.
    pub settings_sha256: Digest32,
    /// `SHA-256(canonical(services))` of the read-back's service routes, so
    /// a route that is re-pointed or added before CLOSED changes the state.
    pub services_sha256: Digest32,
}

impl SandboxState {
    fn check(&self) -> std::result::Result<(), String> {
        if !is_sandbox_name(&self.sandbox) {
            return Err(format!("{:?} is not a sandbox name", self.sandbox));
        }
        self.admission.check(&self.sandbox)
    }
}

/// The read-back of the sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxReadback {
    /// Sandbox name (equals ADMIT's).
    pub sandbox: String,
    /// Admission tuple.
    pub admission: AdmissionTuple,
    /// Effective policy as JSON (integers only).
    pub effective_policy: Value,
    /// `SHA-256(canonical(effective_policy))`.
    pub effective_policy_sha256: Digest32,
    /// Sandbox-scope settings (`openshell settings get <name> --json`).
    pub settings: Value,
    /// Workload container projection.
    pub workload: WorkloadProjection,
    /// The workload container ID (equals `workload.container_id`).
    pub workload_container_id: String,
    /// The supervisor container ID.
    pub supervisor_container_id: String,
    /// Supervisor container image ID (`sha256:<hex>`; the verifier compares
    /// it with the manifest pin).
    pub supervisor_image_id: String,
    /// Every service route upstream reports for the sandbox (`openshell
    /// service list <sandbox> -o json`), sorted by name. The tracker
    /// requires exactly the admitted routes ([`ServiceReadback::expected`]).
    pub services: Vec<ServiceReadback>,
    /// The workspace root the supervisor runs with (its `--workdir`),
    /// absolute and normalized ([`is_normalized_absolute_path`]), when the
    /// sandbox's policy includes the working directory. The tracker
    /// requires it exactly when `include_workdir` is in effect for the
    /// policy, which its [`crate::tracker::IncludeWorkdirRule`] decides.
    /// Whether the root is a listed read-write path (X2) is a policy rule
    /// of `vopenshell-policy-check`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_root: Option<String>,
}

impl SandboxReadback {
    /// The state CLOSED must repeat.
    pub fn state(&self) -> Result<SandboxState> {
        Ok(SandboxState {
            sandbox: self.sandbox.clone(),
            admission: self.admission.clone(),
            effective_policy_sha256: self.effective_policy_sha256,
            settings_sha256: sha256(&canonical_bytes(&self.settings)?),
            services_sha256: sha256(&to_canonical_vec(&self.services)?),
        })
    }

    fn check(&self) -> std::result::Result<(), String> {
        if !is_sandbox_name(&self.sandbox) {
            return Err(format!("{:?} is not a sandbox name", self.sandbox));
        }
        check_service_readbacks(&self.sandbox, &self.services)?;
        if let Some(root) = &self.workspace_root
            && !is_normalized_absolute_path(root)
        {
            return Err(format!(
                "workspace_root of {} must be an absolute, normalized path of at most {MAX_WORKSPACE_ROOT_BYTES} bytes without control characters",
                self.sandbox
            ));
        }
        self.admission.check(&self.sandbox)?;
        let digest = canonical_bytes(&self.effective_policy)
            .map(|b| sha256(&b))
            .map_err(|e| e.to_string())?;
        if digest != self.effective_policy_sha256 {
            return Err(format!(
                "effective_policy_sha256 of {} does not match its effective policy",
                self.sandbox
            ));
        }
        if self.workload_container_id != self.workload.container_id {
            return Err(format!(
                "workload_container_id of {} differs from its workload projection",
                self.sandbox
            ));
        }
        if !is_container_id(&self.workload_container_id)
            || !is_container_id(&self.supervisor_container_id)
            || self.workload_container_id == self.supervisor_container_id
        {
            return Err(format!(
                "container IDs of {} must be two distinct full container IDs",
                self.sandbox
            ));
        }
        if parse_sha256_ref(&self.supervisor_image_id).is_err() {
            return Err(format!(
                "supervisor_image_id of {} is not sha256:<hex>",
                self.sandbox
            ));
        }
        if parse_sha256_ref(&self.workload.image_id).is_err() {
            return Err(format!(
                "workload image_id of {} is not sha256:<hex>",
                self.sandbox
            ));
        }
        Ok(())
    }
}

/// READBACK: what OpenShell accepted for the sandbox, read after
/// provisioning drained.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadbackBody {
    /// Global settings snapshot (for example that agent policy proposals
    /// are off).
    pub settings_global: Value,
    /// The read-back of the sandbox (with per-caller isolation, caller 1's).
    pub sandbox: SandboxReadback,
    /// With per-caller isolation, the read-backs of the sandboxes of
    /// callers 2..=N, in caller order. Omitted when empty (so a
    /// single-sandbox READBACK re-encodes byte for byte as before this
    /// field existed; an explicit `[]` is refused).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub more_sandboxes: Vec<SandboxReadback>,
    /// `live` at read-back time (normalized). After CLOSED, evidence-time
    /// `live` must equal it exactly.
    pub live: LiveState,
}

impl ReadbackBody {
    /// `SHA-256(canonical(settings_global))`, which CLOSED must repeat.
    pub fn settings_global_sha256(&self) -> Result<Digest32> {
        Ok(sha256(&canonical_bytes(&self.settings_global)?))
    }

    /// Every sandbox read back, in caller order: [`Self::sandbox`], then
    /// [`Self::more_sandboxes`].
    pub fn sandboxes(&self) -> impl Iterator<Item = &SandboxReadback> {
        std::iter::once(&self.sandbox).chain(&self.more_sandboxes)
    }
}

/// CLOSED: the closing step. The controller re-read the sandbox and the
/// global settings, shredded the on-disk provisioning credentials,
/// destroyed the provisioning identity it held in memory (the only
/// OpenShell admin credential) and probed that the gateway refuses admin
/// RPCs without it. Nothing but FAULT follows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClosedBody {
    /// Exactly [`CLOSED_DESTROYED`].
    pub destroyed: Vec<String>,
    /// An admin RPC without a client certificate was refused. Must be true.
    pub admin_rpc_without_cert_refused: bool,
    /// The server certificate was refused as a client certificate. Must be
    /// true.
    pub server_cert_as_client_refused: bool,
    /// The sandbox, re-read right before the identity was destroyed; must
    /// equal READBACK's state. With per-caller isolation, caller 1's.
    pub sandbox: SandboxState,
    /// With per-caller isolation, the states of the sandboxes of callers
    /// 2..=N, re-read at the same time, in caller order; each must equal
    /// its READBACK entry's. Omitted when empty (an explicit `[]` is
    /// refused).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub more_sandboxes: Vec<SandboxState>,
    /// `SHA-256(canonical(settings_global))` of the global settings re-read
    /// at the same time; must equal READBACK's.
    pub settings_global_sha256: Digest32,
}

/// FAULT: terminal failure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FaultBody {
    /// Who reported the fault.
    pub writer: Writer,
    /// Short reason, 1..=[`MAX_FAULT_REASON_BYTES`] bytes. Must not contain
    /// secrets.
    pub reason: String,
}

/// A typed event body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventBody {
    /// GENESIS.
    Genesis(GenesisBody),
    /// OWNER_KEY.
    OwnerKey(OwnerKeyBody),
    /// ENDPOINT_KEY.
    EndpointKey(EndpointKeyBody),
    /// GATEWAY_READY.
    GatewayReady(GatewayReadyBody),
    /// ADMIT.
    Admit(Box<AdmitBody>),
    /// IMAGE.
    Image(ImageBody),
    /// READBACK.
    Readback(Box<ReadbackBody>),
    /// CLOSED.
    Closed(Box<ClosedBody>),
    /// FAULT.
    Fault(FaultBody),
}

/// Parses a body of `kind` that must re-encode to exactly `body`
/// ([`crate::canonical::from_canonical_slice`]): a struct sent as an array
/// of its fields, at the top or nested, is refused.
fn parse<T: serde::de::DeserializeOwned + Serialize>(kind: EventKind, body: &Value) -> Result<T> {
    let invalid = |reason: String| ProtocolError::InvalidBody {
        kind: kind.as_str(),
        reason,
    };
    let typed: T = serde_json::from_value(body.clone()).map_err(|e| invalid(e.to_string()))?;
    ensure_typed_canonical(&typed, body).map_err(|e| invalid(e.to_string()))?;
    Ok(typed)
}

impl EventBody {
    /// The event kind of this body.
    pub fn kind(&self) -> EventKind {
        match self {
            EventBody::Genesis(_) => EventKind::Genesis,
            EventBody::OwnerKey(_) => EventKind::OwnerKey,
            EventBody::EndpointKey(_) => EventKind::EndpointKey,
            EventBody::GatewayReady(_) => EventKind::GatewayReady,
            EventBody::Admit(_) => EventKind::Admit,
            EventBody::Image(_) => EventKind::Image,
            EventBody::Readback(_) => EventKind::Readback,
            EventBody::Closed(_) => EventKind::Closed,
            EventBody::Fault(_) => EventKind::Fault,
        }
    }

    /// Converts to a JSON value (checked to be canonicalizable).
    pub fn to_value(&self) -> Result<Value> {
        let v = match self {
            EventBody::Genesis(b) => serde_json::to_value(b)?,
            EventBody::OwnerKey(b) => serde_json::to_value(b)?,
            EventBody::EndpointKey(b) => serde_json::to_value(b)?,
            EventBody::GatewayReady(b) => serde_json::to_value(b)?,
            EventBody::Admit(b) => serde_json::to_value(b)?,
            EventBody::Image(b) => serde_json::to_value(b)?,
            EventBody::Readback(b) => serde_json::to_value(b)?,
            EventBody::Closed(b) => serde_json::to_value(b)?,
            EventBody::Fault(b) => serde_json::to_value(b)?,
        };
        ensure_canonicalizable(&v)?;
        Ok(v)
    }

    /// The size of the canonical JSON of this body (what
    /// [`crate::ledger::EventKind::max_body_bytes`] and
    /// [`crate::ledger::MAX_LEDGER_BYTES`] count).
    pub fn canonical_len(&self) -> Result<usize> {
        Ok(canonical_bytes(&self.to_value()?)?.len())
    }

    /// Parses the body of `kind`. Fails on unknown fields, wrong types,
    /// floats, and on the rules each kind has on its own, which attestd
    /// enforces at append and the verifier at replay:
    /// - GENESIS `pcr8_start` is all zero;
    /// - OWNER_KEY key is a canonical, non-weak Ed25519 key;
    /// - GATEWAY_READY `ca_key_destroyed` is true, a version is recorded
    ///   and `provision_cert_not_after` is set;
    /// - ADMIT request is valid ([`DeployRequest::validate`]),
    ///   `request_sha256` matches and the signature is 64 bytes (it is
    ///   verified against OWNER_KEY by the tracker);
    /// - IMAGE `image_id` is `sha256:<hex>` and at most
    ///   [`MAX_REPO_DIGESTS`] printable repo digests are recorded;
    /// - READBACK's sandbox has a valid name, its effective policy hash
    ///   matches, its two container IDs are distinct full IDs, its image IDs
    ///   are `sha256:<hex>` and its routes and workspace root are well
    ///   formed;
    /// - CLOSED `destroyed` is exactly [`CLOSED_DESTROYED`], both probes are
    ///   true and the sandbox state is well formed;
    /// - FAULT reason is 1..=[`MAX_FAULT_REASON_BYTES`] bytes, not blank.
    pub fn from_event(kind: EventKind, body: &Value) -> Result<Self> {
        ensure_canonicalizable(body)?;
        let rule = |ok: bool, reason: &str| -> Result<()> {
            if ok {
                Ok(())
            } else {
                Err(ProtocolError::InvalidBody {
                    kind: kind.as_str(),
                    reason: reason.to_string(),
                })
            }
        };
        let checked = |r: std::result::Result<(), String>| -> Result<()> {
            r.map_err(|reason| ProtocolError::InvalidBody {
                kind: kind.as_str(),
                reason,
            })
        };
        let typed = match kind {
            EventKind::Genesis => {
                let b: GenesisBody = parse(kind, body)?;
                rule(
                    b.pcr8_start == crate::ledger::LEDGER_INITIAL,
                    "pcr8_start must be zero",
                )?;
                EventBody::Genesis(b)
            }
            EventKind::OwnerKey => {
                let b: OwnerKeyBody = parse(kind, body)?;
                parse_public_key("owner key", b.owner_pubkey_b64.as_slice()).map_err(|e| {
                    ProtocolError::InvalidBody {
                        kind: kind.as_str(),
                        reason: e.to_string(),
                    }
                })?;
                EventBody::OwnerKey(b)
            }
            EventKind::EndpointKey => EventBody::EndpointKey(parse(kind, body)?),
            EventKind::GatewayReady => {
                let b: GatewayReadyBody = parse(kind, body)?;
                rule(b.ca_key_destroyed, "ca_key_destroyed must be true")?;
                rule(
                    !b.gateway_version.is_empty() && b.gateway_version.len() <= MAX_VERSION_BYTES,
                    "gateway_version must be 1-256 bytes",
                )?;
                rule(
                    b.provision_cert_not_after > 0,
                    "provision_cert_not_after must be set",
                )?;
                EventBody::GatewayReady(b)
            }
            EventKind::Admit => {
                let b: AdmitBody = parse(kind, body)?;
                b.request.validate()?;
                rule(
                    b.request.digest()? == b.request_sha256,
                    "request_sha256 does not match the request",
                )?;
                rule(b.signature_b64.len() == 64, "signature must be 64 bytes")?;
                EventBody::Admit(Box::new(b))
            }
            EventKind::Image => {
                let b: ImageBody = parse(kind, body)?;
                rule(
                    parse_sha256_ref(&b.image_id).is_ok(),
                    "image_id must be sha256:<64 lowercase hex>",
                )?;
                rule(
                    b.repo_digests.len() <= MAX_REPO_DIGESTS
                        && b.repo_digests.iter().all(|d| is_recordable_repo_digest(d)),
                    "repo_digests must be at most 4 entries of 1-160 printable characters",
                )?;
                EventBody::Image(b)
            }
            EventKind::Readback => {
                let b: ReadbackBody = parse(kind, body)?;
                // Every entry, not only the first (per-caller READBACKs
                // carry more).
                for sb in b.sandboxes() {
                    checked(sb.check())?;
                }
                EventBody::Readback(Box::new(b))
            }
            EventKind::Closed => {
                let b: ClosedBody = parse(kind, body)?;
                rule(
                    b.destroyed == CLOSED_DESTROYED,
                    "destroyed must be exactly [\"provision-cli-home\", \"provision-client-key\", \"provision-client-key-file\"]",
                )?;
                rule(
                    b.admin_rpc_without_cert_refused && b.server_cert_as_client_refused,
                    "both barrier probes must be true",
                )?;
                for st in std::iter::once(&b.sandbox).chain(&b.more_sandboxes) {
                    checked(st.check())?;
                }
                EventBody::Closed(Box::new(b))
            }
            EventKind::Fault => {
                let b: FaultBody = parse(kind, body)?;
                rule(
                    !b.reason.trim().is_empty() && b.reason.len() <= MAX_FAULT_REASON_BYTES,
                    "reason must be 1-1024 bytes and not blank",
                )?;
                EventBody::Fault(b)
            }
        };
        Ok(typed)
    }

    /// Parses a ledger event's body.
    pub fn from_ledger_event(event: &LedgerEvent) -> Result<Self> {
        Self::from_event(event.kind, &event.body)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::deploy::tests::sample_request;
    use crate::keys::tests::public_key;
    use crate::live::{ContainerRole, LiveContainer, LiveUnits};
    use serde_json::json;

    pub(crate) fn genesis() -> GenesisBody {
        GenesisBody {
            boot_id: BootId([0x11; 16]),
            platform: Platform::Mock,
            release_id: "unmeasured".into(),
            pcr8_start: Digest32::ZERO,
            attestd_version: "0.1.0".into(),
        }
    }

    /// A container ID made of one repeated hex digit.
    pub(crate) fn cid(c: char) -> String {
        c.to_string().repeat(64)
    }

    pub(crate) fn workload(id: &str, image_id: &str) -> WorkloadProjection {
        WorkloadProjection {
            container_id: id.into(),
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
        }
    }

    pub(crate) fn admission() -> AdmissionTuple {
        AdmissionTuple {
            state: "accepted".into(),
            policy_version: 1,
            policy_hash: "abc".into(),
            config_revision: 2,
            provider_env_revision: 3,
        }
    }

    /// The read-backs of [`crate::deploy::tests::sample_sandbox`]'s routes:
    /// the default route to 8080 and `term` to 7681.
    pub(crate) fn services() -> Vec<ServiceReadback> {
        vec![
            ServiceReadback {
                name: String::new(),
                target_port: 8080,
                authorization_mode: AUTHORIZATION_MODE_STRIP.into(),
            },
            ServiceReadback {
                name: "term".into(),
                target_port: 7681,
                authorization_mode: AUTHORIZATION_MODE_STRIP.into(),
            },
        ]
    }

    /// A read-back of `sandbox` with the given containers and workload
    /// image, [`services`] and the workspace root `/sandbox`.
    pub(crate) fn sandbox_readback(
        sandbox: &str,
        workload_id: &str,
        supervisor_id: &str,
        image_id: &str,
    ) -> SandboxReadback {
        let effective_policy = json!({"version": 1});
        SandboxReadback {
            sandbox: sandbox.into(),
            admission: admission(),
            effective_policy_sha256: sha256(&canonical_bytes(&effective_policy).unwrap()),
            effective_policy,
            settings: json!({"settings": {}}),
            workload: workload(workload_id, image_id),
            workload_container_id: workload_id.into(),
            supervisor_container_id: supervisor_id.into(),
            supervisor_image_id: format!("sha256:{}", "5".repeat(64)),
            services: services(),
            workspace_root: Some("/sandbox".into()),
        }
    }

    pub(crate) fn settings_global() -> Value {
        json!({"settings": {"agent_policy_proposals_enabled": "false"}})
    }

    fn all_bodies() -> Vec<EventBody> {
        let req = sample_request();
        let image_id = format!("sha256:{}", "1".repeat(64));
        let readback = sandbox_readback("demo", &cid('a'), &cid('b'), &image_id);
        let state = readback.state().unwrap();
        vec![
            EventBody::Genesis(genesis()),
            EventBody::OwnerKey(OwnerKeyBody {
                owner_pubkey_b64: Base64Bytes(public_key(1).to_vec()),
                access: AccessMode::Restricted,
            }),
            EventBody::EndpointKey(EndpointKeyBody {
                spki_sha256: Digest32([2; 32]),
            }),
            EventBody::GatewayReady(GatewayReadyBody {
                gateway_version: "openshell-gateway 0.1.3".into(),
                gateway_toml_sha256: Digest32([3; 32]),
                ca_cert_sha256: Digest32([4; 32]),
                ca_key_destroyed: true,
                provision_cert_sha256: Digest32([6; 32]),
                provision_cert_not_after: 1_760_086_400,
            }),
            EventBody::Admit(Box::new(AdmitBody {
                request_sha256: req.digest().unwrap(),
                request: req,
                signature_b64: Base64Bytes(vec![5; 64]),
            })),
            EventBody::Image(ImageBody {
                image_id: image_id.clone(),
                repo_digests: vec![],
            }),
            EventBody::Readback(Box::new(ReadbackBody {
                settings_global: settings_global(),
                sandbox: readback,
                live: LiveState {
                    containers: vec![LiveContainer {
                        id: cid('a'),
                        name: "w".into(),
                        running: true,
                        started_at: "t".into(),
                        restart_count: 0,
                        image_id: image_id.clone(),
                        role: ContainerRole::Workload,
                        owner: "demo".into(),
                    }],
                    units: LiveUnits {
                        dockerd: "a".into(),
                        openshell_gateway: "b".into(),
                        vopenshell_guest: "c".into(),
                    },
                },
                more_sandboxes: Vec::new(),
            })),
            EventBody::Closed(Box::new(ClosedBody {
                destroyed: CLOSED_DESTROYED.iter().map(|s| s.to_string()).collect(),
                admin_rpc_without_cert_refused: true,
                server_cert_as_client_refused: true,
                sandbox: state,
                settings_global_sha256: sha256(&canonical_bytes(&settings_global()).unwrap()),
                more_sandboxes: Vec::new(),
            })),
            EventBody::Fault(FaultBody {
                writer: Writer::Controller,
                reason: "docker load failed".into(),
            }),
        ]
    }

    #[test]
    fn roundtrip_all_kinds() {
        let bodies = all_bodies();
        assert_eq!(bodies.len(), EventKind::ALL.len());
        for (b, k) in bodies.iter().zip(EventKind::ALL) {
            assert_eq!(b.kind(), k);
            let v = b.to_value().unwrap();
            let back = EventBody::from_event(b.kind(), &v).unwrap();
            assert_eq!(&back, b);
            // canonical(parse(x)) == x.
            assert_eq!(
                canonical_bytes(&back.to_value().unwrap()).unwrap(),
                canonical_bytes(&v).unwrap()
            );
            assert_eq!(
                b.canonical_len().unwrap(),
                canonical_bytes(&v).unwrap().len()
            );
            let ev = LedgerEvent::new(0, b.kind(), v).unwrap();
            assert_eq!(&EventBody::from_ledger_event(&ev).unwrap(), b);
        }
    }

    fn body_of(kind: EventKind) -> Value {
        all_bodies()
            .into_iter()
            .find(|b| b.kind() == kind)
            .unwrap()
            .to_value()
            .unwrap()
    }

    fn refused(kind: EventKind, v: &Value, want: &str) {
        let e = EventBody::from_event(kind, v).unwrap_err().to_string();
        assert!(e.contains(want), "{kind}: want {want:?} in {e:?}");
    }

    #[test]
    fn rejects_unknown_fields_and_wrong_kinds() {
        for kind in EventKind::ALL {
            let mut v = body_of(kind);
            v.as_object_mut().unwrap().insert("extra".into(), json!(1));
            assert!(EventBody::from_event(kind, &v).is_err(), "{kind}");
            // Every field is required.
            let v = body_of(kind);
            for key in v.as_object().unwrap().keys() {
                let mut w = v.clone();
                w.as_object_mut().unwrap().remove(key);
                assert!(
                    EventBody::from_event(kind, &w).is_err(),
                    "{kind} without {key}"
                );
            }
        }
        let v = serde_json::to_value(genesis()).unwrap();
        assert!(EventBody::from_event(EventKind::OwnerKey, &v).is_err());
        // Floats are refused anywhere.
        let mut v = body_of(EventKind::Readback);
        v["settings_global"] = json!({"x": 0.5});
        assert!(EventBody::from_event(EventKind::Readback, &v).is_err());
    }

    /// Bodies of earlier releases fail closed: the round, the list of
    /// images or sandboxes, the disclosure, an optional services list.
    #[test]
    fn earlier_bodies_are_refused() {
        let image = body_of(EventKind::Image);
        refused(
            EventKind::Image,
            &json!({"disclosure": "plain", "images": [{"name": "agent", "image_id": image["image_id"], "repo_digests": []}]}),
            "unknown field",
        );
        let mut v = body_of(EventKind::Readback);
        v["round"] = json!(1);
        refused(EventKind::Readback, &v, "unknown field `round`");
        let mut v = body_of(EventKind::Readback);
        let sandbox = v["sandbox"].clone();
        v.as_object_mut().unwrap().remove("sandbox");
        v["sandboxes"] = json!([sandbox]);
        v["earlier"] = json!([]);
        refused(EventKind::Readback, &v, "unknown field");
        let mut v = body_of(EventKind::Readback);
        v["sandbox"].as_object_mut().unwrap().remove("services");
        refused(EventKind::Readback, &v, "missing field `services`");
        let mut v = body_of(EventKind::Closed);
        v["sandbox"]
            .as_object_mut()
            .unwrap()
            .remove("services_sha256");
        refused(EventKind::Closed, &v, "missing field `services_sha256`");
        for flag in ["deploy_closed", "deploy_session_closed", "round"] {
            let mut v = body_of(EventKind::Closed);
            v[flag] = json!(true);
            refused(EventKind::Closed, &v, "unknown field");
        }
        for kind in ["SEALED", "FINAL", "MIDDLEWARE", "GATEWAY_RECONFIGURED"] {
            assert_eq!(EventKind::from_wire(kind), None, "{kind}");
            assert!(serde_json::from_value::<EventKind>(json!(kind)).is_err());
        }
    }

    /// `v`'s fields as an array in the order `fields` (serde's derived
    /// `Deserialize` takes a struct's fields positionally from an array).
    fn positional(v: &Value, fields: &[&str]) -> Value {
        let object = v.as_object().unwrap();
        assert_eq!(object.len(), fields.len());
        Value::Array(fields.iter().map(|f| object[*f].clone()).collect())
    }

    /// A body, or a struct inside it, sent as an array of its fields
    /// deserializes to the same value but is a second encoding of it: it is
    /// refused, also through the ledger.
    #[test]
    fn positional_arrays_are_refused() {
        const REQUEST: [&str; 7] = [
            "version",
            "boot_id",
            "access",
            "callers",
            "image",
            "providers",
            "sandbox",
        ];
        let admit = body_of(EventKind::Admit);
        // The reviewed case: the ADMIT request as an array, which keeps
        // `request_sha256` and the owner signature valid.
        let mut nested = admit.clone();
        nested["request"] = positional(&admit["request"], &REQUEST);
        let typed: AdmitBody = serde_json::from_value(nested.clone()).unwrap();
        assert_eq!(typed.request.digest().unwrap(), typed.request_sha256);
        let top = positional(&admit, &["request", "request_sha256", "signature_b64"]);
        for v in [&nested, &top] {
            serde_json::from_value::<AdmitBody>(v.clone()).unwrap();
            refused(
                EventKind::Admit,
                v,
                "not the canonical encoding of AdmitBody",
            );
            let ev = LedgerEvent::new(4, EventKind::Admit, v.clone()).unwrap();
            assert!(EventBody::from_ledger_event(&ev).is_err());
        }
        EventBody::from_event(EventKind::Admit, &admit).unwrap();

        // A whole body and a struct three levels down.
        let fault = body_of(EventKind::Fault);
        let array = positional(&fault, &["writer", "reason"]);
        serde_json::from_value::<FaultBody>(array.clone()).unwrap();
        refused(
            EventKind::Fault,
            &array,
            "not the canonical encoding of FaultBody",
        );

        let mut readback = body_of(EventKind::Readback);
        readback["live"]["containers"][0] = positional(
            &readback["live"]["containers"][0],
            &[
                "id",
                "name",
                "running",
                "started_at",
                "restart_count",
                "image_id",
                "role",
                "owner",
            ],
        );
        serde_json::from_value::<ReadbackBody>(readback.clone()).unwrap();
        refused(
            EventKind::Readback,
            &readback,
            "not the canonical encoding of ReadbackBody",
        );
    }

    #[test]
    fn simple_body_rules() {
        let mut g = genesis();
        g.pcr8_start = Digest32([1; 32]);
        refused(
            EventKind::Genesis,
            &serde_json::to_value(g).unwrap(),
            "pcr8_start",
        );
        // The earlier access modes are refused, not read as a current one
        // (an OWNER_KEY of a format-4 ledger does not replay).
        for old in ["private", "allowlist"] {
            assert!(
                EventBody::from_event(
                    EventKind::OwnerKey,
                    &json!({"owner_pubkey_b64": Base64Bytes(public_key(1).to_vec()), "access": old})
                )
                .is_err(),
                "{old}"
            );
        }
        // Owner keys: short, weak, legacy scenario field.
        refused(
            EventKind::OwnerKey,
            &json!({"owner_pubkey_b64": "AAAA", "access": "restricted"}),
            "owner key must be 32 bytes",
        );
        let mut identity = vec![0u8; 32];
        identity[0] = 1;
        refused(
            EventKind::OwnerKey,
            &json!({"owner_pubkey_b64": Base64Bytes(identity), "access": "restricted"}),
            "weak",
        );
        refused(
            EventKind::OwnerKey,
            &json!({
                "owner_pubkey_b64": Base64Bytes(crate::keys::tests::non_canonical_key().to_vec()),
                "access": "restricted"
            }),
            "not canonically encoded",
        );
        assert!(
            EventBody::from_event(
                EventKind::OwnerKey,
                &json!({"owner_pubkey_b64": Base64Bytes(public_key(1).to_vec()), "scenario": "s1"})
            )
            .is_err()
        );
        let mut v = body_of(EventKind::GatewayReady);
        v["ca_key_destroyed"] = json!(false);
        refused(EventKind::GatewayReady, &v, "ca_key_destroyed");
        let mut v = body_of(EventKind::GatewayReady);
        v["provision_cert_not_after"] = json!(0);
        refused(EventKind::GatewayReady, &v, "provision_cert_not_after");
        let mut v = body_of(EventKind::GatewayReady);
        v["gateway_version"] = json!("");
        refused(EventKind::GatewayReady, &v, "gateway_version");
        // ADMIT digest mismatch, short signature, invalid request.
        let mut v = body_of(EventKind::Admit);
        v["request_sha256"] = json!("00".repeat(32));
        refused(EventKind::Admit, &v, "request_sha256");
        let mut v = body_of(EventKind::Admit);
        v["signature_b64"] = json!(Base64Bytes(vec![0; 63]));
        refused(EventKind::Admit, &v, "64 bytes");
        let mut v = body_of(EventKind::Admit);
        v["request"]["version"] = json!(3);
        refused(EventKind::Admit, &v, "unsupported version 3");
        // FAULT reason.
        for reason in [" ".to_string(), "x".repeat(MAX_FAULT_REASON_BYTES + 1)] {
            refused(
                EventKind::Fault,
                &json!({"writer": "endpoint", "reason": reason}),
                "reason",
            );
        }
    }

    #[test]
    fn image_body_rules() {
        let image = |image_id: &str, digests: Vec<&str>| json!({"image_id": image_id, "repo_digests": digests});
        let id = format!("sha256:{}", "1".repeat(64));
        EventBody::from_event(EventKind::Image, &image(&id, vec!["r@sha256:00"])).unwrap();
        EventBody::from_event(EventKind::Image, &image(&id, vec!["r"; 4])).unwrap();
        let longest = "r".repeat(MAX_REPO_DIGEST_BYTES);
        EventBody::from_event(EventKind::Image, &image(&id, vec![&longest])).unwrap();
        for bad in [
            "sha256:00".to_string(),
            format!("commitment:{}", "2".repeat(64)),
            crate::live::UNKNOWN_IMAGE_ID.to_string(),
            format!("sha256:{}", "A".repeat(64)),
            "1".repeat(64),
        ] {
            refused(EventKind::Image, &image(&bad, vec![]), "image_id must be");
        }
        let long = "r".repeat(MAX_REPO_DIGEST_BYTES + 1);
        for digests in [vec![""], vec!["a b"], vec!["r"; 5], vec![&long]] {
            refused(EventKind::Image, &image(&id, digests), "repo_digests");
        }
    }

    #[test]
    fn readback_body_rules() {
        let check = |edit: &dyn Fn(&mut ReadbackBody), want: &str| {
            let mut b =
                match EventBody::from_event(EventKind::Readback, &body_of(EventKind::Readback))
                    .unwrap()
                {
                    EventBody::Readback(b) => *b,
                    _ => unreachable!(),
                };
            edit(&mut b);
            refused(EventKind::Readback, &serde_json::to_value(b).unwrap(), want);
        };
        check(
            &|b| b.sandbox.effective_policy = json!({"version": 2}),
            "effective_policy_sha256",
        );
        check(
            &|b| b.sandbox.workload_container_id = cid('e'),
            "differs from its workload projection",
        );
        check(
            &|b| b.sandbox.supervisor_container_id = cid('a'),
            "two distinct full container IDs",
        );
        check(
            &|b| b.sandbox.supervisor_container_id = "short".into(),
            "two distinct full container IDs",
        );
        check(
            &|b| b.sandbox.supervisor_image_id = "openshell/supervisor:vos1".into(),
            "supervisor_image_id",
        );
        for bad in [
            "vos-agent:1".to_string(),
            format!("commitment:{}", "1".repeat(64)),
        ] {
            check(
                &|b| b.sandbox.workload.image_id = bad.clone(),
                "workload image_id",
            );
        }
        check(&|b| b.sandbox.sandbox = "Demo".into(), "not a sandbox name");
        check(
            &|b| b.sandbox.admission.policy_hash = "h".repeat(129),
            "admission strings",
        );
        check(&|b| b.sandbox.admission.state.clear(), "admission strings");
    }

    #[test]
    fn readback_service_and_workspace_rules() {
        let id = format!("sha256:{}", "1".repeat(64));
        let base = || sandbox_readback("demo", &cid('a'), &cid('b'), &id);
        let body = |sb: SandboxReadback| {
            let mut v = body_of(EventKind::Readback);
            v["sandbox"] = serde_json::to_value(sb).unwrap();
            v
        };
        EventBody::from_event(EventKind::Readback, &body(base())).unwrap();
        // The empty list, no workspace root, and the longest names and
        // modes are accepted.
        let mut sb = base();
        sb.services = vec![];
        sb.workspace_root = None;
        EventBody::from_event(EventKind::Readback, &body(sb)).unwrap();
        let mut sb = base();
        sb.services[1].name = "a".repeat(19);
        sb.services[1].authorization_mode = "b".repeat(32);
        EventBody::from_event(EventKind::Readback, &body(sb)).unwrap();
        for root in ["/", "/a", "/opt/my app/x", "/data/é"] {
            let mut sb = base();
            sb.workspace_root = Some(root.into());
            EventBody::from_event(EventKind::Readback, &body(sb)).unwrap();
        }

        let check = |edit: &dyn Fn(&mut SandboxReadback), want: &str| {
            let mut sb = base();
            edit(&mut sb);
            refused(EventKind::Readback, &body(sb), want);
        };
        for bad in ["Term", "a--b", "-a", "a".repeat(20).as_str(), "a b"] {
            check(
                &|sb| sb.services[1].name = bad.into(),
                "is not a service name",
            );
        }
        check(&|sb| sb.services[0].target_port = 0, "has target_port 0");
        for bad in ["", "str ip", "stríp", "\t", &"s".repeat(33)] {
            check(
                &|sb| sb.services[0].authorization_mode = bad.into(),
                "must be 1-32 visible ASCII characters",
            );
        }
        check(&|sb| sb.services.reverse(), "distinct and sorted by name");
        check(
            &|sb| {
                let first = sb.services[0].clone();
                sb.services.insert(0, first);
            },
            "distinct and sorted by name",
        );
        check(
            &|sb| {
                sb.services = (0..9)
                    .map(|i| ServiceReadback {
                        name: format!("s{i}"),
                        target_port: 1,
                        authorization_mode: "strip".into(),
                    })
                    .collect()
            },
            "more than 8 routes",
        );
        for bad in [
            "",
            "sandbox",
            "/sandbox/",
            "//sandbox",
            "/a//b",
            "/a/./b",
            "/a/.",
            "/a/../b",
            "/..",
            "/a\0b",
            "/a\nb",
            "/a\u{7f}",
        ] {
            check(
                &|sb| sb.workspace_root = Some(bad.into()),
                "workspace_root of demo must be an absolute, normalized path",
            );
        }
        let long = format!("/{}", "a".repeat(MAX_WORKSPACE_ROOT_BYTES));
        check(
            &|sb| sb.workspace_root = Some(long.clone()),
            "workspace_root of demo",
        );
        assert!(is_normalized_absolute_path(
            &long[..MAX_WORKSPACE_ROOT_BYTES]
        ));
        // An explicit null is refused (it does not re-encode).
        let mut v = body(base());
        v["sandbox"]["workspace_root"] = Value::Null;
        refused(EventKind::Readback, &v, "");
    }

    #[test]
    fn state_hashes_the_services() {
        let id = format!("sha256:{}", "1".repeat(64));
        let mut sb = sandbox_readback("demo", &cid('a'), &cid('b'), &id);
        let state = sb.state().unwrap();
        assert_eq!(
            state.services_sha256,
            sha256(&to_canonical_vec(&services()).unwrap())
        );
        assert_eq!(
            state.settings_sha256,
            sha256(&canonical_bytes(&sb.settings).unwrap())
        );
        // The workspace root is not part of the state; the routes are.
        sb.workspace_root = None;
        assert_eq!(sb.state().unwrap(), state);
        sb.services[1].target_port = 7682;
        assert_ne!(sb.state().unwrap(), state);
        sb.services = vec![];
        assert_eq!(sb.state().unwrap().services_sha256, sha256(b"[]"));
        let rb = match all_bodies().remove(6) {
            EventBody::Readback(b) => b,
            _ => unreachable!(),
        };
        assert_eq!(
            rb.settings_global_sha256().unwrap(),
            sha256(br#"{"settings":{"agent_policy_proposals_enabled":"false"}}"#)
        );
    }

    #[test]
    fn expected_service_readback() {
        let route = ServiceSpec {
            name: "term".into(),
            port: 7681,
            websocket: true,
            max_request_bytes: 1,
            max_sessions: 1,
        };
        assert_eq!(ServiceReadback::expected(&route), services()[1]);
        assert_eq!(
            crate::canonical::to_canonical_string(&services()).unwrap(),
            r#"[{"authorization_mode":"strip","name":"","target_port":8080},{"authorization_mode":"strip","name":"term","target_port":7681}]"#
        );
    }

    #[test]
    fn closed_body_rules() {
        for flag in [
            "admin_rpc_without_cert_refused",
            "server_cert_as_client_refused",
        ] {
            let mut v = body_of(EventKind::Closed);
            v[flag] = json!(false);
            refused(EventKind::Closed, &v, "both barrier probes must be true");
        }
        for destroyed in [
            json!([]),
            json!(["provision-cli-home", "provision-client-key-file"]),
            json!(["provision-client-key"]),
            json!([
                "provision-client-key",
                "provision-cli-home",
                "provision-client-key-file"
            ]),
            json!([
                "provision-cli-home",
                "provision-client-key",
                "provision-client-key-file",
                "x"
            ]),
            json!([
                "provision-cli-home",
                "provision-client-key",
                "provision-client-key",
                "provision-client-key-file"
            ]),
        ] {
            let mut v = body_of(EventKind::Closed);
            v["destroyed"] = destroyed;
            refused(EventKind::Closed, &v, "destroyed must be exactly");
        }
        let mut v = body_of(EventKind::Closed);
        v["sandbox"]["sandbox"] = json!("Demo");
        refused(EventKind::Closed, &v, "not a sandbox name");
        let mut v = body_of(EventKind::Closed);
        v["sandbox"]["admission"]["state"] = json!("");
        refused(EventKind::Closed, &v, "admission strings");
        let mut v = body_of(EventKind::Closed);
        v["sandbox"]["services_sha256"] = Value::Null;
        refused(EventKind::Closed, &v, "");
        // The destroyed names are distinct and sorted.
        assert!(CLOSED_DESTROYED.windows(2).all(|w| w[0] < w[1]));
    }

    /// The largest bodies each kind can have, given what the other rules
    /// allow, fit the kind's cap.
    #[test]
    fn largest_bodies_fit_their_caps() {
        use crate::deploy::{MAX_COMMAND_ARG_BYTES, MAX_COMMAND_ARGS, MAX_REQUEST_CANONICAL_BYTES};
        // CLOSED: admission strings of control characters escape to six
        // bytes each.
        let mut closed = match all_bodies().remove(7) {
            EventBody::Closed(b) => *b,
            _ => unreachable!(),
        };
        closed.sandbox.sandbox = "s".repeat(19);
        closed.sandbox.admission.state = "\u{1}".repeat(MAX_ADMISSION_STRING_BYTES);
        closed.sandbox.admission.policy_hash = "\u{1}".repeat(MAX_ADMISSION_STRING_BYTES);
        for n in [
            &mut closed.sandbox.admission.policy_version,
            &mut closed.sandbox.admission.config_revision,
            &mut closed.sandbox.admission.provider_env_revision,
        ] {
            *n = u64::MAX;
        }
        let closed = EventBody::Closed(Box::new(closed));
        EventKind::Closed
            .check_body_len(closed.canonical_len().unwrap())
            .unwrap();
        EventBody::from_event(EventKind::Closed, &closed.to_value().unwrap()).unwrap();
        // IMAGE: four repo digests of quotes, each escaped to two bytes.
        let image = EventBody::Image(ImageBody {
            image_id: format!("sha256:{}", "1".repeat(64)),
            repo_digests: vec!["\"".repeat(MAX_REPO_DIGEST_BYTES); MAX_REPO_DIGESTS],
        });
        EventBody::from_event(EventKind::Image, &image.to_value().unwrap()).unwrap();
        EventKind::Image
            .check_body_len(image.canonical_len().unwrap())
            .unwrap();
        // ADMIT: a valid request of the largest canonical size.
        let mut req = sample_request();
        req.sandbox.command = vec!["a".repeat(MAX_COMMAND_ARG_BYTES); MAX_COMMAND_ARGS];
        req.sandbox.policy_yaml = "version: 1\n#\n".into();
        let size = req.canonical_bytes().unwrap().len();
        req.sandbox.policy_yaml = format!(
            "version: 1\n#{}\n",
            "x".repeat(MAX_REQUEST_CANONICAL_BYTES - size)
        );
        req.validate().unwrap();
        assert_eq!(
            req.canonical_bytes().unwrap().len(),
            MAX_REQUEST_CANONICAL_BYTES
        );
        let admit = EventBody::Admit(Box::new(AdmitBody {
            request_sha256: req.digest().unwrap(),
            request: req,
            signature_b64: Base64Bytes(vec![0xff; 64]),
        }));
        EventBody::from_event(EventKind::Admit, &admit.to_value().unwrap()).unwrap();
        EventKind::Admit
            .check_body_len(admit.canonical_len().unwrap())
            .unwrap();
    }
}
