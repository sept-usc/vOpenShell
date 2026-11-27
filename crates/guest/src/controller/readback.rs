// SPDX-License-Identifier: Apache-2.0

//! The parts of READBACK, read after provisioning has drained: the
//! sandbox's admission tuple and effective policy from `openshell sandbox
//! get -o json` (upstream `sandbox_detail_to_json`), cross-checked against
//! `openshell policy get -o json --full`, the sandbox-scope settings
//! (`openshell settings get <name> --json`; agent policy proposals must be
//! the global `false`), the workload projection, the workload and
//! supervisor container IDs and the supervisor image ID from `docker
//! inspect`, its service routes (`openshell service list <name> -o json`,
//! [`service_readbacks`]) and, when its policy includes the working
//! directory, the workspace root its supervisor runs with
//! ([`supervisor_workdir`]); at body level the global settings (proposals
//! off, approval mode `manual`) and the `live` snapshot. The close step
//! re-reads the sandbox's state ([`sandbox_state`]) and the global
//! settings, which CLOSED records.

use anyhow::{Context as _, anyhow, bail};
use serde_json::Value;
use vopenshell_protocol::canonical::{canonical_bytes, to_canonical_vec};
use vopenshell_protocol::events::{MAX_WORKSPACE_ROOT_BYTES, is_normalized_absolute_path};
use vopenshell_protocol::{
    AdmissionTuple, CgroupLimits, MountSummary, ResourcesReadback, SandboxReadback, SandboxState,
    ServiceReadback, WorkloadProjection, sha256,
};

use crate::docker::{json_bool, json_str};

/// Setting that must be `false` (global scope).
pub const PROPOSALS_KEY: &str = "agent_policy_proposals_enabled";
/// Setting pinned to `manual` (global scope).
pub const APPROVAL_MODE_KEY: &str = "proposal_approval_mode";

/// The sandbox phase (`Ready`, `Provisioning`, `Error`, ...).
pub fn sandbox_phase(sandbox_get: &Value) -> anyhow::Result<&str> {
    json_str(sandbox_get, &["phase"])
}

fn u64_field(v: &Value, key: &str) -> anyhow::Result<u64> {
    v.get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| anyhow!("configuration_admission.{key} is missing or not an integer"))
}

/// The admission tuple, or `None` while the supervisor has not reported.
pub fn admission(sandbox_get: &Value) -> anyhow::Result<Option<AdmissionTuple>> {
    let a = match sandbox_get.get("configuration_admission") {
        None | Some(Value::Null) => return Ok(None),
        Some(a) => a,
    };
    Ok(Some(AdmissionTuple {
        state: json_str(a, &["state"])?.to_string(),
        policy_version: u64_field(a, "policy_version")?,
        policy_hash: json_str(a, &["policy_hash"])?.to_string(),
        config_revision: u64_field(a, "config_revision")?,
        provider_env_revision: u64_field(a, "provider_env_revision")?,
    }))
}

/// The admission error message, if any.
pub fn admission_error(sandbox_get: &Value) -> Option<String> {
    sandbox_get
        .get("configuration_admission")?
        .get("error")?
        .as_str()
        .filter(|s| !s.is_empty())
        .map(|s| crate::redact::truncate(s, 300))
}

/// Checks that `policy get --full` (no `--rev`) agrees with the admission
/// tuple: status `effective`, policy source `sandbox`, the admitted config
/// revision, and the same version and hash. Every field must be present
/// with its type; a missing field fails (an upstream format change must not
/// silently skip the cross-check).
pub fn check_policy_status(policy_get: &Value, adm: &AdmissionTuple) -> anyhow::Result<()> {
    // Without `--rev`, upstream reports the effective policy
    // (GetSandboxConfig) with status `effective`, its source and the
    // current config revision (`sandbox_policy_get`, pinned commit).
    let status = json_str(policy_get, &["status"])?;
    if status != "effective" {
        bail!("policy status is {status}, not effective");
    }
    let source = json_str(policy_get, &["policy_source"])?;
    if source != "sandbox" {
        bail!("the effective policy is not the sandbox policy (source {source})");
    }
    let rev = policy_get
        .get("config_revision")
        .and_then(Value::as_u64)
        .ok_or_else(|| anyhow!("policy get has no integer config_revision"))?;
    if rev != adm.config_revision {
        bail!(
            "config revision {rev} differs from the admitted revision {}",
            adm.config_revision
        );
    }
    let hash = json_str(policy_get, &["hash"])?;
    if hash != adm.policy_hash {
        bail!("policy get hash differs from the admitted policy hash");
    }
    let version = policy_get
        .get("version")
        .and_then(Value::as_u64)
        .ok_or_else(|| anyhow!("policy get has no version"))?;
    if version != adm.policy_version {
        bail!(
            "policy get version {version} differs from admitted version {}",
            adm.policy_version
        );
    }
    Ok(())
}

/// Checks the global settings the controller pins at boot: agent policy
/// proposals `false` and approval mode `manual`. Upstream resolves the
/// approval mode from the gateway (global) scope before the sandbox scope,
/// so the global `manual` is the effective mode of every sandbox.
pub fn check_global_settings(global: &Value) -> anyhow::Result<()> {
    let get = |k: &str| {
        global
            .get("settings")
            .and_then(|s| s.get(k))
            .and_then(Value::as_str)
    };
    if get(PROPOSALS_KEY) != Some("false") {
        bail!("{PROPOSALS_KEY} is not false at global scope");
    }
    if get(APPROVAL_MODE_KEY) != Some("manual") {
        bail!("{APPROVAL_MODE_KEY} is not manual at global scope");
    }
    Ok(())
}

/// Checks that agent policy proposals are off: the global settings
/// ([`check_global_settings`]), and the sandbox's effective proposals
/// value is the global `false`.
pub fn check_settings(global: &Value, sandbox: &Value) -> anyhow::Result<()> {
    check_global_settings(global)?;
    let s = sandbox
        .get("settings")
        .and_then(|s| s.get(PROPOSALS_KEY))
        .ok_or_else(|| anyhow!("sandbox settings lack {PROPOSALS_KEY}"))?;
    if s.get("value").and_then(Value::as_str) != Some("false")
        || s.get("scope").and_then(Value::as_str) != Some("global")
    {
        bail!("{PROPOSALS_KEY} is not the global false for the sandbox");
    }
    Ok(())
}

/// Fails if `inspect` (`docker inspect` of a container or an image) has a
/// health check Docker runs: a `Config.Healthcheck.Test` whose first
/// element is not `NONE`. Docker runs it inside the container as the
/// container's user, beside the workload and outside the sandbox's
/// Landlock and seccomp confinement. `load_image` refuses an image that
/// declares one before any container exists; this also checks what Docker
/// created.
pub fn check_no_health_check(inspect: &Value) -> anyhow::Result<()> {
    match string_list(inspect, &["Config", "Healthcheck", "Test"])?.first() {
        Some(t) if t != "NONE" => bail!("it has a health check (Config.Healthcheck {t})"),
        _ => Ok(()),
    }
}

/// A list of strings at `path` (missing or `null`: empty).
pub(crate) fn string_list(v: &Value, path: &[&str]) -> anyhow::Result<Vec<String>> {
    let mut cur = v;
    for p in path {
        match cur.get(*p) {
            Some(x) => cur = x,
            None => return Ok(Vec::new()),
        }
    }
    match cur {
        Value::Null => Ok(Vec::new()),
        Value::Array(a) => a
            .iter()
            .map(|x| {
                x.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| anyhow!("{} has a non-string entry", path.join(".")))
            })
            .collect(),
        _ => bail!("{} is not a list", path.join(".")),
    }
}

/// A string at `path` (missing or `null`: empty).
pub(crate) fn opt_str(v: &Value, path: &[&str]) -> anyhow::Result<String> {
    let mut cur = v;
    for p in path {
        match cur.get(*p) {
            Some(x) => cur = x,
            None => return Ok(String::new()),
        }
    }
    match cur {
        Value::Null => Ok(String::new()),
        Value::String(s) => Ok(s.clone()),
        _ => bail!("{} is not a string", path.join(".")),
    }
}

fn list_of_objects<'a>(v: &'a Value, path: &[&str]) -> anyhow::Result<&'a [Value]> {
    let mut cur = v;
    for p in path {
        match cur.get(*p) {
            Some(x) => cur = x,
            None => return Ok(&[]),
        }
    }
    match cur {
        Value::Null => Ok(&[]),
        Value::Array(a) => Ok(a),
        _ => bail!("{} is not a list", path.join(".")),
    }
}

/// `HostConfig.Devices` as `host:container:permissions`.
pub(crate) fn devices(inspect: &Value) -> anyhow::Result<Vec<String>> {
    let mut out = list_of_objects(inspect, &["HostConfig", "Devices"])?
        .iter()
        .map(|d| {
            Ok(format!(
                "{}:{}:{}",
                opt_str(d, &["PathOnHost"])?,
                opt_str(d, &["PathInContainer"])?,
                opt_str(d, &["CgroupPermissions"])?
            ))
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    out.sort();
    Ok(out)
}

/// `HostConfig.DeviceRequests` as `driver:count:ids`.
pub(crate) fn device_requests(inspect: &Value) -> anyhow::Result<Vec<String>> {
    let mut out = list_of_objects(inspect, &["HostConfig", "DeviceRequests"])?
        .iter()
        .map(|d| {
            let count = d.get("Count").and_then(Value::as_i64).unwrap_or(0);
            let ids = string_list(d, &["DeviceIDs"])?.join(",");
            Ok(format!("{}:{count}:{ids}", opt_str(d, &["Driver"])?))
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    out.sort();
    Ok(out)
}

/// `Mounts` of a `docker inspect` object, summarized and sorted.
pub(crate) fn mounts(inspect: &Value) -> anyhow::Result<Vec<MountSummary>> {
    let mut mounts = Vec::new();
    for m in list_of_objects(inspect, &["Mounts"])? {
        let kind = json_str(m, &["Type"])?.to_string();
        let source = if kind == "bind" {
            Some(json_str(m, &["Source"])?.to_string())
        } else {
            None
        };
        // A volume's name, so that READBACK shows whether two sandboxes
        // share one.
        let volume = if kind == "volume" {
            Some(json_str(m, &["Name"])?.to_string())
        } else {
            None
        };
        mounts.push(MountSummary {
            kind,
            destination: json_str(m, &["Destination"])?.to_string(),
            read_only: !json_bool(m, &["RW"])?,
            source,
            volume,
        });
    }
    mounts.sort_by(|a, b| a.destination.cmp(&b.destination).then(a.kind.cmp(&b.kind)));
    Ok(mounts)
}

/// An integer at `path` (missing or `null`: 0).
fn opt_i64(v: &Value, path: &[&str]) -> anyhow::Result<i64> {
    let mut cur = v;
    for p in path {
        match cur.get(*p) {
            Some(x) => cur = x,
            None => return Ok(0),
        }
    }
    match cur {
        Value::Null => Ok(0),
        Value::Number(n) => n
            .as_i64()
            .ok_or_else(|| anyhow!("{} is not a 64-bit integer", path.join("."))),
        _ => bail!("{} is not a number", path.join(".")),
    }
}

/// The container's resource limits from a `docker inspect` object:
/// `HostConfig.NanoCpus`, `HostConfig.Memory` and `HostConfig.PidsLimit`,
/// each 0 when missing or `null`; a PIDs limit of 0 or below (Docker's
/// "unlimited") reads as 0. `cgroup` is what the kernel reports for the
/// container's own cgroup ([`workload_cgroup_limits`]).
pub fn project_resources(
    inspect: &Value,
    cgroup: CgroupLimits,
) -> anyhow::Result<ResourcesReadback> {
    Ok(ResourcesReadback {
        nano_cpus: opt_i64(inspect, &["HostConfig", "NanoCpus"])?,
        memory_bytes: opt_i64(inspect, &["HostConfig", "Memory"])?,
        pids_limit: opt_i64(inspect, &["HostConfig", "PidsLimit"])?.max(0),
        cgroup,
    })
}

/// Where the controller reads a process's cgroup and the cgroup's limits:
/// `/proc` and `/sys/fs/cgroup` (cgroup v2) on the appliance and the e2e
/// host; tests point both at files they write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CgroupFs {
    /// The procfs mount (`/proc`).
    pub proc_root: std::path::PathBuf,
    /// The cgroup v2 mount (`/sys/fs/cgroup`).
    pub cgroup_root: std::path::PathBuf,
}

impl Default for CgroupFs {
    fn default() -> Self {
        Self {
            proc_root: "/proc".into(),
            cgroup_root: "/sys/fs/cgroup".into(),
        }
    }
}

/// The cgroup v2 path in `/proc/<pid>/cgroup` (the `0::<path>` line):
/// absolute, with no `.` or `..` component. A process in a cgroup v1
/// hierarchy, or with no unified line, is refused.
pub fn cgroup_path(proc_cgroup: &str) -> anyhow::Result<String> {
    let mut found = None;
    for line in proc_cgroup.lines() {
        if let Some(p) = line.strip_prefix("0::") {
            if found.is_some() {
                bail!("more than one cgroup v2 line");
            }
            found = Some(p);
        } else if !line.is_empty() {
            bail!("a cgroup v1 hierarchy ({line:?}); the appliance uses cgroup v2 only");
        }
    }
    let p = found.ok_or_else(|| anyhow!("no cgroup v2 line"))?;
    if !p.starts_with('/') || p.split('/').any(|c| c == "." || c == "..") || p.contains('\0') {
        bail!("cgroup path {p:?} is not a normalized absolute path");
    }
    Ok(p.to_string())
}

/// One of `memory.max` or `pids.max`: a non-negative integer, or `max`
/// (`-1`).
fn parse_cgroup_max(what: &str, text: &str) -> anyhow::Result<i64> {
    let t = text.trim_end_matches('\n');
    if t == "max" {
        return Ok(-1);
    }
    let v: i64 = t
        .parse()
        .map_err(|_| anyhow!("{what} {t:?} is neither an integer nor max"))?;
    if v < 0 {
        bail!("{what} {t:?} is negative");
    }
    Ok(v)
}

/// The limits in a cgroup's `cpu.max` (`<quota|max> <period>`),
/// `memory.max` and `pids.max` files.
pub fn parse_cgroup_limits(
    cpu_max: &str,
    memory_max: &str,
    pids_max: &str,
) -> anyhow::Result<CgroupLimits> {
    let cpu = cpu_max.trim_end_matches('\n');
    let (quota, period) = cpu
        .split_once(' ')
        .ok_or_else(|| anyhow!("cpu.max {cpu:?} is not \"<quota> <period>\""))?;
    let cpu_quota = parse_cgroup_max("cpu.max quota", quota)?;
    let cpu_period: i64 = period
        .parse()
        .map_err(|_| anyhow!("cpu.max period {period:?} is not an integer"))?;
    if cpu_period <= 0 {
        bail!("cpu.max period {period:?} is not positive");
    }
    Ok(CgroupLimits {
        cpu_quota,
        cpu_period,
        memory_max: parse_cgroup_max("memory.max", memory_max)?,
        pids_max: parse_cgroup_max("pids.max", pids_max)?,
    })
}

/// The limits of the workload container's own cgroup: the cgroup that
/// `/proc/<pid>/cgroup` names for its first process (`State.Pid` in the
/// `docker inspect` object), read under the cgroup mount of `fs`. Only
/// this cgroup is read ([`CgroupLimits`] says what that does and does not
/// bound).
pub fn workload_cgroup_limits(inspect: &Value, fs: &CgroupFs) -> anyhow::Result<CgroupLimits> {
    let pid = opt_i64(inspect, &["State", "Pid"])?;
    if pid <= 0 {
        bail!("the workload container has no running first process (State.Pid {pid})");
    }
    let read = |path: std::path::PathBuf| {
        std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))
    };
    let rel = cgroup_path(&read(fs.proc_root.join(pid.to_string()).join("cgroup"))?)
        .context("the workload container's cgroup")?;
    let dir = fs.cgroup_root.join(rel.trim_start_matches('/'));
    parse_cgroup_limits(
        &read(dir.join("cpu.max"))?,
        &read(dir.join("memory.max"))?,
        &read(dir.join("pids.max"))?,
    )
    .with_context(|| format!("the limits of cgroup {rel}"))
}

/// Projects a `docker inspect` object into [`WorkloadProjection`].
/// `image_id` is IMAGE's image ID; the caller checks that the container
/// runs the loaded image. Namespace modes, devices, the
/// full `SecurityOpt` list and bind mount sources are recorded so verifiers
/// can appraise confinement. With `cgroup` (given exactly when the
/// sandbox's spec declares resource limits: its cgroup's limits) the
/// container's limits are recorded too ([`project_resources`]); the ledger
/// tracker compares them with the signed ones.
pub fn project_workload(
    inspect: &Value,
    image_id: &str,
    cgroup: Option<CgroupLimits>,
) -> anyhow::Result<WorkloadProjection> {
    let mut security_opt = string_list(inspect, &["HostConfig", "SecurityOpt"])?;
    security_opt.sort();
    let no_new_privileges = security_opt.iter().any(|o| {
        matches!(
            o.as_str(),
            "no-new-privileges" | "no-new-privileges:true" | "no-new-privileges=true"
        )
    });
    let mut cap_drop = string_list(inspect, &["HostConfig", "CapDrop"])?;
    cap_drop.sort();
    let mut cap_add = string_list(inspect, &["HostConfig", "CapAdd"])?;
    cap_add.sort();
    Ok(WorkloadProjection {
        container_id: json_str(inspect, &["Id"])?.to_string(),
        image_id: image_id.to_string(),
        network_mode: json_str(inspect, &["HostConfig", "NetworkMode"])?.to_string(),
        cap_drop,
        cap_add,
        privileged: json_bool(inspect, &["HostConfig", "Privileged"])?,
        readonly_rootfs: json_bool(inspect, &["HostConfig", "ReadonlyRootfs"])?,
        no_new_privileges,
        security_opt,
        pid_mode: opt_str(inspect, &["HostConfig", "PidMode"])?,
        ipc_mode: opt_str(inspect, &["HostConfig", "IpcMode"])?,
        uts_mode: opt_str(inspect, &["HostConfig", "UTSMode"])?,
        userns_mode: opt_str(inspect, &["HostConfig", "UsernsMode"])?,
        cgroupns_mode: opt_str(inspect, &["HostConfig", "CgroupnsMode"])?,
        devices: devices(inspect)?,
        device_requests: device_requests(inspect)?,
        mounts: mounts(inspect)?,
        resources: match cgroup {
            Some(c) => Some(project_resources(inspect, c)?),
            None => None,
        },
    })
}

/// The accepted admission tuple and the effective policy of `sandbox`
/// from its `sandbox get` output.
pub fn accepted_policy(
    sandbox: &str,
    sandbox_get: &Value,
) -> anyhow::Result<(AdmissionTuple, Value)> {
    let adm = admission(sandbox_get)?.ok_or_else(|| anyhow!("no configuration admission yet"))?;
    if adm.state != "accepted" {
        bail!("configuration admission state is {}", adm.state);
    }
    if json_str(sandbox_get, &["name"])? != sandbox {
        bail!("sandbox get returned another sandbox");
    }
    let policy = sandbox_get
        .get("policy")
        .filter(|p| p.is_object())
        .cloned()
        .ok_or_else(|| anyhow!("sandbox get has no effective policy"))?;
    vopenshell_protocol::canonical::ensure_canonicalizable(&policy)
        .context("effective policy is not canonicalizable")?;
    Ok((adm, policy))
}

/// The service routes of `sandbox` from `openshell service list <sandbox>
/// -o json` (upstream's paginated envelope: `services` and an empty
/// `next_page_token`; each route's `sandbox`, `service`, `target_port` and
/// `authorization_mode`), sorted by name, as READBACK records them. A
/// second page, a route of another sandbox, a route named twice or a field
/// of the wrong type fails.
pub fn service_readbacks(sandbox: &str, list: &Value) -> anyhow::Result<Vec<ServiceReadback>> {
    let token = json_str(list, &["next_page_token"])?;
    if !token.is_empty() {
        bail!("service list of {sandbox} has a next page");
    }
    let items = list
        .get("services")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("service list of {sandbox} has no services list"))?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        if json_str(item, &["sandbox"])? != sandbox {
            bail!("service list of {sandbox} lists a route of another sandbox");
        }
        let name = json_str(item, &["service"])?.to_string();
        let target_port = item
            .get("target_port")
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .filter(|p| *p != 0)
            .ok_or_else(|| {
                anyhow!("service {name:?} of {sandbox} has no target_port in 1-65535")
            })?;
        out.push(ServiceReadback {
            name,
            target_port,
            authorization_mode: json_str(item, &["authorization_mode"])?.to_string(),
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    if out.windows(2).any(|w| w[0].name == w[1].name) {
        bail!("service list of {sandbox} names a route twice");
    }
    Ok(out)
}

/// The supervisor's long options that take no value: the `bool` fields of
/// its `Args` (`crates/openshell-supervisor/src/main.rs` at the pinned
/// commit) and clap's `--help` and `--version`. Every other long option
/// takes one.
const SUPERVISOR_SWITCHES: [&str; 5] = [
    "--interactive",
    "--upstream-proxy-auth-allow-insecure",
    "--upstream-proxy-connect-by-hostname",
    "--help",
    "--version",
];

/// The workspace root the supervisor container (`docker inspect`) runs
/// with: upstream's Docker driver passes it in the container's command as
/// the two elements `--workdir <root>`, among long options only. The
/// arguments are read as the supervisor's parser (clap) reads them: a long
/// option takes the next argument as its value unless it is one of
/// `SUPERVISOR_SWITCHES` or has `=`. Exactly one `--workdir` followed by
/// an absolute, normalized root of at most [`MAX_WORKSPACE_ROOT_BYTES`]
/// bytes; any other form the supervisor's parser also reads as the working
/// directory (`--workdir=<root>`, `-w`, a cluster of short flags with `w`),
/// a short option, a value that starts with `-` (clap reads it as an
/// option), `--` or a positional argument (it and everything after it are
/// the supervisor's command, `trailing_var_arg`) fails, so the root read
/// here is the one the supervisor uses.
pub fn supervisor_workdir(inspect: &Value) -> anyhow::Result<String> {
    let args = string_list(inspect, &["Args"])?;
    let mut found = None;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--workdir" {
            let root = args
                .get(i + 1)
                .ok_or_else(|| anyhow!("the supervisor's --workdir has no value"))?;
            if found.replace(root.clone()).is_some() {
                bail!("the supervisor has more than one --workdir");
            }
            i += 2;
            continue;
        }
        if a == "--" || !a.starts_with('-') {
            bail!(
                "the supervisor's arguments start a command (`--` or a positional argument), a form not read here"
            );
        }
        if a.starts_with("--workdir=") || !a.starts_with("--") {
            bail!(
                "the supervisor's arguments have a short option or --workdir=, a form not read here"
            );
        }
        if a.contains('=') || SUPERVISOR_SWITCHES.contains(&a) {
            i += 1;
            continue;
        }
        match args.get(i + 1) {
            Some(value) if !value.starts_with('-') => i += 2,
            _ => bail!("a supervisor option has no value, a form not read here"),
        }
    }
    let root = found.ok_or_else(|| anyhow!("the supervisor has no --workdir"))?;
    if root.len() > MAX_WORKSPACE_ROOT_BYTES || !is_normalized_absolute_path(&root) {
        bail!(
            "the supervisor's --workdir is not an absolute, normalized path of at most {MAX_WORKSPACE_ROOT_BYTES} bytes"
        );
    }
    Ok(root)
}

/// The state CLOSED records for `sandbox` (and READBACK implies): its
/// accepted admission tuple, the hash of its effective policy, the hash of
/// its sandbox-scope settings and the hash of its service routes
/// ([`service_readbacks`]).
pub fn sandbox_state(
    sandbox: &str,
    sandbox_get: &Value,
    settings: &Value,
    services: &[ServiceReadback],
) -> anyhow::Result<SandboxState> {
    let (admission, policy) = accepted_policy(sandbox, sandbox_get)?;
    Ok(SandboxState {
        sandbox: sandbox.to_string(),
        admission,
        effective_policy_sha256: sha256(&canonical_bytes(&policy)?),
        settings_sha256: sha256(
            &canonical_bytes(settings).context("sandbox settings are not canonicalizable")?,
        ),
        services_sha256: sha256(&to_canonical_vec(services)?),
    })
}

/// The routes and workspace root READBACK records of the sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxRoutes {
    /// Its service routes ([`service_readbacks`]).
    pub services: Vec<ServiceReadback>,
    /// Its supervisor's workspace root ([`supervisor_workdir`]), when its
    /// policy includes the working directory.
    pub workspace_root: Option<String>,
}

/// The containers of one sandbox, as READBACK records them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxContainers {
    /// The workload projection.
    pub workload: WorkloadProjection,
    /// The supervisor container ID.
    pub supervisor_container_id: String,
    /// The supervisor container's image ID (`sha256:<hex>`).
    pub supervisor_image_id: String,
}

/// Assembles the read-back of the sandbox.
pub fn build_sandbox_readback(
    sandbox: &str,
    sandbox_get: &Value,
    settings: Value,
    containers: SandboxContainers,
    routes: SandboxRoutes,
) -> anyhow::Result<SandboxReadback> {
    let (admission, policy) = accepted_policy(sandbox, sandbox_get)?;
    vopenshell_protocol::canonical::ensure_canonicalizable(&settings)
        .context("sandbox settings are not canonicalizable")?;
    Ok(SandboxReadback {
        sandbox: sandbox.to_string(),
        admission,
        effective_policy_sha256: sha256(&canonical_bytes(&policy)?),
        effective_policy: policy,
        settings,
        workload_container_id: containers.workload.container_id.clone(),
        workload: containers.workload,
        supervisor_container_id: containers.supervisor_container_id,
        supervisor_image_id: containers.supervisor_image_id,
        services: routes.services,
        workspace_root: routes.workspace_root,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::json;

    pub(crate) fn sandbox_get_json(state: &str) -> Value {
        json!({
            "id": "sb-1",
            "name": "demo",
            "phase": "Ready",
            "configuration_admission": {
                "state": state, "error": "", "policy_version": 1,
                "policy_hash": "abc", "config_revision": 2, "provider_env_revision": 3
            },
            "policy": {"version": 1, "network_policies": {}},
        })
    }

    pub(crate) fn workload_inspect(image: &str) -> Value {
        json!({
            "Id": "c".repeat(64),
            "Image": image,
            "HostConfig": {
                "NetworkMode": "none", "CapDrop": ["ALL"], "CapAdd": null,
                "Privileged": false, "ReadonlyRootfs": false,
                "SecurityOpt": ["no-new-privileges:true", "apparmor=unconfined"],
                "PidMode": "", "IpcMode": "private", "UTSMode": "", "UsernsMode": "",
                "CgroupnsMode": "private", "Devices": [], "DeviceRequests": null
            },
            // The bind is not what upstream creates (it creates no host
            // binds for the workload, and the verifier fails any); it is
            // here to test that the projection records bind sources.
            "Mounts": [
                {"Type": "volume", "Name": "openshell-channel-0123", "Destination": "/sandbox", "RW": true},
                {"Type": "bind", "Source": "/var/lib/openshell/runtime", "Destination": "/.openshell/runtime", "RW": false}
            ],
        })
    }

    #[test]
    fn admission_and_policy_checks() {
        let v = sandbox_get_json("accepted");
        let adm = admission(&v).unwrap().unwrap();
        assert_eq!(adm.policy_version, 1);
        assert_eq!(adm.provider_env_revision, 3);
        assert_eq!(sandbox_phase(&v).unwrap(), "Ready");
        assert!(
            admission(&json!({"configuration_admission": null}))
                .unwrap()
                .is_none()
        );
        assert!(admission(&json!({"configuration_admission": {"state": "accepted"}})).is_err());

        let effective = json!({"version": 1, "hash": "abc", "status": "effective",
                               "policy_source": "sandbox", "config_revision": 2});
        check_policy_status(&effective, &adm).unwrap();
        let with = |k: &str, v: Value| {
            let mut x = effective.clone();
            x[k] = v;
            x
        };
        let without = |k: &str| {
            let mut x = effective.clone();
            x.as_object_mut().unwrap().remove(k);
            x
        };
        for bad in [
            with("policy_source", json!("global")),
            with("config_revision", json!(3)),
            with("config_revision", json!("2")),
            with("status", json!("pending")),
            with("status", json!("loaded")),
            with("version", json!(2)),
            with("hash", json!("abd")),
            // Missing fields fail instead of skipping the cross-check.
            without("policy_source"),
            without("config_revision"),
            without("hash"),
            without("version"),
        ] {
            assert!(check_policy_status(&bad, &adm).is_err(), "{bad}");
        }
    }

    #[test]
    fn settings_checks() {
        let g = json!({"scope": "global", "settings": {PROPOSALS_KEY: "false", APPROVAL_MODE_KEY: "manual"}});
        let s = json!({"settings": {PROPOSALS_KEY: {"value": "false", "scope": "global"}}});
        check_settings(&g, &s).unwrap();
        let g2 = json!({"settings": {PROPOSALS_KEY: "<unset>", APPROVAL_MODE_KEY: "manual"}});
        assert!(check_settings(&g2, &s).is_err());
        let s2 = json!({"settings": {PROPOSALS_KEY: {"value": "false", "scope": "sandbox"}}});
        assert!(check_settings(&g, &s2).is_err());
        // The approval mode must still be the global `manual` at READBACK.
        for mode in [json!("auto"), json!("<unset>"), json!(null)] {
            let g3 = json!({"settings": {PROPOSALS_KEY: "false", APPROVAL_MODE_KEY: mode}});
            let e = check_settings(&g3, &s).unwrap_err();
            assert!(e.to_string().contains(APPROVAL_MODE_KEY), "{e}");
        }
        let g4 = json!({"settings": {PROPOSALS_KEY: "false"}});
        assert!(check_settings(&g4, &s).is_err());
    }

    #[test]
    fn workload_projection() {
        let w = project_workload(&workload_inspect("sha256:11"), "sha256:11", None).unwrap();
        assert_eq!(w.image_id, "sha256:11");
        assert_eq!(w.network_mode, "none");
        assert_eq!(w.cap_drop, vec!["ALL"]);
        assert!(w.cap_add.is_empty());
        assert!(w.no_new_privileges);
        assert_eq!(
            w.security_opt,
            vec!["apparmor=unconfined", "no-new-privileges:true"]
        );
        assert_eq!(w.ipc_mode, "private");
        assert_eq!(w.pid_mode, "");
        assert!(w.devices.is_empty() && w.device_requests.is_empty());
        assert_eq!(w.mounts[0].destination, "/.openshell/runtime");
        assert!(w.mounts[0].read_only);
        assert_eq!(
            w.mounts[0].source.as_deref(),
            Some("/var/lib/openshell/runtime")
        );
        assert_eq!(w.mounts[1].source, None);
        assert_eq!(w.mounts[0].volume, None);
        assert_eq!(
            w.mounts[1].volume.as_deref(),
            Some("openshell-channel-0123")
        );
        // Host namespaces and devices are recorded as they are.
        let mut host = workload_inspect("sha256:11");
        host["HostConfig"]["PidMode"] = json!("host");
        host["HostConfig"]["Devices"] = json!([{"PathOnHost": "/dev/kvm",
            "PathInContainer": "/dev/kvm", "CgroupPermissions": "rwm"}]);
        host["HostConfig"]["DeviceRequests"] = json!([{"Driver": "cdi", "Count": 0,
            "DeviceIDs": ["nvidia.com/gpu=0"]}]);
        let w = project_workload(&host, "sha256:11", None).unwrap();
        assert_eq!(w.pid_mode, "host");
        assert_eq!(w.devices, vec!["/dev/kvm:/dev/kvm:rwm"]);
        assert_eq!(w.device_requests, vec!["cdi:0:nvidia.com/gpu=0"]);
        // Malformed mounts fail.
        let mut bad = workload_inspect("sha256:11");
        bad["Mounts"] = json!({"x": 1});
        assert!(project_workload(&bad, "sha256:11", None).is_err());
    }

    /// The cgroup v2 line of `/proc/<pid>/cgroup` and the three limit
    /// files: integers, `max` as -1; v1 hierarchies, relative or
    /// unnormalized paths and malformed values refused.
    #[test]
    fn cgroup_limits_parse() {
        assert_eq!(
            cgroup_path("0::/system.slice/docker-ab.scope\n").unwrap(),
            "/system.slice/docker-ab.scope"
        );
        for bad in [
            "",
            "12:memory:/docker/ab\n0::/x\n",
            "0::system.slice\n",
            "0::/a/../b\n",
            "0::/a\n0::/b\n",
        ] {
            assert!(cgroup_path(bad).is_err(), "{bad:?}");
        }
        assert_eq!(
            parse_cgroup_limits("150000 100000\n", "536870912\n", "2048\n").unwrap(),
            CgroupLimits {
                cpu_quota: 150_000,
                cpu_period: 100_000,
                memory_max: 536_870_912,
                pids_max: 2048,
            }
        );
        assert_eq!(
            parse_cgroup_limits("max 100000\n", "max\n", "max\n").unwrap(),
            CgroupLimits {
                cpu_quota: -1,
                cpu_period: 100_000,
                memory_max: -1,
                pids_max: -1,
            }
        );
        for (c, m, p) in [
            ("150000\n", "1\n", "1\n"),
            ("150000 0\n", "1\n", "1\n"),
            ("-5 100000\n", "1\n", "1\n"),
            ("max 100000\n", "-1\n", "1\n"),
            ("max 100000\n", "1\n", "lots\n"),
        ] {
            assert!(parse_cgroup_limits(c, m, p).is_err(), "{c:?} {m:?} {p:?}");
        }
    }

    /// Resource limits are recorded only for a sandbox that declares them,
    /// as Docker reports them: `NanoCpus`, `Memory` and `PidsLimit`, each 0
    /// when missing or `null`, a PIDs limit of 0 or below as 0.
    #[test]
    fn resource_projection() {
        let mut limited = workload_inspect("sha256:11");
        limited["HostConfig"]["NanoCpus"] = json!(1_500_000_000i64);
        limited["HostConfig"]["Memory"] = json!(536_870_912i64);
        limited["HostConfig"]["PidsLimit"] = json!(2048);
        // Not declared: nothing recorded, whatever Docker reports.
        let w = project_workload(&limited, "sha256:11", None).unwrap();
        assert_eq!(w.resources, None);
        // Declared: recorded as reported, with the cgroup's limits.
        let cg = CgroupLimits {
            cpu_quota: 150_000,
            cpu_period: 100_000,
            memory_max: 536_870_912,
            pids_max: 2048,
        };
        let w = project_workload(&limited, "sha256:11", Some(cg)).unwrap();
        assert_eq!(
            w.resources,
            Some(ResourcesReadback {
                nano_cpus: 1_500_000_000,
                memory_bytes: 536_870_912,
                pids_limit: 2048,
                cgroup: cg,
            })
        );
        // Missing, `null` and Docker's "unlimited" PIDs values.
        let unset = project_resources(&workload_inspect("sha256:11"), cg).unwrap();
        assert_eq!(
            (unset.nano_cpus, unset.memory_bytes, unset.pids_limit),
            (0, 0, 0)
        );
        for pids in [json!(null), json!(0), json!(-1)] {
            let mut v = limited.clone();
            v["HostConfig"]["PidsLimit"] = pids.clone();
            assert_eq!(project_resources(&v, cg).unwrap().pids_limit, 0, "{pids}");
        }
        // Not an integer: refused.
        for (key, bad) in [
            ("NanoCpus", json!("1")),
            ("Memory", json!(1.5)),
            ("PidsLimit", json!(true)),
        ] {
            let mut v = limited.clone();
            v["HostConfig"][key] = bad;
            assert!(project_resources(&v, cg).is_err(), "{key}");
        }
    }

    /// A container or image with a health check Docker runs is refused:
    /// a `Config.Healthcheck.Test` whose first element is not `NONE`.
    #[test]
    fn health_checks_refused() {
        check_no_health_check(&workload_inspect("sha256:11")).unwrap();
        for ok in [
            json!({"Config": {"Healthcheck": null}}),
            json!({"Config": {"Healthcheck": {"Test": ["NONE"]}}}),
            json!({"Config": {"Healthcheck": {"Test": [], "Interval": 1}}}),
            json!({"Config": {"Healthcheck": {"Test": null}}}),
        ] {
            check_no_health_check(&ok).unwrap();
        }
        for bad in [
            json!({"Config": {"Healthcheck": {"Test": ["CMD", "/bin/true"]}}}),
            json!({"Config": {"Healthcheck": {"Test": ["CMD-SHELL", "true"]}}}),
            json!({"Config": {"Healthcheck": {"Test": ["OTHER"]}}}),
            json!({"Config": {"Healthcheck": {"Test": "CMD"}}}),
            json!({"Config": {"Healthcheck": {"Test": [1]}}}),
        ] {
            assert!(check_no_health_check(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn sandbox_readback_and_state() {
        let settings = json!({"sandbox": "demo", "settings": {}});
        let containers = SandboxContainers {
            workload: project_workload(&workload_inspect("sha256:11"), "sha256:11", None).unwrap(),
            supervisor_container_id: "d".repeat(64),
            supervisor_image_id: format!("sha256:{}", "2".repeat(64)),
        };
        let get = sandbox_get_json("accepted");
        let services =
            service_readbacks("demo", &service_list_json("demo", &[("", 8080)])).unwrap();
        let routes = |workspace_root: Option<&str>| SandboxRoutes {
            services: services.clone(),
            workspace_root: workspace_root.map(String::from),
        };
        let rb = build_sandbox_readback(
            "demo",
            &get,
            settings.clone(),
            containers.clone(),
            routes(None),
        )
        .unwrap();
        assert_eq!(rb.workload_container_id, "c".repeat(64));
        assert_eq!((&rb.services, &rb.workspace_root), (&services, &None));
        // The state CLOSED repeats is the read-back's, with the routes
        // hashed.
        let state = sandbox_state("demo", &get, &settings, &services).unwrap();
        assert_eq!(rb.state().unwrap(), state);
        // Another policy, other settings or a re-pointed route give another
        // state.
        let mut changed = get.clone();
        changed["policy"]["network_policies"] = json!({"x": {}});
        assert_ne!(
            sandbox_state("demo", &changed, &settings, &services).unwrap(),
            state
        );
        assert_ne!(
            sandbox_state("demo", &get, &json!({"settings": {"k": "v"}}), &services).unwrap(),
            state
        );
        let moved = service_readbacks("demo", &service_list_json("demo", &[("", 9090)])).unwrap();
        assert_ne!(
            sandbox_state("demo", &get, &settings, &moved).unwrap(),
            state
        );
        assert!(
            build_sandbox_readback(
                "demo",
                &sandbox_get_json("rejected"),
                settings.clone(),
                containers.clone(),
                routes(None)
            )
            .is_err()
        );
        assert!(
            build_sandbox_readback(
                "other",
                &get,
                settings.clone(),
                containers.clone(),
                routes(None)
            )
            .is_err()
        );
        assert!(sandbox_state("demo", &sandbox_get_json("pending"), &settings, &services).is_err());
        let mut no_policy = get.clone();
        no_policy.as_object_mut().unwrap().remove("policy");
        assert!(sandbox_state("demo", &no_policy, &settings, &services).is_err());
        // The workspace root is recorded when the policy includes it.
        let rb =
            build_sandbox_readback("demo", &get, settings, containers, routes(Some("/sandbox")))
                .unwrap();
        assert_eq!(rb.workspace_root.as_deref(), Some("/sandbox"));
    }

    /// `service list <sandbox> -o json` as upstream prints it.
    pub(crate) fn service_list_json(sandbox: &str, routes: &[(&str, u16)]) -> Value {
        json!({
            "services": routes.iter().map(|(name, port)| json!({
                "workspace": "default",
                "sandbox": sandbox,
                "service": name,
                "target_port": port,
                "authorization_mode": "strip",
                "url": "",
            })).collect::<Vec<_>>(),
            "next_page_token": "",
        })
    }

    #[test]
    fn service_list_parsing() {
        // Sorted by name, whatever upstream's order.
        let got = service_readbacks(
            "demo",
            &service_list_json("demo", &[("term", 7681), ("", 8080), ("api", 8080)]),
        )
        .unwrap();
        let names: Vec<&str> = got.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["", "api", "term"]);
        assert_eq!(got[2].target_port, 7681);
        assert_eq!(got[0].authorization_mode, "strip");
        assert!(
            service_readbacks("demo", &service_list_json("demo", &[]))
                .unwrap()
                .is_empty()
        );
        let with = |f: &dyn Fn(&mut Value)| {
            let mut v = service_list_json("demo", &[("", 8080)]);
            f(&mut v);
            service_readbacks("demo", &v).unwrap_err().to_string()
        };
        assert!(with(&|v| v["next_page_token"] = json!("x")).contains("next page"));
        assert!(with(&|v| v["services"][0]["sandbox"] = json!("other")).contains("another"));
        assert!(with(&|v| v["services"][0]["target_port"] = json!(0)).contains("target_port"));
        assert!(with(&|v| v["services"][0]["target_port"] = json!(65536)).contains("target_port"));
        assert!(with(&|v| v["services"][0]["target_port"] = json!("80")).contains("target_port"));
        assert!(with(&|v| v["services"] = json!({})).contains("no services list"));
        assert!(
            with(&|v| {
                v.as_object_mut().unwrap().remove("next_page_token");
            })
            .contains("next_page_token")
        );
        assert!(
            with(&|v| {
                v["services"][0]
                    .as_object_mut()
                    .unwrap()
                    .remove("authorization_mode");
            })
            .contains("authorization_mode")
        );
        let twice = service_list_json("demo", &[("a", 1), ("a", 2)]);
        assert!(
            service_readbacks("demo", &twice)
                .unwrap_err()
                .to_string()
                .contains("twice")
        );
    }

    #[test]
    fn supervisor_workdir_parsing() {
        let args =
            |a: &[&str]| json!({"Path": "/opt/openshell/bin/openshell-supervisor", "Args": a});
        let driver = [
            "--backend-descriptor-file",
            "/run/x.json",
            "--auth-bundle-file",
            "/run/auth",
            "--workdir",
            "/sandbox",
            "--health-socket-path=/run/health.sock",
        ];
        assert_eq!(supervisor_workdir(&args(&driver)).unwrap(), "/sandbox");
        assert_eq!(
            supervisor_workdir(&args(&["--workdir", "/opt/app"])).unwrap(),
            "/opt/app"
        );
        // The driver's upstream proxy options, with and without values.
        let proxy = [
            "--workdir",
            "/sandbox",
            "--upstream-proxy",
            "http://proxy:3128",
            "--upstream-proxy-auth-allow-insecure",
            "--upstream-proxy-connect-by-hostname",
            "--upstream-proxy-ca-bundle",
            "/run/ca.pem",
        ];
        assert_eq!(supervisor_workdir(&args(&proxy)).unwrap(), "/sandbox");
        for (bad, why) in [
            // A positional argument starts the command, which takes the
            // rest: the supervisor reads no --workdir here.
            (vec!["run", "--workdir", "/a"], "start a command"),
            (vec!["--workdir", "/a", "sh"], "start a command"),
            (
                vec!["--interactive", "/bin/sh", "--workdir", "/a"],
                "start a command",
            ),
            (vec!["--upstream-proxy", "--workdir", "/a"], "has no value"),
            (vec!["--workdir", "/a", "--upstream-proxy"], "has no value"),
            (vec!["-i", "--workdir", "/a"], "a short option"),
            (vec!["--health-socket-path=/x"], "no --workdir"),
            (vec!["--workdir"], "no value"),
            (vec!["--workdir", "/a", "--workdir", "/b"], "more than one"),
            (vec!["--workdir=/a"], "a form not read here"),
            (vec!["--workdir", "/a", "-w", "/b"], "a form not read here"),
            (vec!["-iw", "/b"], "a form not read here"),
            (vec!["--", "--workdir", "/a"], "a form not read here"),
            (vec!["--workdir", "relative"], "absolute, normalized"),
            (vec!["--workdir", "/a/"], "absolute, normalized"),
            (vec!["--workdir", "/a/../b"], "absolute, normalized"),
        ] {
            let e = supervisor_workdir(&args(&bad)).unwrap_err().to_string();
            assert!(e.contains(why), "{bad:?}: {e}");
        }
        let long = format!("/{}", "a".repeat(MAX_WORKSPACE_ROOT_BYTES));
        assert!(supervisor_workdir(&args(&["--workdir", &long])).is_err());
        assert!(supervisor_workdir(&json!({"Args": "--workdir /a"})).is_err());
    }
}
