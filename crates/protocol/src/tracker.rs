// SPDX-License-Identifier: Apache-2.0

//! The ledger tracker: the body-aware rules of the ledger (design section 2).
//!
//! [`crate::ledger::Phase::next`] only knows event kinds. How an event binds
//! to earlier events needs the bodies; [`LedgerTracker`] is the only
//! implementation of those rules. attestd (at append), the verifier (at
//! replay), the guest (`LedgerFacts`, the endpoint and the controller) and
//! the client all feed it the typed bodies in ledger order.
//!
//! The ledger is linear (`GENESIS, OWNER_KEY, ENDPOINT_KEY, GATEWAY_READY,
//! ADMIT, IMAGE, READBACK, CLOSED`, and FAULT after GENESIS), so a boot
//! admits exactly one deployment. Every event is within
//! [`MAX_LEDGER_EVENTS`], its kind's cap ([`EventKind::max_body_bytes`]) and
//! [`MAX_LEDGER_BYTES`]. Per kind:
//! - ADMIT (only in [`Phase::GatewayReady`]):
//!   [`crate::deploy::DeployRequest::validate`]; `request_sha256` matches;
//!   the request is for this boot (GENESIS), names the OWNER_KEY access mode
//!   and carries the OWNER_KEY's `verify_strict` signature; no caller is the
//!   owner key;
//! - IMAGE: the controller takes the image ID from the image it loaded; the
//!   tracker checks only its form;
//! - READBACK: the sandbox is ADMIT's; its workload runs IMAGE's image ID;
//!   it reads back exactly the admitted routes
//!   ([`crate::events::ServiceReadback::expected`]) and a workspace root
//!   exactly when `include_workdir` is in effect for its policy (decided by
//!   the tracker's [`IncludeWorkdirRule`]; a tracker without one refuses the
//!   READBACK); the body is within what the sandbox can need
//!   ([`readback_bound`]); `live` is normalized, every unit and container
//!   runs, and its containers are exactly the sandbox's workload and
//!   supervisor, each classified with its role, owner and image;
//! - CLOSED: the sandbox state equals the one derived from READBACK
//!   ([`SandboxReadback::state`]) and `settings_global_sha256` equals
//!   `SHA-256(canonical(READBACK.settings_global))`. `destroyed` and the
//!   probes are body rules ([`EventBody::from_event`]).
//!
//! After CLOSED the sandbox serves and the callers are effective; after a
//! FAULT nothing serves and deploy is closed.
//!
//! The tracker is transactional: a refused event leaves it unchanged.
//!
//! Scope: the tracker checks what the ledger itself determines. It does not
//! check who wrote an event or GENESIS's platform (attestd does), the
//! secrets and the provisioning certificate's lifetime
//! ([`crate::admit::admit_check`] does, before ADMIT), the image itself
//! (nothing reads it before ADMIT: the controller checks only the tar's
//! SHA-256 and size; a bad image FAULTs after it is loaded or runs
//! confined), the policy YAML
//! (`vopenshell-policy-check` does; the tracker only asks its
//! [`IncludeWorkdirRule`] whether `include_workdir` is in effect), or that a
//! recorded projection or `live` record is what Docker and systemd report
//! (measured code collects them; the verifier compares evidence-time `live`
//! with READBACK's).

use std::collections::{BTreeMap, BTreeSet};

use crate::bytes::{BootId, Digest32};
use crate::canonical::canonical_bytes;
use crate::common::{AccessMode, Platform};
use crate::deploy::{
    DeployRequest, MAX_POLICY_YAML_BYTES, MAX_SERVICES_PER_SANDBOX, SandboxSpec,
    SignedDeployRequest, deploy_signing_message,
};
use crate::error::{ProtocolError, Result};
use crate::events::{
    AdmitBody, ClosedBody, EventBody, FaultBody, GatewayReadyBody, GenesisBody, ImageBody,
    OwnerKeyBody, ReadbackBody, SandboxReadback, SandboxState, ServiceReadback,
};
use crate::keys::{PUBLIC_KEY_LEN, parse_public_key, verify_signature};
use crate::ledger::{
    EventKind, LedgerEvent, MAX_LEDGER_BYTES, MAX_LEDGER_EVENTS, MAX_READBACK_BODY_BYTES, Phase,
    ReplayOutcome, replay,
};
use crate::live::{ContainerRole, LiveMask, LiveState};

/// The fixed part of [`readback_bound`]: everything the READBACK record
/// holds besides the sandbox's effective policy, routes, workspace root and
/// `live` containers (its settings, the global settings, IDs and the
/// workload projection). The projection's mounts include one per image
/// volume, so an image with too many volumes fails READBACK and FAULTs.
pub const READBACK_SANDBOX_BYTES: u64 = 64 * 1024;
/// The part of [`readback_bound`] per admitted route (its
/// [`ServiceReadback`]).
pub const READBACK_SERVICE_BYTES: u64 = 256;
/// The part of [`readback_bound`] for the workspace root (at most
/// [`crate::events::MAX_WORKSPACE_ROOT_BYTES`], each byte at most two in
/// canonical JSON).
pub const READBACK_WORKSPACE_ROOT_BYTES: u64 = 2 * 1024;
/// The part of [`readback_bound`] per `live` container (the workload and
/// the supervisor).
pub const READBACK_CONTAINER_BYTES: u64 = 1024;
/// The part of [`readback_bound`] for the workload's resource limits (three
/// 64-bit integers from Docker and four from its cgroup, with their keys).
pub const READBACK_RESOURCES_BYTES: u64 = 320;

/// The largest READBACK the admitted sandbox `spec` can need, in canonical
/// body bytes: twice its policy YAML (the effective policy), plus
/// [`READBACK_SANDBOX_BYTES`], [`READBACK_SERVICE_BYTES`] per route,
/// [`READBACK_WORKSPACE_ROOT_BYTES`], [`READBACK_RESOURCES_BYTES`] and
/// [`READBACK_CONTAINER_BYTES`] for each of its two containers. For every valid spec it is within
/// [`MAX_READBACK_BODY_BYTES`] (checked at compile time), and a READBACK
/// over it is refused (the controller FAULTs instead).
pub fn readback_bound(spec: &SandboxSpec) -> u64 {
    2 * spec.policy_yaml.len() as u64
        + READBACK_SANDBOX_BYTES
        + READBACK_SERVICE_BYTES * spec.services.len() as u64
        + READBACK_WORKSPACE_ROOT_BYTES
        + READBACK_RESOURCES_BYTES
        + 2 * READBACK_CONTAINER_BYTES
}

/// The largest READBACK the admitted request `req` can need: with
/// per-caller isolation N times [`readback_bound`] of its sandbox (each
/// entry repeats the policy, the projection and two `live` containers),
/// else [`readback_bound`]. Saturates, so an impossible request compares
/// as too large; [`DeployRequest::validate`] refuses a per-caller request
/// whose bound exceeds [`MAX_READBACK_BODY_BYTES`].
pub fn readback_bound_for(req: &DeployRequest) -> u64 {
    let one = readback_bound(&req.sandbox);
    if req.is_per_caller() {
        one.saturating_mul(req.callers.len() as u64)
    } else {
        one
    }
}

const _: () = assert!(
    2 * MAX_POLICY_YAML_BYTES as u64
        + READBACK_SANDBOX_BYTES
        + READBACK_SERVICE_BYTES * MAX_SERVICES_PER_SANDBOX as u64
        + READBACK_WORKSPACE_ROOT_BYTES
        + READBACK_RESOURCES_BYTES
        + 2 * READBACK_CONTAINER_BYTES
        <= MAX_READBACK_BODY_BYTES as u64
);

fn refuse(kind: EventKind, reason: impl Into<String>) -> ProtocolError {
    ProtocolError::LedgerRule {
        kind: kind.as_str(),
        reason: reason.into(),
    }
}

/// Decides whether `include_workdir` is in effect for a sandbox's policy
/// YAML: as authored, or true when the policy has no filesystem section
/// (upstream's default). READBACK records a workspace root exactly when it
/// is. This crate does not parse policies, so every reader gives its
/// tracker `vopenshell_policy_check::include_workdir_effective`
/// ([`LedgerTracker::with_include_workdir_rule`]). A tracker without a rule
/// cannot check the rule and refuses every READBACK.
pub type IncludeWorkdirRule = fn(&str) -> std::result::Result<bool, String>;

/// A tracker's [`IncludeWorkdirRule`]. Two are equal when they are the same
/// function, so trackers with the same rule compare equal.
#[derive(Clone, Copy)]
struct WorkdirRule(IncludeWorkdirRule);

impl PartialEq for WorkdirRule {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::fn_addr_eq(self.0, other.0)
    }
}

impl Eq for WorkdirRule {}

impl std::fmt::Debug for WorkdirRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IncludeWorkdirRule")
    }
}

/// The body-aware state of one boot's ledger (see the module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerTracker {
    include_workdir: Option<WorkdirRule>,
    phase: Phase,
    events: u64,
    ledger_bytes: u64,
    genesis: Option<GenesisBody>,
    owner: Option<OwnerKeyBody>,
    endpoint_spki: Option<Digest32>,
    gateway: Option<GatewayReadyBody>,
    admit: Option<AdmitBody>,
    image: Option<ImageBody>,
    readback: Option<ReadbackBody>,
    readback_states: Vec<SandboxState>,
    closed: Option<ClosedBody>,
    fault: Option<FaultBody>,
}

impl Default for LedgerTracker {
    fn default() -> Self {
        Self::new()
    }
}

/// A replayed and fully checked ledger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedLedger {
    /// The kind-level replay (length, head, phase, body bytes).
    pub outcome: ReplayOutcome,
    /// The typed bodies, in order.
    pub bodies: Vec<EventBody>,
    /// The tracker after the last event.
    pub tracker: LedgerTracker,
}

/// Replays `events` ([`replay`]: sequence, digests, kind-level phases, size
/// caps), parses every body ([`EventBody::from_ledger_event`]) and applies
/// every ledger rule ([`LedgerTracker::apply_event`]) with a
/// [`LedgerTracker::new`] tracker. Fails closed on the first problem. That
/// tracker has no [`IncludeWorkdirRule`], so it refuses a ledger with a
/// READBACK; `vopenshell_policy_check::parse_ledger` has the rule.
pub fn parse_ledger(events: &[LedgerEvent]) -> Result<ParsedLedger> {
    parse_ledger_with(events, LedgerTracker::new())
}

/// [`parse_ledger`] starting from `tracker`, an empty tracker with the rule
/// its reader needs. The returned tracker keeps it. A tracker that already
/// applied events refuses the first event.
pub fn parse_ledger_with(
    events: &[LedgerEvent],
    mut tracker: LedgerTracker,
) -> Result<ParsedLedger> {
    let outcome = replay(events)?;
    let mut bodies = Vec::with_capacity(events.len());
    for ev in events {
        bodies.push(tracker.apply_event(ev)?);
    }
    debug_assert_eq!(tracker.phase(), outcome.phase);
    debug_assert_eq!(tracker.ledger_bytes(), outcome.ledger_bytes);
    Ok(ParsedLedger {
        outcome,
        bodies,
        tracker,
    })
}

/// The resource limits a sandbox's READBACK records
/// ([`crate::events::WorkloadProjection::resources`]): present exactly when
/// the spec declares [`SandboxSpec::resources`], then equal to the signed
/// CPU and memory limits ([`crate::events::ResourcesReadback::docker_matches`]: a limit
/// not declared must read back as 0, no limit), with a positive PIDs
/// limit, and with the container's cgroup limits agreeing with all three
/// ([`crate::events::CgroupLimits::check`]).
fn check_resources_readback(
    spec: &SandboxSpec,
    name: &str,
    sb: &SandboxReadback,
) -> std::result::Result<(), String> {
    match (&spec.resources, &sb.workload.resources) {
        (None, None) => Ok(()),
        (None, Some(_)) => Err(format!(
            "the read-back of {} records resource limits, but its spec declares none",
            name
        )),
        (Some(r), None) => Err(format!(
            "the read-back of {} records no resource limits; the admitted limits are {}",
            name,
            r.describe()
        )),
        (Some(r), Some(got)) => {
            if !got.docker_matches(r) {
                return Err(format!(
                    "the workload of {} reads back with {}, not the admitted {}",
                    name,
                    got.describe(),
                    r.describe()
                ));
            }
            if got.pids_limit <= 0 {
                return Err(format!(
                    "the workload of {} reads back with no PIDs limit",
                    name
                ));
            }
            got.cgroup
                .check(got.nano_cpus, got.memory_bytes, got.pids_limit)
                .map_err(|e| format!("the workload of {}: {e}", name))
        }
    }
}

/// The routes and the workspace root the sandbox reads back: exactly
/// [`ServiceReadback::expected`] of each admitted route, in name order, and
/// a workspace root exactly when `include_workdir` (the tracker's rule;
/// none refuses) says it is in effect for the spec's policy.
fn check_routes_readback(
    spec: &SandboxSpec,
    name: &str,
    sb: &SandboxReadback,
    include_workdir: Option<IncludeWorkdirRule>,
) -> std::result::Result<(), String> {
    let expected: Vec<ServiceReadback> = spec
        .services
        .iter()
        .map(ServiceReadback::expected)
        .collect();
    let show = |list: &[ServiceReadback]| -> String {
        let parts: Vec<String> = list
            .iter()
            .map(|r| {
                format!(
                    "{:?} -> {} ({})",
                    r.name, r.target_port, r.authorization_mode
                )
            })
            .collect();
        format!("[{}]", parts.join(", "))
    };
    if sb.services != expected {
        return Err(format!(
            "the services of {} read back as {}, not the admitted routes {}",
            name,
            show(&sb.services),
            show(&expected)
        ));
    }
    let rule = include_workdir.ok_or_else(|| {
        format!(
            "the workspace root of {} cannot be checked: this ledger tracker has no include_workdir rule",
            name
        )
    })?;
    let include = rule(&spec.policy_yaml).map_err(|e| {
        format!(
            "whether the policy of {} includes the working directory cannot be decided: {e}",
            name
        )
    })?;
    match (include, &sb.workspace_root) {
        (true, None) => Err(format!(
            "the read-back of {} has no workspace root, but include_workdir is in effect for its policy",
            name
        )),
        (false, Some(root)) => Err(format!(
            "the read-back of {} records the workspace root {root:?}, but its policy sets include_workdir: false",
            name
        )),
        _ => Ok(()),
    }
}

/// With more than one sandbox, the storage rules between them: no host bind
/// mount at all (a host path can alias or contain another, which the
/// read-back cannot resolve; the pinned OpenShell Docker driver creates
/// none, and the verifier refuses any), no volume mounted by two
/// sandboxes (read-only or not), and no mount kind other than `volume`,
/// `tmpfs` and `bind`. With one sandbox nothing is checked here (the
/// verifier's confinement rules apply as before).
fn check_shared_mounts(entries: &[&SandboxReadback]) -> std::result::Result<(), String> {
    if entries.len() < 2 {
        return Ok(());
    }
    let mut owner_of: BTreeMap<&str, &str> = BTreeMap::new();
    for sb in entries {
        for m in &sb.workload.mounts {
            match (m.kind.as_str(), &m.volume) {
                ("tmpfs", _) => {}
                ("bind", _) => {
                    return Err(format!(
                        "sandbox {} has a host bind mount at {}; per-caller sandboxes take none",
                        sb.sandbox, m.destination
                    ));
                }
                ("volume", Some(name)) => {
                    if let Some(other) = owner_of.insert(name.as_str(), sb.sandbox.as_str())
                        && other != sb.sandbox
                    {
                        return Err(format!(
                            "volume {name} is mounted by sandboxes {other} and {}",
                            sb.sandbox
                        ));
                    }
                }
                ("volume", None) => {
                    return Err(format!(
                        "the volume of sandbox {} at {} is read back without its name",
                        sb.sandbox, m.destination
                    ));
                }
                (kind, _) => {
                    return Err(format!(
                        "sandbox {} has a mount of kind {kind:?} at {}",
                        sb.sandbox, m.destination
                    ));
                }
            }
        }
    }
    Ok(())
}

/// The refusal for a CLOSED whose sandbox state `got` is not `stored`, the
/// state READBACK recorded: it names what changed.
fn changed_state(stored: &SandboxState, got: &SandboxState) -> String {
    if got.sandbox != stored.sandbox {
        return format!(
            "the state is of sandbox {:?}, not of the read-back sandbox {}",
            got.sandbox, stored.sandbox
        );
    }
    let SandboxState {
        sandbox,
        admission,
        effective_policy_sha256,
        settings_sha256,
        services_sha256,
    } = stored;
    let changed: Vec<&str> = [
        (*admission != got.admission, "admission"),
        (
            *effective_policy_sha256 != got.effective_policy_sha256,
            "effective policy",
        ),
        (*settings_sha256 != got.settings_sha256, "settings"),
        (*services_sha256 != got.services_sha256, "service routes"),
    ]
    .into_iter()
    .filter_map(|(differs, what)| differs.then_some(what))
    .collect();
    let list = match changed.split_last() {
        Some((last, [])) => (*last).to_string(),
        Some((last, others)) => format!("{} and {last}", others.join(", ")),
        None => "nothing".to_string(),
    };
    format!("sandbox {sandbox} changed since its READBACK ({list})")
}

impl LedgerTracker {
    /// An empty tracker (no events), without an [`IncludeWorkdirRule`].
    pub fn new() -> Self {
        Self {
            include_workdir: None,
            phase: Phase::Empty,
            events: 0,
            ledger_bytes: 0,
            genesis: None,
            owner: None,
            endpoint_spki: None,
            gateway: None,
            admit: None,
            image: None,
            readback: None,
            readback_states: Vec::new(),
            closed: None,
            fault: None,
        }
    }

    /// The same tracker, deciding with `rule` whether `include_workdir` is
    /// in effect for the sandbox's policy at READBACK (see
    /// [`IncludeWorkdirRule`]).
    pub fn with_include_workdir_rule(mut self, rule: IncludeWorkdirRule) -> Self {
        self.include_workdir = Some(WorkdirRule(rule));
        self
    }

    /// Applies a typed body. The body is first re-parsed with
    /// [`EventBody::from_event`] (so the per-body rules hold for bodies built
    /// in memory) and its size is the size of its canonical JSON.
    pub fn apply(&mut self, body: &EventBody) -> Result<()> {
        let value = body.to_value()?;
        let parsed = EventBody::from_event(body.kind(), &value)?;
        if &parsed != body {
            return Err(refuse(
                body.kind(),
                "the body does not survive a canonical round trip",
            ));
        }
        let size = canonical_bytes(&value)?.len() as u64;
        self.apply_sized(&parsed, size)
    }

    /// Parses and applies one ledger event (its `seq` must be the next
    /// position). Returns the typed body.
    pub fn apply_event(&mut self, event: &LedgerEvent) -> Result<EventBody> {
        if event.seq != self.events {
            return Err(ProtocolError::Sequence {
                index: self.events as usize,
                seq: event.seq,
            });
        }
        let body = EventBody::from_ledger_event(event)?;
        let size = canonical_bytes(&event.body)?.len() as u64;
        self.apply_sized(&body, size)?;
        Ok(body)
    }

    fn apply_sized(&mut self, body: &EventBody, size: u64) -> Result<()> {
        let kind = body.kind();
        let next_phase = self.phase.next(kind)?;
        if self.events as usize >= MAX_LEDGER_EVENTS {
            return Err(ProtocolError::SizeLimit {
                what: "ledger",
                actual: self.events as usize + 1,
                limit: MAX_LEDGER_EVENTS,
            });
        }
        kind.check_body_len(usize::try_from(size).unwrap_or(usize::MAX))?;
        if kind != EventKind::Fault && self.ledger_bytes + size > MAX_LEDGER_BYTES as u64 {
            return Err(ProtocolError::SizeLimit {
                what: "ledger bodies",
                actual: (self.ledger_bytes + size) as usize,
                limit: MAX_LEDGER_BYTES,
            });
        }
        // Every check runs before any state changes.
        match body {
            EventBody::Genesis(b) => self.genesis = Some(b.clone()),
            EventBody::OwnerKey(b) => {
                parse_public_key("owner key", b.owner_pubkey_b64.as_slice())?;
                self.owner = Some(b.clone());
            }
            EventBody::EndpointKey(b) => self.endpoint_spki = Some(b.spki_sha256),
            EventBody::GatewayReady(b) => self.gateway = Some(b.clone()),
            EventBody::Admit(b) => {
                self.check_admit(b)?;
                self.admit = Some((**b).clone());
            }
            EventBody::Image(b) => {
                self.image = Some(b.clone());
            }
            EventBody::Readback(b) => {
                let states = self.check_readback(b, size)?;
                self.readback = Some((**b).clone());
                self.readback_states = states;
            }
            EventBody::Closed(b) => {
                self.check_closed(b)?;
                self.closed = Some((**b).clone());
            }
            EventBody::Fault(b) => self.fault = Some(b.clone()),
        }
        self.phase = next_phase;
        self.events += 1;
        if kind != EventKind::Fault {
            self.ledger_bytes += size;
        }
        Ok(())
    }

    /// The admitted request, or why `kind` is refused without one.
    fn admitted(&self, kind: EventKind) -> Result<&DeployRequest> {
        self.admit
            .as_ref()
            .map(|a| &a.request)
            .ok_or_else(|| refuse(kind, "no ADMIT"))
    }

    /// Every ADMIT rule that needs no secrets (see the module docs).
    fn check_admit(&self, b: &AdmitBody) -> Result<()> {
        let k = EventKind::Admit;
        self.phase.next(k)?;
        let req = &b.request;
        req.validate()?;
        if req.digest()? != b.request_sha256 {
            return Err(refuse(k, "request_sha256 does not match the request"));
        }
        let genesis = self
            .genesis
            .as_ref()
            .ok_or_else(|| refuse(k, "no GENESIS"))?;
        if req.boot_id != genesis.boot_id {
            return Err(refuse(k, "the request is bound to another boot"));
        }
        let owner = self
            .owner
            .as_ref()
            .ok_or_else(|| refuse(k, "no OWNER_KEY"))?;
        if req.access != owner.access {
            return Err(refuse(
                k,
                format!(
                    "the request names access mode {} but OWNER_KEY records {}",
                    req.access, owner.access
                ),
            ));
        }
        verify_signature(
            "ADMIT signature",
            owner.owner_pubkey_b64.as_slice(),
            &deploy_signing_message(req)?,
            b.signature_b64.as_slice(),
        )
        .map_err(|_| refuse(k, "the signature does not verify against OWNER_KEY"))?;
        Ok(())
    }

    /// The READBACK rules. Returns the state of every sandbox, in caller
    /// order.
    fn check_readback(&self, b: &ReadbackBody, size: u64) -> Result<Vec<SandboxState>> {
        let k = EventKind::Readback;
        let req = self.admitted(k)?;
        let spec = &req.sandbox;
        let bound = readback_bound_for(req);
        if size > bound {
            return Err(refuse(
                k,
                format!(
                    "{size} bytes exceed the {bound} bytes sandbox {} can need",
                    spec.name
                ),
            ));
        }
        let names = req.sandbox_names();
        if !req.is_per_caller() && !b.more_sandboxes.is_empty() {
            return Err(refuse(
                k,
                "more_sandboxes is only allowed with per-caller isolation",
            ));
        }
        let entries: Vec<&SandboxReadback> = b.sandboxes().collect();
        if entries.len() != names.len() {
            return Err(refuse(
                k,
                format!(
                    "the read-back has {} sandboxes, the admitted request creates {}",
                    entries.len(),
                    names.len()
                ),
            ));
        }
        let image_id = self
            .image
            .as_ref()
            .map(|i| i.image_id.as_str())
            .ok_or_else(|| refuse(k, "no IMAGE"))?;
        let mut states = Vec::with_capacity(entries.len());
        // (container ID, role, owner, image) of every sandbox, in order.
        let mut expected: Vec<(&str, ContainerRole, &str, &str)> = Vec::new();
        for (sb, name) in entries.iter().zip(&names) {
            if sb.sandbox != *name {
                return Err(refuse(
                    k,
                    format!(
                        "the read-back is of sandbox {}, not of the admitted sandbox {name}",
                        sb.sandbox
                    ),
                ));
            }
            if sb.workload.image_id != image_id {
                return Err(refuse(
                    k,
                    format!(
                        "workload of {name} runs {}, not the IMAGE record {image_id}",
                        sb.workload.image_id
                    ),
                ));
            }
            check_routes_readback(spec, name, sb, self.include_workdir_rule())
                .map_err(|reason| refuse(k, reason))?;
            check_resources_readback(spec, name, sb).map_err(|reason| refuse(k, reason))?;
            states.push(sb.state()?);
            expected.push((
                &sb.workload_container_id,
                ContainerRole::Workload,
                name,
                image_id,
            ));
            expected.push((
                &sb.supervisor_container_id,
                ContainerRole::Supervisor,
                name,
                sb.supervisor_image_id.as_str(),
            ));
        }
        // No container belongs to two entries (each entry already has two
        // distinct IDs).
        let mut ids = BTreeSet::new();
        if let Some((dup, ..)) = expected.iter().find(|(id, ..)| !ids.insert(*id)) {
            return Err(refuse(
                k,
                format!("container {dup} is read back for more than one sandbox"),
            ));
        }
        check_shared_mounts(&entries).map_err(|reason| refuse(k, reason))?;
        // live: normalized, every unit and container running, and exactly
        // the sandboxes' containers.
        let live = &b.live;
        live.check_normalized()
            .map_err(|e| refuse(k, e.to_string()))?;
        live.units
            .ensure_running()
            .map_err(|e| refuse(k, e.to_string()))?;
        if let Some(c) = live.containers.iter().find(|c| !c.running) {
            return Err(refuse(k, format!("container {} is not running", c.id)));
        }
        let extra: Vec<&str> = live
            .containers
            .iter()
            .filter(|c| !ids.contains(c.id.as_str()))
            .map(|c| c.id.as_str())
            .collect();
        let missing: Vec<&str> = expected
            .iter()
            .filter(|(id, ..)| live.container(id).is_none())
            .map(|(id, ..)| *id)
            .collect();
        if !extra.is_empty() || !missing.is_empty() {
            let whose = if names.len() == 1 {
                spec.name.clone()
            } else {
                format!("the {} sandboxes", names.len())
            };
            return Err(refuse(
                k,
                format!(
                    "the containers in live are not exactly the workload and supervisor of {whose} (unaccounted {extra:?}, missing {missing:?})"
                ),
            ));
        }
        for (id, role, owner, image) in expected {
            let c = live
                .container(id)
                .ok_or_else(|| refuse(k, format!("container {id} is not in live")))?;
            if c.role != role || c.owner != owner || c.image_id != image {
                return Err(refuse(
                    k,
                    format!(
                        "container {id} is shown as {} of {:?} with image {}, expected {role} of {owner:?} with image {image}",
                        c.role, c.owner, c.image_id
                    ),
                ));
            }
        }
        Ok(states)
    }

    fn check_closed(&self, b: &ClosedBody) -> Result<()> {
        let k = EventKind::Closed;
        let readback = self
            .readback
            .as_ref()
            .filter(|_| !self.readback_states.is_empty())
            .ok_or_else(|| refuse(k, "no READBACK"))?;
        let got: Vec<&SandboxState> = std::iter::once(&b.sandbox)
            .chain(&b.more_sandboxes)
            .collect();
        if got.len() != self.readback_states.len() {
            return Err(refuse(
                k,
                format!(
                    "CLOSED repeats {} sandbox states, READBACK recorded {}",
                    got.len(),
                    self.readback_states.len()
                ),
            ));
        }
        for (stored, got) in self.readback_states.iter().zip(got) {
            if got != stored {
                return Err(refuse(k, changed_state(stored, got)));
            }
        }
        if b.settings_global_sha256 != readback.settings_global_sha256()? {
            return Err(refuse(
                k,
                "the global settings changed since READBACK (settings_global_sha256 differs)",
            ));
        }
        Ok(())
    }

    /// Checks a signed deploy request as its ADMIT would be checked now,
    /// without appending anything: deploy must be open, the request valid,
    /// for this boot and access mode, and signed by the OWNER_KEY, and its
    /// ADMIT within its cap. Secrets and the provisioning certificate's
    /// lifetime are checked by [`crate::admit::admit_check`].
    pub fn dry_run_admit(&self, signed: &SignedDeployRequest) -> Result<()> {
        let k = EventKind::Admit;
        if !self.deploy_open() {
            return Err(refuse(
                k,
                format!("deploy is not open ({})", self.state_text()),
            ));
        }
        if signed.signature_b64.len() != 64 {
            return Err(refuse(k, "the signature must be 64 bytes"));
        }
        let body = AdmitBody {
            request: signed.request.clone(),
            request_sha256: signed.request.digest()?,
            signature_b64: signed.signature_b64.clone(),
        };
        self.check_admit(&body)?;
        let size = EventBody::Admit(Box::new(body)).canonical_len()?;
        k.check_body_len(size)
    }

    /// Checks that the provisioning certificate GATEWAY_READY records is
    /// still valid at `now_unix_secs`. Appends after its `notAfter` are
    /// refused. The guest clock is influenced by the host, so this relies
    /// on it.
    pub fn check_provision_cert(&self, now_unix_secs: u64) -> Result<()> {
        let gw = self
            .gateway
            .as_ref()
            .ok_or_else(|| refuse(EventKind::Admit, "no GATEWAY_READY"))?;
        if now_unix_secs >= gw.provision_cert_not_after {
            return Err(refuse(
                EventKind::Admit,
                format!(
                    "the provisioning certificate expired at {} (now {now_unix_secs})",
                    gw.provision_cert_not_after
                ),
            ));
        }
        Ok(())
    }

    fn state_text(&self) -> String {
        match self.phase {
            Phase::Faulted => "the ledger has a FAULT".into(),
            Phase::Closed => "the boot's deployment is closed".into(),
            p if p.is_deploying() => "the boot's deployment is in progress".into(),
            p => format!("phase {p}"),
        }
    }

    // Accessors.

    /// The tracker's [`IncludeWorkdirRule`], if it has one.
    pub fn include_workdir_rule(&self) -> Option<IncludeWorkdirRule> {
        self.include_workdir.map(|r| r.0)
    }

    /// The kind-level phase after the last event.
    pub fn phase(&self) -> Phase {
        self.phase
    }

    /// Number of events applied.
    pub fn event_count(&self) -> u64 {
        self.events
    }

    /// Sum of the canonical body sizes of every event except FAULT.
    pub fn ledger_bytes(&self) -> u64 {
        self.ledger_bytes
    }

    /// GENESIS, once recorded.
    pub fn genesis(&self) -> Option<&GenesisBody> {
        self.genesis.as_ref()
    }

    /// The boot ID from GENESIS.
    pub fn boot_id(&self) -> Option<BootId> {
        self.genesis.as_ref().map(|g| g.boot_id)
    }

    /// The platform from GENESIS.
    pub fn platform(&self) -> Option<Platform> {
        self.genesis.as_ref().map(|g| g.platform)
    }

    /// OWNER_KEY, once recorded.
    pub fn owner(&self) -> Option<&OwnerKeyBody> {
        self.owner.as_ref()
    }

    /// The raw OWNER_KEY public key.
    pub fn owner_pubkey(&self) -> Option<[u8; PUBLIC_KEY_LEN]> {
        self.owner
            .as_ref()
            .and_then(|o| o.owner_pubkey_b64.as_slice().try_into().ok())
    }

    /// The access mode from OWNER_KEY.
    pub fn access(&self) -> Option<AccessMode> {
        self.owner.as_ref().map(|o| o.access)
    }

    /// The ENDPOINT_KEY SPKI hash.
    pub fn endpoint_spki_sha256(&self) -> Option<Digest32> {
        self.endpoint_spki
    }

    /// GATEWAY_READY, once recorded.
    pub fn gateway_ready(&self) -> Option<&GatewayReadyBody> {
        self.gateway.as_ref()
    }

    /// ADMIT, once recorded.
    pub fn admit(&self) -> Option<&AdmitBody> {
        self.admit.as_ref()
    }

    /// The admitted request, once ADMIT is recorded.
    pub fn request(&self) -> Option<&DeployRequest> {
        self.admit.as_ref().map(|a| &a.request)
    }

    /// IMAGE, once recorded.
    pub fn image(&self) -> Option<&ImageBody> {
        self.image.as_ref()
    }

    /// READBACK, once recorded.
    pub fn readback(&self) -> Option<&ReadbackBody> {
        self.readback.as_ref()
    }

    /// The sandbox state derived from READBACK, which CLOSED repeats (with
    /// per-caller isolation, caller 1's; see [`Self::readback_states`]).
    pub fn readback_state(&self) -> Option<&SandboxState> {
        self.readback_states.first()
    }

    /// The state of every sandbox derived from READBACK, in caller order.
    pub fn readback_states(&self) -> &[SandboxState] {
        &self.readback_states
    }

    /// The `live` of READBACK (the evidence-time baseline).
    pub fn readback_live(&self) -> Option<&LiveState> {
        self.readback.as_ref().map(|r| &r.live)
    }

    /// CLOSED, once recorded (a FAULT may follow it).
    pub fn closed(&self) -> Option<&ClosedBody> {
        self.closed.as_ref()
    }

    /// True if the deployment is closed and no FAULT followed: the
    /// sandbox serves.
    pub fn is_closed(&self) -> bool {
        self.phase == Phase::Closed
    }

    /// True once FAULT is recorded.
    pub fn is_faulted(&self) -> bool {
        self.fault.is_some()
    }

    /// FAULT, once recorded.
    pub fn fault(&self) -> Option<&FaultBody> {
        self.fault.as_ref()
    }

    /// True if `/v1/deploy` may accept a request now: phase GatewayReady
    /// (so never after ADMIT or a FAULT).
    pub fn deploy_open(&self) -> bool {
        self.phase == Phase::GatewayReady
    }

    /// The serving sandbox's spec: the admitted one once CLOSED is
    /// recorded, none before and none after a FAULT. With per-caller
    /// isolation it is the template of every caller's sandbox, which are
    /// named [`Self::serving_names`].
    pub fn serving_sandbox(&self) -> Option<&SandboxSpec> {
        match self.phase {
            Phase::Closed => self.request().map(|r| &r.sandbox),
            _ => None,
        }
    }

    /// The names of the serving sandboxes, in caller order (one without
    /// per-caller isolation); empty before CLOSED and after a FAULT. Only
    /// they are routed by the endpoint.
    pub fn serving_names(&self) -> Vec<String> {
        match (self.phase, self.request()) {
            (Phase::Closed, Some(r)) => r.sandbox_names(),
            _ => Vec::new(),
        }
    }

    /// The spec of serving sandbox `name` (with per-caller isolation the
    /// template), if `name` is one of [`Self::serving_names`].
    pub fn serving_spec(&self, name: &str) -> Option<&SandboxSpec> {
        let spec = self.serving_sandbox()?;
        self.serving_names()
            .iter()
            .any(|n| n == name)
            .then_some(spec)
    }

    /// True if `name` is a serving sandbox.
    pub fn is_serving(&self, name: &str) -> bool {
        self.serving_spec(name).is_some()
    }

    /// True if the admitted request isolates callers
    /// ([`DeployRequest::is_per_caller`]).
    pub fn is_per_caller(&self) -> bool {
        self.request().is_some_and(DeployRequest::is_per_caller)
    }

    /// With per-caller isolation, the serving sandbox of caller `key`: once
    /// CLOSED is recorded, never after a FAULT, `None` for a key that is
    /// not a caller and always `None` without per-caller isolation.
    pub fn sandbox_of(&self, key: &[u8; PUBLIC_KEY_LEN]) -> Option<String> {
        if !self.is_closed() {
            return None;
        }
        self.request()?.sandbox_of(key)
    }

    /// The caller keys of the deployment, in request order, once CLOSED is
    /// recorded; none before and none after a FAULT. In restricted mode they
    /// are everyone who may call (the owner key only if the request lists
    /// it). They cannot be revoked before reboot.
    pub fn callers(&self) -> Vec<[u8; PUBLIC_KEY_LEN]> {
        if !self.is_closed() {
            return Vec::new();
        }
        self.request()
            .into_iter()
            .flat_map(|r| &r.callers)
            .filter_map(|c| <[u8; PUBLIC_KEY_LEN]>::try_from(c.as_slice()).ok())
            .collect()
    }

    /// True if an `/agent/*` call or session signed with `key` is
    /// authorized: in restricted mode exactly when `key` is one of
    /// [`Self::callers`] (so only once CLOSED is recorded; the owner key has
    /// no call right unless listed). Public mode takes no signatures, so no
    /// key is "allowed" (the endpoint ignores signature headers there).
    /// False after a FAULT.
    pub fn call_key_allowed(&self, key: &[u8; PUBLIC_KEY_LEN]) -> bool {
        if self.is_faulted() {
            return false;
        }
        match self.access() {
            Some(AccessMode::Restricted) => self.callers().contains(key),
            Some(AccessMode::Public) | None => false,
        }
    }

    /// The ledger part of the `live` mask ([`LiveMask`]): the admitted
    /// sandbox and IMAGE's image ID, once both are recorded. attestd sets
    /// `supervisor_image_id` itself.
    pub fn live_mask(&self) -> LiveMask {
        let mut mask = LiveMask::default();
        if let (Some(req), Some(image)) = (self.request(), &self.image) {
            for name in req.sandbox_names() {
                mask.sandbox_images.insert(name, image.image_id.clone());
            }
        }
        mask
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::bytes::Base64Bytes;
    use crate::common::Writer;
    use crate::deploy::format_sha256_ref;
    use crate::deploy::tests::sample_request;
    use crate::encoding::sha256;
    use crate::events::ResourcesReadback;
    use crate::events::tests::{sandbox_readback, settings_global};
    use crate::events::{CLOSED_DESTROYED, EndpointKeyBody};
    use crate::keys::tests::{public_key, signing_key};
    use crate::live::{LiveContainer, LiveUnits};
    use ed25519_dalek::Signer;
    use serde_json::json;

    pub(crate) const NOT_AFTER: u64 = 1_760_086_400;
    const GATEWAY_VERSION: &str = "openshell-gateway 0.1.3+g8719fc9";
    const UNIT: &str = "0123456789abcdef0123456789abcdef";

    pub(crate) fn supervisor_image() -> String {
        format!("sha256:{}", "5".repeat(64))
    }

    /// [`sample_request`] in `access` mode; in restricted mode its one
    /// caller is the owner key (an owner-only deployment).
    pub(crate) fn request(access: AccessMode) -> DeployRequest {
        let callers = match access {
            AccessMode::Restricted => vec![Base64Bytes(public_key(1).to_vec())],
            AccessMode::Public => Vec::new(),
        };
        DeployRequest {
            access,
            callers,
            ..sample_request()
        }
    }

    pub(crate) fn sign(req: &DeployRequest) -> SignedDeployRequest {
        let sig = signing_key(1).sign(&deploy_signing_message(req).unwrap());
        SignedDeployRequest {
            request: req.clone(),
            signature_b64: Base64Bytes(sig.to_bytes().to_vec()),
        }
    }

    pub(crate) fn admit_body(req: &DeployRequest) -> EventBody {
        let signed = sign(req);
        EventBody::Admit(Box::new(AdmitBody {
            request_sha256: req.digest().unwrap(),
            request: req.clone(),
            signature_b64: signed.signature_b64,
        }))
    }

    /// The image ID IMAGE records for `req`: a fixed one for an upload.
    pub(crate) fn image_id_for(_req: &DeployRequest) -> String {
        format_sha256_ref(&sha256(b"id-agent"))
    }

    /// The tests' stand-in for `vopenshell_policy_check::include_workdir_effective`,
    /// which this crate cannot depend on: `include_workdir` is in effect
    /// unless the policy says `include_workdir: false`, and a policy that
    /// holds `!unparsable` does not parse.
    pub(crate) fn test_include_workdir(yaml: &str) -> std::result::Result<bool, String> {
        if yaml.contains("!unparsable") {
            return Err("the policy does not parse".into());
        }
        Ok(!yaml.contains("include_workdir: false"))
    }

    /// An empty tracker with [`test_include_workdir`].
    pub(crate) fn test_tracker() -> LedgerTracker {
        LedgerTracker::new().with_include_workdir_rule(test_include_workdir)
    }

    /// Builds legal ledgers event by event and keeps the tracker in step.
    pub(crate) struct Harness {
        pub(crate) tracker: LedgerTracker,
        pub(crate) bodies: Vec<EventBody>,
    }

    impl Harness {
        pub(crate) fn boot(access: AccessMode) -> Self {
            let mut h = Self {
                tracker: test_tracker(),
                bodies: Vec::new(),
            };
            h.ok(EventBody::Genesis(crate::events::tests::genesis()));
            h.ok(EventBody::OwnerKey(OwnerKeyBody {
                owner_pubkey_b64: Base64Bytes(public_key(1).to_vec()),
                access,
            }));
            h.ok(EventBody::EndpointKey(EndpointKeyBody {
                spki_sha256: sha256(b"spki"),
            }));
            h.ok(EventBody::GatewayReady(GatewayReadyBody {
                gateway_version: GATEWAY_VERSION.into(),
                gateway_toml_sha256: sha256(b"gateway.toml"),
                ca_cert_sha256: Digest32([4; 32]),
                ca_key_destroyed: true,
                provision_cert_sha256: Digest32([6; 32]),
                provision_cert_not_after: NOT_AFTER,
            }));
            h
        }

        /// Applies a body that must be accepted.
        pub(crate) fn ok(&mut self, body: EventBody) {
            if let Err(e) = self.tracker.apply(&body) {
                panic!("{} refused: {e}", body.kind());
            }
            self.bodies.push(body);
        }

        /// Applies a body that must be refused with `want` in the error, and
        /// checks the tracker is unchanged.
        pub(crate) fn refused(&mut self, body: &EventBody, want: &str) {
            let before = self.tracker.clone();
            let e = self.tracker.apply(body).unwrap_err().to_string();
            assert!(e.contains(want), "{}: want {want:?} in {e:?}", body.kind());
            assert_eq!(self.tracker, before, "a refused event changed the tracker");
        }

        pub(crate) fn image_body(&self, req: &DeployRequest) -> EventBody {
            EventBody::Image(ImageBody {
                image_id: image_id_for(req),
                repo_digests: vec![],
            })
        }

        /// The container IDs of entry `i` (0-based) of a READBACK: `a…`
        /// and `b…` for the first, then `c…`/`d…`, `e…`/`f…`, ….
        pub(crate) fn container_ids(i: usize) -> (String, String) {
            let hex = b"abcdef0123456789";
            let w = hex[(2 * i) % 16] as char;
            let s = hex[(2 * i + 1) % 16] as char;
            (w.to_string().repeat(64), s.to_string().repeat(64))
        }

        /// One sandbox read back as `req` admits it, named `name`, with
        /// containers `(w, sup)`.
        pub(crate) fn sandbox_entry(
            &self,
            req: &DeployRequest,
            name: &str,
            w: &str,
            sup: &str,
        ) -> SandboxReadback {
            let image_id = self.tracker.image().unwrap().image_id.clone();
            let mut sb = sandbox_readback(name, w, sup, &image_id);
            sb.supervisor_image_id = supervisor_image();
            sb.services = req
                .sandbox
                .services
                .iter()
                .map(ServiceReadback::expected)
                .collect();
            sb.workload.resources = req
                .sandbox
                .resources
                .as_ref()
                .map(|r| ResourcesReadback::expected(r, TEST_PIDS_LIMIT));
            if req.is_per_caller() {
                for m in &mut sb.workload.mounts {
                    m.volume = Some(format!("vol-{name}-{}", m.destination.len()));
                }
            }
            sb
        }

        /// The `live` containers of `entries`: each one's workload and
        /// supervisor.
        pub(crate) fn live_of(entries: &[SandboxReadback]) -> LiveState {
            let entry = |id: &str, role: ContainerRole, image: &str, name: &str| LiveContainer {
                id: id.into(),
                name: format!("{role}-{name}"),
                running: true,
                started_at: "2026-10-07T00:00:00.000000000Z".into(),
                restart_count: 0,
                image_id: image.into(),
                role,
                owner: name.into(),
            };
            let mut containers = Vec::new();
            for sb in entries {
                containers.push(entry(
                    &sb.workload_container_id,
                    ContainerRole::Workload,
                    &sb.workload.image_id,
                    &sb.sandbox,
                ));
                containers.push(entry(
                    &sb.supervisor_container_id,
                    ContainerRole::Supervisor,
                    &sb.supervisor_image_id,
                    &sb.sandbox,
                ));
            }
            let mut live = LiveState {
                containers,
                units: LiveUnits {
                    dockerd: UNIT.into(),
                    openshell_gateway: UNIT.into(),
                    vopenshell_guest: UNIT.into(),
                },
            };
            live.normalize();
            live
        }

        /// A READBACK of `entries` (the first is `sandbox`), with their
        /// `live`.
        pub(crate) fn readback_of(entries: Vec<SandboxReadback>) -> EventBody {
            let live = Self::live_of(&entries);
            let mut it = entries.into_iter();
            let sandbox = it.next().unwrap();
            EventBody::Readback(Box::new(ReadbackBody {
                settings_global: settings_global(),
                sandbox,
                live,
                more_sandboxes: it.collect(),
            }))
        }

        /// The entries of the READBACK of `req`: one per sandbox name.
        pub(crate) fn readback_entries(&self, req: &DeployRequest) -> Vec<SandboxReadback> {
            req.sandbox_names()
                .iter()
                .enumerate()
                .map(|(i, name)| {
                    let (w, sup) = Self::container_ids(i);
                    self.sandbox_entry(req, name, &w, &sup)
                })
                .collect()
        }

        pub(crate) fn readback_body(&self, req: &DeployRequest) -> EventBody {
            Self::readback_of(self.readback_entries(req))
        }

        pub(crate) fn closed_body(&self) -> EventBody {
            let rb = self.tracker.readback().unwrap();
            EventBody::Closed(Box::new(ClosedBody {
                destroyed: CLOSED_DESTROYED.iter().map(|s| s.to_string()).collect(),
                admin_rpc_without_cert_refused: true,
                server_cert_as_client_refused: true,
                sandbox: rb.sandbox.state().unwrap(),
                settings_global_sha256: rb.settings_global_sha256().unwrap(),
                more_sandboxes: rb
                    .more_sandboxes
                    .iter()
                    .map(|sb| sb.state().unwrap())
                    .collect(),
            }))
        }

        /// Runs the whole deployment of `req`: ADMIT, IMAGE, READBACK and
        /// CLOSED.
        pub(crate) fn deploy(&mut self, req: &DeployRequest) {
            self.ok(admit_body(req));
            let b = self.image_body(req);
            self.ok(b);
            let b = self.readback_body(req);
            self.ok(b);
            let b = self.closed_body();
            self.ok(b);
        }

        /// The ledger events of every applied body.
        pub(crate) fn events(&self) -> Vec<LedgerEvent> {
            self.bodies
                .iter()
                .enumerate()
                .map(|(i, b)| LedgerEvent::new(i as u64, b.kind(), b.to_value().unwrap()).unwrap())
                .collect()
        }
    }

    fn fault(writer: Writer) -> EventBody {
        EventBody::Fault(FaultBody {
            writer,
            reason: "deploy failed".into(),
        })
    }

    /// The ledger replays to the same tracker the harness built.
    fn replays_identically(h: &Harness) {
        let parsed = parse_ledger_with(&h.events(), test_tracker()).unwrap();
        assert_eq!(parsed.tracker, h.tracker);
        assert_eq!(parsed.bodies, h.bodies);
        assert_eq!(parsed.outcome.phase, h.tracker.phase());
        assert_eq!(parsed.outcome.ledger_bytes, h.tracker.ledger_bytes());
    }

    #[test]
    fn one_deployment_upload() {
        let mut h = Harness::boot(AccessMode::Restricted);
        assert!(h.tracker.deploy_open());
        assert_eq!(h.tracker.phase(), Phase::GatewayReady);
        let req = request(AccessMode::Restricted);
        h.ok(admit_body(&req));
        assert!(!h.tracker.deploy_open() && h.tracker.phase().is_deploying());
        assert_eq!(h.tracker.request(), Some(&req));
        assert_eq!(h.tracker.serving_sandbox(), None);
        let b = h.image_body(&req);
        h.ok(b);
        assert_eq!(
            h.tracker.live_mask().sandbox_images["demo"],
            image_id_for(&req)
        );
        let b = h.readback_body(&req);
        h.ok(b);
        assert_eq!(h.tracker.serving_sandbox(), None, "not before CLOSED");
        assert!(!h.tracker.is_serving("demo"));
        let b = h.closed_body();
        h.ok(b);
        assert_eq!(h.tracker.phase(), Phase::Closed);
        assert!(h.tracker.is_closed() && !h.tracker.deploy_open());
        assert_eq!(h.tracker.serving_sandbox(), Some(&req.sandbox));
        assert!(h.tracker.is_serving("demo") && !h.tracker.is_serving("other"));
        assert_eq!(h.tracker.event_count(), 8);
        assert_eq!(
            h.tracker.readback_live(),
            Some(&h.tracker.readback().unwrap().live)
        );
        assert_eq!(
            h.tracker.closed().unwrap().sandbox,
            *h.tracker.readback_state().unwrap()
        );
        replays_identically(&h);
        // A tracker without the include_workdir rule refuses the READBACK.
        let e = parse_ledger(&h.events()).unwrap_err().to_string();
        assert!(e.contains("has no include_workdir rule"), "{e}");
    }

    /// One deployment per boot: ADMIT is refused in every phase after
    /// GATEWAY_READY, by the phase machine, at append and in a dry run.
    #[test]
    fn admit_only_from_gateway_ready() {
        let req = request(AccessMode::Restricted);
        let mut h = Harness::boot(AccessMode::Restricted);
        h.tracker.dry_run_admit(&sign(&req)).unwrap();
        let steps: [fn(&Harness, &DeployRequest) -> EventBody; 4] = [
            |_, r| admit_body(r),
            |h, r| h.image_body(r),
            |h, r| h.readback_body(r),
            |h, _| h.closed_body(),
        ];
        for step in steps {
            let b = step(&h, &req);
            h.ok(b);
            let phase = h.tracker.phase();
            h.refused(
                &admit_body(&req),
                &format!("event ADMIT is not allowed in phase {phase}"),
            );
            let e = h
                .tracker
                .dry_run_admit(&sign(&req))
                .unwrap_err()
                .to_string();
            assert!(e.contains("deploy is not open"), "{e}");
        }
        let e = h
            .tracker
            .dry_run_admit(&sign(&req))
            .unwrap_err()
            .to_string();
        assert!(e.contains("the boot's deployment is closed"), "{e}");
        h.ok(fault(Writer::Endpoint));
        h.refused(&admit_body(&req), "not allowed in phase faulted");
        let e = h
            .tracker
            .dry_run_admit(&sign(&req))
            .unwrap_err()
            .to_string();
        assert!(e.contains("the ledger has a FAULT"), "{e}");
        // Not open before GATEWAY_READY either.
        let mut t = LedgerTracker::new();
        t.apply(&EventBody::Genesis(crate::events::tests::genesis()))
            .unwrap();
        assert!(!t.deploy_open());
        let e = t.dry_run_admit(&sign(&req)).unwrap_err().to_string();
        assert!(e.contains("deploy is not open (phase genesis)"), "{e}");
    }

    /// No step may be skipped: READBACK needs IMAGE, CLOSED needs READBACK.
    #[test]
    fn steps_follow_in_order() {
        let req = request(AccessMode::Restricted);
        let mut full = Harness::boot(AccessMode::Restricted);
        full.deploy(&req);
        let readback = full.bodies[6].clone();
        let closed = full.bodies[7].clone();
        let mut h = Harness::boot(AccessMode::Restricted);
        h.refused(
            &full.image_body(&req),
            "IMAGE is not allowed in phase gateway_ready",
        );
        h.ok(admit_body(&req));
        h.refused(&readback, "READBACK is not allowed in phase admitted");
        h.refused(&closed, "CLOSED is not allowed in phase admitted");
        let b = h.image_body(&req);
        h.ok(b.clone());
        h.refused(&b, "IMAGE is not allowed in phase image_loaded");
        h.refused(&closed, "CLOSED is not allowed in phase image_loaded");
        h.ok(readback.clone());
        h.refused(&readback, "READBACK is not allowed in phase read_back");
        h.ok(closed);
        replays_identically(&h);
    }

    /// FAULT is accepted after CLOSED and ends the boot; nothing else
    /// follows CLOSED, and nothing at all follows a FAULT.
    #[test]
    fn fault_after_closed_and_nothing_else() {
        let req = request(AccessMode::Restricted);
        let mut h = Harness::boot(AccessMode::Restricted);
        h.deploy(&req);
        let ledger = h.bodies.clone();
        for b in &ledger {
            let kind = b.kind();
            h.refused(b, &format!("event {kind} is not allowed in phase closed"));
        }
        h.ok(fault(Writer::Endpoint));
        assert_eq!(h.tracker.phase(), Phase::Faulted);
        assert!(h.tracker.closed().is_some() && h.tracker.is_faulted());
        assert!(!h.tracker.is_closed());
        assert_eq!(h.tracker.serving_sandbox(), None);
        assert!(!h.tracker.deploy_open());
        assert!(h.tracker.callers().is_empty());
        assert!(!h.tracker.call_key_allowed(&public_key(1)));
        assert_eq!(h.tracker.event_count() as usize, MAX_LEDGER_EVENTS);
        replays_identically(&h);
        for b in ledger.iter().chain([&fault(Writer::Controller)]) {
            h.refused(b, "not allowed in phase faulted");
        }
    }

    #[test]
    fn fault_mid_deployment_closes_everything() {
        let mut r = request(AccessMode::Restricted);
        r.callers = vec![Base64Bytes(public_key(2).to_vec())];
        let mut h = Harness::boot(AccessMode::Restricted);
        h.ok(admit_body(&r));
        let b = h.image_body(&r);
        h.ok(b);
        h.ok(fault(Writer::Controller));
        assert_eq!(h.tracker.fault().unwrap().writer, Writer::Controller);
        assert_eq!(h.tracker.serving_sandbox(), None);
        assert!(!h.tracker.deploy_open());
        assert!(!h.tracker.call_key_allowed(&public_key(1)));
        assert!(!h.tracker.call_key_allowed(&public_key(2)));
        replays_identically(&h);
    }

    #[test]
    fn callers_become_effective_at_closed() {
        let mut r = request(AccessMode::Restricted);
        r.callers = vec![
            Base64Bytes(public_key(3).to_vec()),
            Base64Bytes(public_key(2).to_vec()),
        ];
        let mut h = Harness::boot(AccessMode::Restricted);
        h.ok(admit_body(&r));
        let b = h.image_body(&r);
        h.ok(b);
        let b = h.readback_body(&r);
        h.ok(b);
        assert!(
            h.tracker.callers().is_empty(),
            "not effective before CLOSED"
        );
        assert!(!h.tracker.call_key_allowed(&public_key(2)));
        assert!(
            !h.tracker.call_key_allowed(&public_key(1)),
            "the owner has no call right of its own"
        );
        let b = h.closed_body();
        h.ok(b);
        assert_eq!(h.tracker.callers(), vec![public_key(3), public_key(2)]);
        assert!(h.tracker.call_key_allowed(&public_key(2)));
        assert!(h.tracker.call_key_allowed(&public_key(3)));
        assert!(!h.tracker.call_key_allowed(&public_key(4)));
        assert!(
            !h.tracker.call_key_allowed(&public_key(1)),
            "the owner key, not listed, may not call after CLOSED either"
        );
        // An owner-only deployment lists the owner key; public mode: no keys.
        let mut p = Harness::boot(AccessMode::Restricted);
        p.deploy(&request(AccessMode::Restricted));
        assert_eq!(p.tracker.callers(), vec![public_key(1)]);
        assert!(p.tracker.call_key_allowed(&public_key(1)));
        assert!(!p.tracker.call_key_allowed(&public_key(2)));
        let p = Harness::boot(AccessMode::Public);
        assert!(!p.tracker.call_key_allowed(&public_key(1)));
    }

    #[test]
    fn admit_rules() {
        let mut h = Harness::boot(AccessMode::Restricted);
        let ok = request(AccessMode::Restricted);
        // Bound to another boot, another mode.
        let mut r = ok.clone();
        r.boot_id = BootId([0x22; 16]);
        h.refused(&admit_body(&r), "another boot");
        let mut r = ok.clone();
        r.access = AccessMode::Public;
        h.refused(&admit_body(&r), "access mode public");
        // A bad signature (another key), a tampered request, a digest that
        // does not match.
        let mut b = admit_body(&ok);
        if let EventBody::Admit(a) = &mut b {
            a.signature_b64 = Base64Bytes(
                signing_key(9)
                    .sign(&deploy_signing_message(&ok).unwrap())
                    .to_bytes()
                    .to_vec(),
            );
        }
        h.refused(&b, "does not verify against OWNER_KEY");
        let mut b = admit_body(&ok);
        if let EventBody::Admit(a) = &mut b {
            a.request.sandbox.services[0].port = 9090;
            a.request_sha256 = a.request.digest().unwrap();
        }
        h.refused(&b, "does not verify against OWNER_KEY");
        let mut b = admit_body(&ok);
        if let EventBody::Admit(a) = &mut b {
            a.request_sha256 = Digest32([1; 32]);
        }
        h.refused(&b, "request_sha256 does not match the request");
        // Too many callers, no caller in restricted mode, callers in public
        // mode: refused before anything is recorded.
        let mut r = ok.clone();
        r.callers.clear();
        h.refused(&admit_body(&r), "restricted mode needs at least one caller");
        let mut r = ok.clone();
        r.callers = (2..=34u8)
            .map(|l| Base64Bytes(public_key(l).to_vec()))
            .collect();
        h.refused(&admit_body(&r), "33 keys, limit is 32");
        let mut p = Harness::boot(AccessMode::Public);
        let mut r = request(AccessMode::Public);
        r.callers = vec![Base64Bytes(public_key(2).to_vec())];
        p.refused(&admit_body(&r), "access mode public takes no callers");
        // A request of another version, the earlier format 4 included.
        for v in [3, 4] {
            let mut r = ok.clone();
            r.version = v;
            h.refused(
                &admit_body(&r),
                &format!("unsupported version {v} (expected 5)"),
            );
        }
        // 32 distinct callers are accepted, the owner key among them.
        let mut r = ok;
        r.callers = (1..=32u8)
            .map(|l| Base64Bytes(public_key(l).to_vec()))
            .collect();
        h.tracker.dry_run_admit(&sign(&r)).unwrap();
        h.ok(admit_body(&r));
    }

    #[test]
    fn readback_rules() {
        let req = request(AccessMode::Restricted);
        let mut h = Harness::boot(AccessMode::Restricted);
        h.ok(admit_body(&req));
        let b = h.image_body(&req);
        h.ok(b);
        let good = match h.readback_body(&req) {
            EventBody::Readback(b) => *b,
            _ => unreachable!(),
        };
        let check = |h: &mut Harness, f: &dyn Fn(&mut ReadbackBody), want: &str| {
            let mut b = good.clone();
            f(&mut b);
            h.refused(&EventBody::Readback(Box::new(b)), want);
        };
        let w = good.sandbox.workload_container_id.clone();
        let sup = good.sandbox.supervisor_container_id.clone();
        check(
            &mut h,
            &|b| b.sandbox.sandbox = "other".into(),
            "the read-back is of sandbox other, not of the admitted sandbox demo",
        );
        check(
            &mut h,
            &|b| {
                let other = format!("sha256:{}", "9".repeat(64));
                b.sandbox.workload.image_id = other.clone();
                b.live.containers.iter_mut().for_each(|c| {
                    if c.role == ContainerRole::Workload {
                        c.image_id = other.clone();
                    }
                });
            },
            "not the IMAGE record",
        );
        // An extra (unknown) container in live, a missing supervisor or
        // workload.
        check(
            &mut h,
            &|b| {
                let mut c = b.live.containers[0].clone();
                c.id = "f".repeat(64);
                b.live.containers.push(c);
                b.live.normalize();
            },
            "unaccounted [\"ffff",
        );
        for gone in [&sup, &w] {
            check(
                &mut h,
                &|b| b.live.containers.retain(|c| &c.id != gone),
                &format!("missing [\"{gone}\"]"),
            );
        }
        // Wrong classification of a container.
        let edit_c = |b: &mut ReadbackBody, id: &str, f: &dyn Fn(&mut LiveContainer)| {
            b.live
                .containers
                .iter_mut()
                .filter(|c| c.id == id)
                .for_each(f);
        };
        check(
            &mut h,
            &|b| edit_c(b, &w, &|c| c.owner = "two".into()),
            "expected workload of \"demo\"",
        );
        check(
            &mut h,
            &|b| {
                edit_c(b, &sup, &|c| {
                    c.image_id = format!("sha256:{}", "6".repeat(64))
                })
            },
            "expected supervisor",
        );
        check(
            &mut h,
            &|b| edit_c(b, &w, &|c| c.role = ContainerRole::Supervisor),
            "expected workload",
        );
        check(
            &mut h,
            &|b| {
                edit_c(b, &w, &|c| {
                    c.role = ContainerRole::Unknown;
                    c.owner.clear();
                    c.image_id = crate::live::UNKNOWN_IMAGE_ID.into();
                })
            },
            "shown as unknown",
        );
        // The two container IDs swapped between the record and live.
        check(
            &mut h,
            &|b| {
                b.sandbox.workload_container_id = sup.clone();
                b.sandbox.workload.container_id = sup.clone();
                b.sandbox.supervisor_container_id = w.clone();
            },
            "is shown as",
        );
        // Not running, not normalized, a unit not running.
        check(
            &mut h,
            &|b| b.live.containers[0].running = false,
            "not running",
        );
        check(&mut h, &|b| b.live.containers.reverse(), "not sorted");
        check(
            &mut h,
            &|b| b.live.units.dockerd.clear(),
            "dockerd is not running",
        );
        // Routes.
        check(
            &mut h,
            &|b| b.sandbox.services[1].target_port = 7682,
            "the services of demo read back as [\"\" -> 8080 (strip), \"term\" -> 7682 (strip)], not the admitted routes [\"\" -> 8080 (strip), \"term\" -> 7681 (strip)]",
        );
        check(
            &mut h,
            &|b| b.sandbox.services[0].authorization_mode = "bearer_passthrough".into(),
            "\"\" -> 8080 (bearer_passthrough)",
        );
        check(
            &mut h,
            &|b| {
                b.sandbox.services.pop();
            },
            "not the admitted routes",
        );
        check(
            &mut h,
            &|b| b.sandbox.services.clear(),
            "not the admitted routes",
        );
        check(
            &mut h,
            &|b| {
                b.sandbox.services.push(ServiceReadback {
                    name: "zz".into(),
                    target_port: 1,
                    authorization_mode: "strip".into(),
                })
            },
            "not the admitted routes",
        );
        // include_workdir is in effect for the policy, so the workspace root
        // must be recorded.
        check(
            &mut h,
            &|b| b.sandbox.workspace_root = None,
            "the read-back of demo has no workspace root, but include_workdir is in effect for its policy",
        );
        // A tracker without the rule cannot check it and refuses the
        // READBACK; with the rule, the same tracker accepts it.
        let rule = h.tracker.include_workdir;
        h.tracker.include_workdir = None;
        h.refused(
            &EventBody::Readback(Box::new(good.clone())),
            "the workspace root of demo cannot be checked: this ledger tracker has no include_workdir rule",
        );
        h.tracker.include_workdir = rule;
        h.ok(EventBody::Readback(Box::new(good)));
        replays_identically(&h);
    }

    /// The PIDs limit the test read-backs record (upstream's default
    /// `sandbox_pids_limit`).
    pub(crate) const TEST_PIDS_LIMIT: i64 = 2048;

    /// The resource limits of a READBACK body.
    fn vopenshell_limits_none() -> crate::deploy::SandboxResources {
        crate::deploy::SandboxResources {
            cpu_millis: None,
            memory_bytes: None,
        }
    }

    fn resources_of(b: &mut EventBody) -> &mut Option<ResourcesReadback> {
        match b {
            EventBody::Readback(rb) => &mut rb.sandbox.workload.resources,
            _ => unreachable!(),
        }
    }

    /// A READBACK records resource limits exactly when the spec declares
    /// them, equal to the signed CPU and memory limits (an undeclared one
    /// reads back as 0) and with a positive PIDs limit.
    #[test]
    fn readback_resources() {
        let limited = |cpu_millis: Option<u32>, memory_bytes: Option<u64>| {
            let mut r = request(AccessMode::Restricted);
            r.sandbox.resources = Some(crate::deploy::SandboxResources {
                cpu_millis,
                memory_bytes,
            });
            r
        };
        let start = |r: &DeployRequest| {
            let mut h = Harness::boot(AccessMode::Restricted);
            h.ok(admit_body(r));
            let b = h.image_body(r);
            h.ok(b);
            h
        };

        // Both limits: the matching read-back is accepted and replays.
        let r = limited(Some(1500), Some(512 << 20));
        let mut h = start(&r);
        let good = h.readback_body(&r);
        assert_eq!(
            resources_of(&mut good.clone()).unwrap(),
            ResourcesReadback {
                nano_cpus: 1_500_000_000,
                memory_bytes: 536_870_912,
                pids_limit: TEST_PIDS_LIMIT,
                cgroup: crate::events::CgroupLimits {
                    cpu_quota: 150_000,
                    cpu_period: 100_000,
                    memory_max: 536_870_912,
                    pids_max: TEST_PIDS_LIMIT,
                },
            }
        );
        // The cgroup must agree with the Docker values: another CPU ratio,
        // `max` CPU or memory, memory above the limit or rounded down by a
        // page size or more, another PIDs limit.
        let cg = |f: &dyn Fn(&mut crate::events::CgroupLimits)| {
            let mut b = good.clone();
            f(&mut resources_of(&mut b).as_mut().unwrap().cgroup);
            b
        };
        h.refused(
            &cg(&|c| c.cpu_quota = 100_000),
            "the workload of demo: cgroup cpu.max 100000 100000 is not NanoCpus 1500000000",
        );
        h.refused(
            &cg(&|c| c.cpu_quota = -1),
            "cgroup cpu.max max 100000 is not NanoCpus",
        );
        h.refused(&cg(&|c| c.cpu_period = 0), "is not NanoCpus 1500000000");
        h.refused(
            &cg(&|c| c.memory_max = -1),
            "cgroup memory.max max is not the memory limit 536870912",
        );
        h.refused(
            &cg(&|c| c.memory_max = 536_870_912 + 4096),
            "is not the memory limit",
        );
        h.refused(
            &cg(&|c| c.memory_max = 536_870_912 - 65_536),
            "is not the memory limit",
        );
        h.refused(
            &cg(&|c| c.pids_max = -1),
            "cgroup pids.max max is not the PIDs limit 2048",
        );
        // Same ratio with another period, and memory rounded down to a
        // page, are accepted.
        let mut h2 = start(&r);
        h2.ok(cg(&|c| {
            c.cpu_quota = 15_000;
            c.cpu_period = 10_000;
            c.memory_max = 536_870_912;
        }));
        // Missing, or each value different.
        let mut b = good.clone();
        *resources_of(&mut b) = None;
        h.refused(
            &b,
            "the read-back of demo records no resource limits; the admitted limits are CPU 1500 millicores, memory 536870912 bytes (512 MiB)",
        );
        let mut b = good.clone();
        resources_of(&mut b).as_mut().unwrap().nano_cpus = 1_000_000_000;
        h.refused(
            &b,
            "the workload of demo reads back with CPU 1000 millicores (NanoCpus 1000000000), memory 536870912 bytes (512 MiB), PIDs limit 2048 (gateway-wide), not the admitted CPU 1500 millicores",
        );
        let mut b = good.clone();
        resources_of(&mut b).as_mut().unwrap().memory_bytes = 0;
        h.refused(
            &b,
            "memory not limited, PIDs limit 2048 (gateway-wide), not the admitted",
        );
        // No PIDs limit.
        for pids in [0, -1] {
            let mut b = good.clone();
            resources_of(&mut b).as_mut().unwrap().pids_limit = pids;
            h.refused(&b, "the workload of demo reads back with no PIDs limit");
        }
        h.ok(good);
        replays_identically(&h);

        // CPU only: the memory limit must read back as 0 (not limited),
        // and the cgroup's memory.max as max.
        let r = limited(Some(250), None);
        let mut h = start(&r);
        let good = h.readback_body(&r);
        let mut b = good.clone();
        resources_of(&mut b).as_mut().unwrap().cgroup.memory_max = 1 << 30;
        h.refused(
            &b,
            "cgroup memory.max 1073741824 limits a container with no memory limit",
        );
        let mut b = good.clone();
        resources_of(&mut b).as_mut().unwrap().memory_bytes = 1 << 30;
        h.refused(
            &b,
            "not the admitted CPU 250 millicores, memory not limited",
        );
        h.ok(good);

        // No limits declared: none may be recorded.
        let r = request(AccessMode::Restricted);
        let mut h = start(&r);
        let good = h.readback_body(&r);
        let mut b = good.clone();
        *resources_of(&mut b) = Some(ResourcesReadback::expected(
            &vopenshell_limits_none(),
            TEST_PIDS_LIMIT,
        ));
        h.refused(
            &b,
            "the read-back of demo records resource limits, but its spec declares none",
        );
        h.ok(good);
    }

    #[test]
    fn readback_workspace_root_follows_the_policy() {
        // include_workdir: false: no workspace root may be recorded.
        let mut req = request(AccessMode::Restricted);
        req.sandbox.policy_yaml =
            "version: 1\nfilesystem_policy:\n  include_workdir: false\n".into();
        let mut h = Harness::boot(AccessMode::Restricted);
        h.ok(admit_body(&req));
        let b = h.image_body(&req);
        h.ok(b);
        let with_root = h.readback_body(&req);
        h.refused(
            &with_root,
            "the read-back of demo records the workspace root \"/sandbox\", but its policy sets include_workdir: false",
        );
        let mut b = with_root;
        if let EventBody::Readback(rb) = &mut b {
            rb.sandbox.workspace_root = None;
        }
        h.ok(b);
        replays_identically(&h);

        // A policy the rule cannot read is refused at READBACK.
        let mut req = request(AccessMode::Restricted);
        req.sandbox.policy_yaml = "version: 1\n# !unparsable\n".into();
        let mut h = Harness::boot(AccessMode::Restricted);
        h.ok(admit_body(&req));
        let b = h.image_body(&req);
        h.ok(b);
        let b = h.readback_body(&req);
        h.refused(
            &b,
            "whether the policy of demo includes the working directory cannot be decided: the policy does not parse",
        );
    }

    #[test]
    fn closed_rules() {
        let req = request(AccessMode::Restricted);
        let mut h = Harness::boot(AccessMode::Restricted);
        h.ok(admit_body(&req));
        let b = h.image_body(&req);
        h.ok(b);
        let b = h.readback_body(&req);
        h.ok(b);
        let good = match h.closed_body() {
            EventBody::Closed(b) => *b,
            _ => unreachable!(),
        };
        let check = |h: &mut Harness, f: &dyn Fn(&mut ClosedBody), want: &str| {
            let mut b = good.clone();
            f(&mut b);
            h.refused(&EventBody::Closed(Box::new(b)), want);
        };
        // The sandbox state must equal READBACK's.
        check(
            &mut h,
            &|b| b.sandbox.admission.config_revision += 1,
            "sandbox demo changed since its READBACK (admission)",
        );
        check(
            &mut h,
            &|b| b.sandbox.admission.state = "rejected".into(),
            "sandbox demo changed since its READBACK (admission)",
        );
        check(
            &mut h,
            &|b| b.sandbox.effective_policy_sha256 = Digest32([9; 32]),
            "sandbox demo changed since its READBACK (effective policy)",
        );
        check(
            &mut h,
            &|b| b.sandbox.settings_sha256 = Digest32([9; 32]),
            "sandbox demo changed since its READBACK (settings)",
        );
        check(
            &mut h,
            &|b| b.sandbox.services_sha256 = sha256(b"[]"),
            "sandbox demo changed since its READBACK (service routes)",
        );
        check(
            &mut h,
            &|b| {
                b.sandbox.effective_policy_sha256 = Digest32([9; 32]);
                b.sandbox.settings_sha256 = Digest32([9; 32]);
                b.sandbox.services_sha256 = Digest32([9; 32]);
            },
            "sandbox demo changed since its READBACK (effective policy, settings and service routes)",
        );
        check(
            &mut h,
            &|b| b.sandbox.sandbox = "other".into(),
            "the state is of sandbox \"other\", not of the read-back sandbox demo",
        );
        // The global settings must equal READBACK's.
        check(
            &mut h,
            &|b| {
                b.settings_global_sha256 =
                    sha256(&canonical_bytes(&json!({"settings": {}})).unwrap())
            },
            "the global settings changed since READBACK",
        );
        // The destroyed list and the probes (body rules).
        for destroyed in [
            vec![],
            vec!["provision-cli-home", "provision-client-key-file"],
            vec![
                "provision-client-key",
                "provision-cli-home",
                "provision-client-key-file",
            ],
        ] {
            check(
                &mut h,
                &|b| b.destroyed = destroyed.iter().map(|s| s.to_string()).collect(),
                "destroyed must be exactly",
            );
        }
        check(
            &mut h,
            &|b| b.admin_rpc_without_cert_refused = false,
            "both barrier probes must be true",
        );
        check(
            &mut h,
            &|b| b.server_cert_as_client_refused = false,
            "both barrier probes must be true",
        );
        h.ok(EventBody::Closed(Box::new(good)));
        replays_identically(&h);
    }

    /// Every event is within its kind's cap; FAULT counts against its
    /// event cap only.
    #[test]
    fn events_over_their_caps_are_refused() {
        // A boot event over its cap, at append and at replay.
        let mut t = test_tracker();
        let mut g = crate::events::tests::genesis();
        g.release_id = "r".repeat(crate::ledger::MAX_BOOT_BODY_BYTES);
        let big = EventBody::Genesis(g);
        let e = t.apply(&big).unwrap_err().to_string();
        assert!(e.starts_with("GENESIS body is "), "{e}");
        assert_eq!(t, test_tracker());
        let ev = LedgerEvent::new(0, EventKind::Genesis, big.to_value().unwrap()).unwrap();
        let e = parse_ledger(&[ev]).unwrap_err().to_string();
        assert!(e.ends_with("limit is 4096"), "{e}");
        // READBACK over what the sandbox can need, and over its kind's cap.
        let req = request(AccessMode::Restricted);
        let bound = readback_bound(&req.sandbox);
        assert_eq!(
            bound,
            2 * 11 + 64 * 1024 + 2 * 256 + 2 * 1024 + 320 + 2 * 1024
        );
        let mut h = Harness::boot(AccessMode::Restricted);
        h.ok(admit_body(&req));
        let b = h.image_body(&req);
        h.ok(b);
        let pad = |b: &EventBody, n: usize| {
            let mut b = b.clone();
            if let EventBody::Readback(rb) = &mut b {
                rb.sandbox.settings = json!({"settings": {"pad": "x".repeat(n)}});
            }
            b
        };
        let good = h.readback_body(&req);
        // `"pad":"..."` adds 8 bytes besides the filler.
        let n = (bound - good.canonical_len().unwrap() as u64 - 8) as usize;
        let at_bound = pad(&good, n);
        assert_eq!(at_bound.canonical_len().unwrap() as u64, bound);
        h.refused(
            &pad(&good, n + 1),
            &format!(
                "{} bytes exceed the {bound} bytes sandbox demo can need",
                bound + 1
            ),
        );
        let huge = pad(&good, MAX_READBACK_BODY_BYTES);
        h.refused(&huge, "READBACK body is ");
        h.ok(at_bound);
        // CLOSED repeats the padded settings' state.
        let b = h.closed_body();
        h.ok(b);
        // A FAULT whose reason escapes to six bytes per character is
        // accepted, and counted in no budget.
        let bytes = h.tracker.ledger_bytes();
        let f = EventBody::Fault(FaultBody {
            writer: Writer::Attestd,
            reason: "\u{1}".repeat(crate::events::MAX_FAULT_REASON_BYTES),
        });
        assert!(f.canonical_len().unwrap() > 6 * 1024);
        h.ok(f);
        assert_eq!(h.tracker.ledger_bytes(), bytes);
        replays_identically(&h);
    }

    #[test]
    fn largest_valid_readback_bound_fits_its_cap() {
        let mut spec = sample_request().sandbox;
        spec.policy_yaml = "x".repeat(MAX_POLICY_YAML_BYTES);
        spec.services = (0..MAX_SERVICES_PER_SANDBOX)
            .map(|i| crate::deploy::ServiceSpec {
                name: format!("s{i}"),
                ..crate::deploy::ServiceSpec::default_route(1)
            })
            .collect();
        assert!(readback_bound(&spec) <= MAX_READBACK_BODY_BYTES as u64);
        // The routes and the workspace root fit their parts, for 1 and 8
        // routes of the longest names and modes.
        let id = format!("sha256:{}", "1".repeat(64));
        for n in [1, MAX_SERVICES_PER_SANDBOX] {
            let mut sb = sandbox_readback("demo", &"a".repeat(64), &"b".repeat(64), &id);
            sb.services.clear();
            sb.workspace_root = None;
            let base = crate::canonical::to_canonical_vec(&sb).unwrap().len() as u64;
            sb.services = (0..n)
                .map(|i| ServiceReadback {
                    name: format!("{i}{}", "s".repeat(18)),
                    target_port: u16::MAX,
                    authorization_mode: "m".repeat(crate::events::MAX_AUTHORIZATION_MODE_BYTES),
                })
                .collect();
            sb.workspace_root = Some(format!(
                "/{}",
                "\"".repeat(crate::events::MAX_WORKSPACE_ROOT_BYTES - 1)
            ));
            let full = crate::canonical::to_canonical_vec(&sb).unwrap().len() as u64;
            let part = READBACK_SERVICE_BYTES * n as u64 + READBACK_WORKSPACE_ROOT_BYTES;
            assert!(full - base <= part, "{n} routes: {} > {part}", full - base);
        }
    }

    #[test]
    fn dry_run_matches_append() {
        let h = Harness::boot(AccessMode::Restricted);
        let r = request(AccessMode::Restricted);
        h.tracker.dry_run_admit(&sign(&r)).unwrap();
        // A short signature, another boot.
        let mut short = sign(&r);
        short.signature_b64 = Base64Bytes(vec![0; 63]);
        let e = h.tracker.dry_run_admit(&short).unwrap_err().to_string();
        assert!(e.contains("64 bytes"), "{e}");
        let mut other = r.clone();
        other.boot_id = BootId([0x22; 16]);
        let e = h
            .tracker
            .dry_run_admit(&sign(&other))
            .unwrap_err()
            .to_string();
        assert!(e.contains("another boot"), "{e}");
    }

    #[test]
    fn provision_cert_lifetime() {
        let h = Harness::boot(AccessMode::Restricted);
        h.tracker.check_provision_cert(NOT_AFTER - 1).unwrap();
        let e = h.tracker.check_provision_cert(NOT_AFTER).unwrap_err();
        assert!(e.to_string().contains("expired"), "{e}");
        assert!(LedgerTracker::new().check_provision_cert(0).is_err());
    }

    #[test]
    fn sequence_and_replay_errors() {
        let mut h = Harness::boot(AccessMode::Restricted);
        h.deploy(&request(AccessMode::Restricted));
        let mut events = h.events();
        // A tampered body is caught by replay (digest).
        events[5].body["image_id"] = json!(format!("sha256:{}", "0".repeat(64)));
        assert!(parse_ledger_with(&events, test_tracker()).is_err());
        // A body re-signed with a correct digest is caught by the tracker:
        // the workload no longer runs the IMAGE record.
        let mut events = h.events();
        let mut body = events[5].body.clone();
        body["image_id"] = json!(format!("sha256:{}", "0".repeat(64)));
        events[5] = LedgerEvent::new(5, EventKind::Image, body).unwrap();
        let e = parse_ledger_with(&events, test_tracker())
            .unwrap_err()
            .to_string();
        assert!(e.contains("not the IMAGE record"), "{e}");
        // apply_event checks seq.
        let mut t = LedgerTracker::new();
        assert!(t.apply_event(&h.events()[1]).is_err());
        // A ledger with a second ADMIT does not replay.
        let mut events = h.events();
        events.truncate(5);
        let again = events[4].body.clone();
        events.push(LedgerEvent::new(5, EventKind::Admit, again).unwrap());
        let e = parse_ledger_with(&events, test_tracker())
            .unwrap_err()
            .to_string();
        assert_eq!(e, "event ADMIT is not allowed in phase admitted");
    }

    // Per-caller isolation.

    /// A per-caller request with callers 2, 3 and 4 and both limits.
    pub(crate) fn per_caller_request() -> DeployRequest {
        let mut req = request(AccessMode::Restricted);
        req.callers = (2..=4u8)
            .map(|k| Base64Bytes(public_key(k).to_vec()))
            .collect();
        req.sandbox.resources = Some(crate::deploy::SandboxResources {
            cpu_millis: Some(500),
            memory_bytes: Some(256 << 20),
        });
        req.isolation = Some(crate::deploy::Isolation::PerCaller);
        req
    }

    /// The READBACK entries of `req`, changed by `f`.
    fn readback_with(
        h: &Harness,
        req: &DeployRequest,
        f: impl FnOnce(&mut Vec<SandboxReadback>),
    ) -> EventBody {
        let mut entries = h.readback_entries(req);
        f(&mut entries);
        Harness::readback_of(entries)
    }

    #[test]
    fn per_caller_deployment() {
        let req = per_caller_request();
        let mut h = Harness::boot(AccessMode::Restricted);
        h.ok(admit_body(&req));
        let b = h.image_body(&req);
        h.ok(b);
        let mask = h.tracker.live_mask();
        assert_eq!(
            mask.sandbox_images.keys().collect::<Vec<_>>(),
            ["demo-1", "demo-2", "demo-3"]
        );
        let b = h.readback_body(&req);
        h.ok(b);
        assert_eq!(h.tracker.readback_states().len(), 3);
        assert!(h.tracker.serving_names().is_empty(), "not before CLOSED");
        assert_eq!(h.tracker.sandbox_of(&public_key(2)), None);
        let b = h.closed_body();
        h.ok(b);
        assert!(h.tracker.is_per_caller());
        assert_eq!(h.tracker.serving_names(), ["demo-1", "demo-2", "demo-3"]);
        assert!(h.tracker.is_serving("demo-2") && !h.tracker.is_serving("demo"));
        assert_eq!(h.tracker.serving_spec("demo-3"), Some(&req.sandbox));
        // The signed callers order fixes the mapping.
        assert_eq!(
            h.tracker.sandbox_of(&public_key(2)).as_deref(),
            Some("demo-1")
        );
        assert_eq!(
            h.tracker.sandbox_of(&public_key(4)).as_deref(),
            Some("demo-3")
        );
        assert_eq!(
            h.tracker.sandbox_of(&public_key(1)),
            None,
            "owner is no caller"
        );
        assert_eq!(h.tracker.closed().unwrap().more_sandboxes.len(), 2);
        replays_identically(&h);
        // A FAULT ends every sandbox at once.
        h.ok(fault(Writer::Controller));
        assert!(h.tracker.serving_names().is_empty());
        assert_eq!(h.tracker.sandbox_of(&public_key(2)), None);
    }

    /// Shared mode has no sandbox_of and refuses extra lists.
    #[test]
    fn shared_mode_refuses_more_sandboxes() {
        let req = request(AccessMode::Restricted);
        let mut h = Harness::boot(AccessMode::Restricted);
        h.ok(admit_body(&req));
        let b = h.image_body(&req);
        h.ok(b);
        let extra = readback_with(&h, &req, |e| {
            let (w, s) = Harness::container_ids(1);
            let mut more = e[0].clone();
            more.workload_container_id = w.clone();
            more.workload.container_id = w;
            more.supervisor_container_id = s;
            e.push(more);
        });
        h.refused(
            &extra,
            "more_sandboxes is only allowed with per-caller isolation",
        );
        let b = h.readback_body(&req);
        h.ok(b);
        let mut closed = h.closed_body();
        if let EventBody::Closed(c) = &mut closed {
            c.more_sandboxes.push(c.sandbox.clone());
        }
        h.refused(
            &closed,
            "CLOSED repeats 2 sandbox states, READBACK recorded 1",
        );
        let b = h.closed_body();
        h.ok(b);
        assert_eq!(h.tracker.sandbox_of(&public_key(1)), None);
        assert_eq!(h.tracker.serving_names(), ["demo"]);
        // An explicit empty list does not re-encode.
        let mut v = h.bodies[6].to_value().unwrap();
        v["more_sandboxes"] = serde_json::json!([]);
        assert!(EventBody::from_event(EventKind::Readback, &v).is_err());
        let mut v = h.bodies[7].to_value().unwrap();
        v["more_sandboxes"] = serde_json::json!([]);
        assert!(EventBody::from_event(EventKind::Closed, &v).is_err());
    }

    #[test]
    fn per_caller_readback_rules() {
        let req = per_caller_request();
        let mut h = Harness::boot(AccessMode::Restricted);
        h.ok(admit_body(&req));
        let b = h.image_body(&req);
        h.ok(b);
        // Count.
        let b = readback_with(&h, &req, |e| {
            e.pop();
        });
        h.refused(
            &b,
            "the read-back has 2 sandboxes, the admitted request creates 3",
        );
        let b = readback_with(&h, &req, |e| {
            let (w, s) = Harness::container_ids(3);
            let extra = h.sandbox_entry(&req, "demo-4", &w, &s);
            e.push(extra);
        });
        h.refused(
            &b,
            "the read-back has 4 sandboxes, the admitted request creates 3",
        );
        // Order and names.
        let b = readback_with(&h, &req, |e| e.swap(1, 2));
        h.refused(
            &b,
            "the read-back is of sandbox demo-3, not of the admitted sandbox demo-2",
        );
        let b = readback_with(&h, &req, |e| e[0].sandbox = "demo".into());
        h.refused(&b, "not of the admitted sandbox demo-1");
        // A container read back for two sandboxes.
        let b = readback_with(&h, &req, |e| {
            let w = e[0].workload_container_id.clone();
            e[2].workload_container_id = w.clone();
            e[2].workload.container_id = w;
        });
        h.refused(&b, "is read back for more than one sandbox");
        let b = readback_with(&h, &req, |e| {
            e[1].supervisor_container_id = e[0].supervisor_container_id.clone();
        });
        h.refused(&b, "is read back for more than one sandbox");
        // A shared volume, writable or read-only.
        for ro in [false, true] {
            let b = readback_with(&h, &req, |e| {
                let shared = e[0].workload.mounts[0].volume.clone();
                for sb in e.iter_mut().take(2) {
                    sb.workload.mounts[0].volume = shared.clone();
                    sb.workload.mounts[0].read_only = ro;
                }
            });
            h.refused(&b, "is mounted by sandboxes demo-1 and demo-2");
        }
        // A volume without its name, any bind and other kinds.
        let b = readback_with(&h, &req, |e| e[2].workload.mounts[0].volume = None);
        h.refused(&b, "is read back without its name");
        let b = readback_with(&h, &req, |e| {
            e[1].workload.mounts.push(crate::events::MountSummary {
                kind: "bind".into(),
                destination: "/data".into(),
                read_only: true,
                source: Some("/srv/data".into()),
                volume: None,
            });
        });
        h.refused(&b, "sandbox demo-2 has a host bind mount at /data");
        let b = readback_with(&h, &req, |e| e[0].workload.mounts[0].kind = "npipe".into());
        h.refused(&b, "has a mount of kind \"npipe\"");
        // live must hold exactly the 2N containers, each with its owner.
        let mut b = h.readback_body(&req);
        if let EventBody::Readback(r) = &mut b {
            r.live.containers.retain(|c| c.owner != "demo-3");
        }
        h.refused(
            &b,
            "not exactly the workload and supervisor of the 3 sandboxes",
        );
        let mut b = h.readback_body(&req);
        if let EventBody::Readback(r) = &mut b {
            for c in &mut r.live.containers {
                if c.owner == "demo-2" {
                    c.owner = "demo-1".into();
                }
            }
            r.live.normalize();
        }
        h.refused(&b, "expected workload of \"demo-2\"");
        // Each entry is checked against the template like a single sandbox.
        let b = readback_with(&h, &req, |e| e[2].workload.resources = None);
        h.refused(&b, "the read-back of demo-3 records no resource limits");
        let b = readback_with(&h, &req, |e| e[1].services.pop().map(|_| ()).unwrap());
        h.refused(&b, "the services of demo-2 read back as");
        let b = h.readback_body(&req);
        h.ok(b);
        // CLOSED: every state, in order.
        let mut b = h.closed_body();
        if let EventBody::Closed(c) = &mut b {
            c.more_sandboxes.pop();
        }
        h.refused(&b, "CLOSED repeats 2 sandbox states, READBACK recorded 3");
        let mut b = h.closed_body();
        if let EventBody::Closed(c) = &mut b {
            c.more_sandboxes.swap(0, 1);
        }
        h.refused(
            &b,
            "the state is of sandbox \"demo-3\", not of the read-back sandbox demo-2",
        );
        let mut b = h.closed_body();
        if let EventBody::Closed(c) = &mut b {
            c.more_sandboxes[1].effective_policy_sha256 = Digest32([9; 32]);
        }
        h.refused(
            &b,
            "sandbox demo-3 changed since its READBACK (effective policy)",
        );
        let b = h.closed_body();
        h.ok(b);
    }

    /// The per-body rules of a single sandbox hold for every entry: a
    /// READBACK or CLOSED whose second or last entry alone is malformed is
    /// refused (a body that only the first entry's checks would catch).
    #[test]
    fn per_caller_body_rules_cover_every_entry() {
        let req = per_caller_request();
        let mut h = Harness::boot(AccessMode::Restricted);
        h.ok(admit_body(&req));
        let b = h.image_body(&req);
        h.ok(b);
        for i in [1, 2] {
            let b = readback_with(&h, &req, |e| {
                e[i].effective_policy_sha256 = Digest32([7; 32]);
            });
            h.refused(&b, "does not match its effective policy");
            let b = readback_with(&h, &req, |e| {
                e[i].workload_container_id = "9".repeat(64);
            });
            h.refused(&b, "differs from its workload projection");
            let b = readback_with(&h, &req, |e| {
                e[i].supervisor_image_id = "latest".into();
            });
            h.refused(&b, "supervisor_image_id of");
            let b = readback_with(&h, &req, |e| {
                e[i].admission.state = String::new();
            });
            h.refused(&b, "admission strings of");
            // The same bodies are refused when parsed from a ledger value.
            let mut v = readback_with(&h, &req, |e| {
                e[i].effective_policy_sha256 = Digest32([7; 32]);
            })
            .to_value()
            .unwrap();
            assert!(EventBody::from_event(EventKind::Readback, &v).is_err());
            v["more_sandboxes"] = serde_json::json!([]);
            assert!(EventBody::from_event(EventKind::Readback, &v).is_err());
        }
        let b = h.readback_body(&req);
        h.ok(b);
        for i in [0, 1] {
            let mut b = h.closed_body();
            if let EventBody::Closed(c) = &mut b {
                c.more_sandboxes[i].sandbox = "Not-A-Name".into();
            }
            h.refused(&b, "is not a sandbox name");
            let mut b = h.closed_body();
            if let EventBody::Closed(c) = &mut b {
                c.more_sandboxes[i].admission.policy_hash = "x".repeat(129);
            }
            h.refused(&b, "admission strings of");
        }
        let b = h.closed_body();
        h.ok(b);
    }

    /// Eight callers with the largest policy that fits: READBACK and CLOSED
    /// stay within their caps.
    #[test]
    fn per_caller_largest_fits() {
        let mut req = per_caller_request();
        req.callers = (2..=9u8)
            .map(|k| Base64Bytes(public_key(k).to_vec()))
            .collect();
        let one = readback_bound(&req.sandbox) - 2 * req.sandbox.policy_yaml.len() as u64;
        let room = (MAX_READBACK_BODY_BYTES as u64 / 8 - one) / 2;
        req.sandbox.policy_yaml = format!("version: 1\n# {}\n", "x".repeat(room as usize - 16));
        req.validate().unwrap();
        assert!(readback_bound_for(&req) <= MAX_READBACK_BODY_BYTES as u64);
        let mut h = Harness::boot(AccessMode::Restricted);
        h.deploy(&req);
        assert_eq!(h.tracker.serving_names().len(), 8);
        let closed = h.tracker.closed().unwrap();
        let len = EventBody::Closed(Box::new(closed.clone()))
            .canonical_len()
            .unwrap();
        assert!(len <= crate::ledger::MAX_CLOSED_BODY_BYTES, "{len}");
        replays_identically(&h);
    }
}
