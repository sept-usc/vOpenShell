// SPDX-License-Identifier: Apache-2.0

//! OpenShell runtime appraisal (pinned upstream commit, unmodified) of the
//! boot's one deployment and its one sandbox.
//!
//! The ledger has already replayed through
//! [`vopenshell_protocol::LedgerTracker`], so its rules hold (one ADMIT per
//! boot; IMAGE and READBACK bound to ADMIT; CLOSED's re-read of the sandbox
//! and the global settings equal to READBACK's). This module checks the runtime against the
//! caller's own inputs (owner key, access mode, expectations) and the
//! release manifest, and evidence-time `live` against the ledger.
//!
//! Claims produced (ids from [`crate::claim_ids`], each once):
//! - `gateway.ready`: GATEWAY_READY with `ca_key_destroyed`, the gateway
//!   version built from the manifest's `openshell_commit`
//!   (`+g<commit prefix>`), and the gateway.toml hash equal to the manifest
//!   artifact [`ARTIFACT_GATEWAY_TOML`] (the controller renders it from
//!   fixed paths and settings, so the publisher pins it);
//! - `deploy.admit`: ADMIT's signature valid for the expected owner key
//!   (`verify_strict`), the request bound to this boot and to the expected
//!   access mode, its digest equal to [`LocalPolicy::expected_deploy`] if
//!   set; the detail lists the vOpenShell policy admitted (sandbox, image
//!   source, routes, providers, caller count);
//! - the workload checks ([`WORKLOAD_CHECKS`]), once the deployment is
//!   closed (NOT CHECKED while it is in progress or after a FAULT):
//!   - `deploy.image`: IMAGE records the image the workload runs; equal
//!     to [`LocalPolicy::expected_image`] if set;
//!   - `policy.readback`: admission state `accepted`, a policy hash equal
//!     to the expectation if set, agent policy proposals off at global
//!     scope and for the sandbox ([`proposals_off`]), and the supervisor
//!     (the policy enforcer) running the image the manifest pins as
//!     [`ARTIFACT_SUPERVISOR_IMAGE`];
//!   - `policy.effective` ([`super::policy`]): READBACK's effective policy
//!     is ADMIT's policy YAML after OpenShell's conversion, plus only the
//!     supervisor's baseline paths and the rules of the admitted providers;
//!     the additions are listed in the detail; the YAML equals the expected
//!     policy if set;
//!   - `policy.landlock`: the Landlock path rules of
//!     `vopenshell-policy-check` on the admitted policy and the working
//!     directory READBACK records, with the assumption
//!     [`assumptions::IMAGE_NOT_CHECKED`];
//!   - `workload.confined` ([`confinement_problems`]);
//!   - `workload.resources`: the CPU and memory limits READBACK records for
//!     the workload container are the owner-signed ones (with a positive
//!     PIDs limit), and the container's own cgroup limits agree with them;
//!     a sandbox whose request signs none records none, and the claim says
//!     so;
//!   - `workload.live`: the workload and supervisor containers READBACK
//!     recorded are in evidence-time `live`, running, with the same start
//!     time, restart count (0 for the workload), role and image;
//!   - `routes.exposed`: the service routes read back are the admitted
//!     ones, and CLOSED re-read them unchanged;
//! - `deploy.closed`: CLOSED destroyed the provisioning identity, both
//!   barrier probes refused admin access without it, and its re-read of the
//!   sandbox and the global settings equals READBACK's. Its texts scope the
//!   provisioning certificate's `notAfter` to new admin connections
//!   ([`ids::NOT_AFTER_OPEN_CONNECTIONS`]). NOT CHECKED while the
//!   deployment is in progress;
//! - `live.matches_readback`: evidence-time `live` equals READBACK's
//!   exactly (any restart, new or removed container, or unit restart is
//!   FAIL), both records carry a well-formed InvocationID for every
//!   critical unit, and every container is accounted for by the ledger
//!   (the serving sandbox's workload and supervisor, with their role, owner
//!   and image; an unknown container is FAIL). NOT CHECKED while the
//!   deployment is in progress (never a relaxed comparison).
//!
//! For `Stage::PreDeploy` only these apply:
//! - `gateway.ready` (above);
//! - `live.predeploy`: evidence-time `live` lists no container at all (no
//!   OpenShell or unknown container; on the mock platform, none in the
//!   run's scope) and every critical unit has a running, well-formed
//!   InvocationID. Nothing is deployed yet, so any container is
//!   unaccounted for;
//! - `deploy.admit`, only when the caller expects something of the
//!   deployment ([`LocalPolicy::deployment_expectations`]), evaluated
//!   against the ledger as it is rather than ignored: nothing is deployed
//!   yet, so it fails.
//!
//! [`LocalPolicy::expected_deploy`]: crate::input::LocalPolicy::expected_deploy
//! [`LocalPolicy::expected_image`]: crate::input::LocalPolicy::expected_image
//! [`LocalPolicy::deployment_expectations`]: crate::input::LocalPolicy::deployment_expectations

use std::collections::BTreeMap;

use serde_json::Value;
use subtle::ConstantTimeEq;
use vopenshell_protocol::claims::roots;
use vopenshell_protocol::deploy::format_sha256_ref;
use vopenshell_protocol::endpoint_api::{AGENT_PREFIX, SERVICE_SEPARATOR};
use vopenshell_protocol::events::CLOSED_DESTROYED;
use vopenshell_protocol::live::check_invocation_id;
use vopenshell_protocol::{
    AccessMode, Claim, ClaimStatus, ClosedBody, ContainerRole, DeployRequest, ImageBody,
    ImageSource, LiveState, ReadbackBody, ReleaseManifest, SandboxReadback, SandboxState,
    ServiceReadback, ServiceSpec, WorkloadProjection,
};

use crate::claim_ids::{self as ids, assumptions};
use crate::evidence::ledger::{LedgerView, verify_admit_signature};
use crate::input::{LocalPolicy, RequestContext, Stage};

/// Inputs to the OpenShell runtime appraisal.
#[derive(Debug, Clone, Copy)]
pub struct RuntimeInput<'a> {
    /// The replayed, typed ledger.
    pub view: &'a LedgerView,
    /// Evidence-time `live`.
    pub live: &'a LiveState,
    /// Caller context (owner key, access mode, stage).
    pub request: &'a RequestContext,
    /// Local policy.
    pub policy: &'a LocalPolicy,
    /// The release manifest (pinned gateway.toml and supervisor image).
    pub reference: &'a ReleaseManifest,
}

/// Manifest artifact: SHA-256 of the gateway.toml the controller writes
/// with the appliance's defaults (`vopenshell-guest gateway-toml`).
pub const ARTIFACT_GATEWAY_TOML: &str = "gateway-toml";
/// Manifest artifact: the supervisor image ID (hex, without `sha256:`).
pub const ARTIFACT_SUPERVISOR_IMAGE: &str = "openshell-supervisor-image";

/// Roots of `deploy.admit`.
const ADMIT_ROOTS: &[&str] = &[roots::OWN, roots::LOC];
/// Roots of `deploy.closed`.
const CLOSED_ROOTS: &[&str] = &[roots::PUB, roots::PRB, roots::LOC];

const IMAGE_TITLE: &str = "The workload runs the admitted image";
const READBACK_TITLE: &str = "OpenShell accepted the sandbox's policy; proposals off; the policy enforcer runs the published supervisor image";
const EFFECTIVE_TITLE: &str = "The effective policy OpenShell reports is the owner-admitted policy, plus only the listed upstream additions";
const LANDLOCK_TITLE: &str = "Landlock grants no filesystem access beyond the admitted policy and the listed additions: hard_requirement, normalized paths, nothing beneath a read-write path, the working directory listed read-write";
const CONFINED_TITLE: &str = "Workload container is confined (no network, capabilities, host namespaces, devices or host binds)";
const RESOURCES_TITLE: &str =
    "Workload container runs with the owner-signed CPU and memory limits, if any";
const LIVE_TITLE: &str = "At evidence time the sandbox's workload and supervisor containers are the ones read back, unchanged";
const ROUTES_TITLE: &str = "The sandbox is reached only through the owner-declared service routes, as OpenShell reports them";

/// The workload checks (W1), in tree order: id, title and roots. Each is
/// produced once at stage deployed, as a check or as a placeholder.
pub const WORKLOAD_CHECKS: [(&str, &str, &[&str]); 8] = [
    (
        ids::DEPLOY_IMAGE,
        IMAGE_TITLE,
        &[roots::OWN, roots::PUB, roots::PRB],
    ),
    (
        ids::POLICY_READBACK,
        READBACK_TITLE,
        &[roots::PUB, roots::PRB, roots::LOC],
    ),
    (
        ids::POLICY_EFFECTIVE,
        EFFECTIVE_TITLE,
        &[roots::OWN, roots::PUB, roots::PRB, roots::LOC],
    ),
    (
        ids::POLICY_LANDLOCK,
        LANDLOCK_TITLE,
        &[roots::OWN, roots::PUB, roots::PRB, roots::LOC],
    ),
    (
        ids::WORKLOAD_CONFINED,
        CONFINED_TITLE,
        &[roots::PUB, roots::PRB, roots::LOC],
    ),
    (
        ids::WORKLOAD_RESOURCES,
        RESOURCES_TITLE,
        &[roots::OWN, roots::PUB, roots::PRB],
    ),
    (ids::WORKLOAD_LIVE, LIVE_TITLE, &[roots::PUB, roots::PRB]),
    (
        ids::ROUTES_EXPOSED,
        ROUTES_TITLE,
        &[roots::OWN, roots::PUB, roots::PRB],
    ),
];

/// Checks that `version` (`openshell-gateway --version`) names a clean
/// build of `commit`: a word ending in `+g<hex>`, with at least 7 lowercase
/// hex digits that start `commit` and nothing after them (a `.dirty` or
/// other suffix is refused).
pub fn gateway_version_matches(version: &str, commit: &str) -> bool {
    version.split_whitespace().any(|word| {
        word.rsplit_once("+g").is_some_and(|(_, hex)| {
            hex.len() >= 7
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                && commit.starts_with(hex)
        })
    })
}

/// A security option that turns off a confinement Docker applies by
/// default.
fn unconfined_option(opt: &str) -> bool {
    let o = opt.to_ascii_lowercase().replace(':', "=");
    o == "seccomp=unconfined"
        || o == "systempaths=unconfined"
        || o == "label=disable"
        || o.starts_with("seccomp=") && o != "seccomp=builtin"
}

/// True for an absolute path none of whose `/`-separated components is
/// `..` (checked by component, so a trailing `/..` is caught too).
fn clean_absolute(path: &str) -> bool {
    path.starts_with('/') && !path.split('/').any(|c| c == "..")
}

/// Why a workload projection is not confined; empty when it is.
///
/// Network mode `none`, `cap_drop` contains `ALL`, no `cap_add`, not
/// privileged, `no_new_privileges`, no host PID/IPC/UTS/user/cgroup
/// namespace, no devices or device requests, no `seccomp=unconfined` (or
/// other unconfined security option), no host bind mount at all (the pinned
/// OpenShell Docker driver creates none: its runtime material arrives on a
/// named volume, and user bind mounts are off unless gateway.toml enables
/// them, which the pinned gateway.toml does not), and only absolute mount
/// destinations without `..` components. AppArmor is not appraised
/// (the appliance runs the workload AppArmor-unconfined; listed as not
/// proven).
pub fn confinement_problems(w: &WorkloadProjection) -> Vec<String> {
    let mut out = Vec::new();
    if w.network_mode != "none" {
        out.push(format!("network mode is {:?}, not none", w.network_mode));
    }
    if !w.cap_drop.iter().any(|c| c.eq_ignore_ascii_case("ALL")) {
        out.push("cap_drop does not contain ALL".into());
    }
    if !w.cap_add.is_empty() {
        out.push(format!("capabilities added: {:?}", w.cap_add));
    }
    if w.privileged {
        out.push("the container is privileged".into());
    }
    if !w.no_new_privileges {
        out.push("no-new-privileges is not set".into());
    }
    let shared = |mode: &str| mode == "host" || mode.starts_with("container:");
    for (what, mode) in [
        ("PID", &w.pid_mode),
        ("IPC", &w.ipc_mode),
        ("UTS", &w.uts_mode),
        ("user", &w.userns_mode),
        ("cgroup", &w.cgroupns_mode),
    ] {
        if shared(mode) {
            out.push(format!("{what} namespace mode is {mode:?}"));
        }
    }
    if !w.devices.is_empty() {
        out.push(format!("host devices: {:?}", w.devices));
    }
    if !w.device_requests.is_empty() {
        out.push(format!("device requests: {:?}", w.device_requests));
    }
    for o in &w.security_opt {
        if unconfined_option(o) {
            out.push(format!("security option {o:?}"));
        }
    }
    for m in &w.mounts {
        if !clean_absolute(&m.destination) {
            out.push(format!(
                "mount destination {:?} is not an absolute path without '..'",
                m.destination
            ));
        }
        match m.kind.as_str() {
            "volume" | "tmpfs" => {}
            // Any host path, read-only or not: an ancestor of a container
            // engine socket (for example `/`, `/var` or `/run`) exposes it.
            "bind" => out.push(format!(
                "host bind mount {} at {} (the pinned OpenShell Docker driver creates none)",
                m.source.as_deref().unwrap_or("without a source"),
                m.destination
            )),
            other => out.push(format!("mount of kind {other:?} at {}", m.destination)),
        }
    }
    out
}

/// Runs a list of checks; the first failure is the claim's detail.
fn checked(id: &str, title: &str, f: impl FnOnce() -> Result<String, String>) -> Claim {
    match f() {
        Ok(detail) => Claim::pass(id, title, detail),
        Err(e) => Claim::fail(id, title, e),
    }
}

fn ensure(ok: bool, msg: impl Into<String>) -> Result<(), String> {
    if ok { Ok(()) } else { Err(msg.into()) }
}

/// Upstream setting that lets the agent propose policy changes.
pub const PROPOSALS_KEY: &str = "agent_policy_proposals_enabled";
/// Upstream setting for how proposals are approved.
pub const APPROVAL_MODE_KEY: &str = "proposal_approval_mode";

/// Checks the controller's snapshots of the upstream settings: `global` is
/// READBACK's `settings_global` (`openshell settings get --global --json`),
/// `sandbox` the sandbox's `settings` (`openshell settings get <sandbox>
/// --json`). Proposals are `"false"` and approval is `"manual"` at global
/// scope, and the sandbox's effective values are those global values (not
/// overridden at sandbox scope).
pub fn proposals_off(global: &Value, sandbox: &Value) -> Result<(), String> {
    for (key, want) in [(PROPOSALS_KEY, "false"), (APPROVAL_MODE_KEY, "manual")] {
        let g = global
            .pointer(&format!("/settings/{key}"))
            .and_then(Value::as_str);
        ensure(
            g == Some(want),
            format!("settings: {key} is {g:?} at global scope, not {want:?}"),
        )?;
        let effective = sandbox.pointer(&format!("/settings/{key}"));
        let value = effective
            .and_then(|e| e.get("value"))
            .and_then(Value::as_str);
        let scope = effective
            .and_then(|e| e.get("scope"))
            .and_then(Value::as_str);
        ensure(
            value == Some(want) && scope == Some("global"),
            format!(
                "settings: the sandbox's {key} is {value:?} (scope {scope:?}), not the global {want:?}"
            ),
        )?;
    }
    Ok(())
}

/// Normalizes a policy hash for comparison: optional `sha256:` prefix
/// removed, ASCII lowercase.
pub fn normalize_policy_hash(h: &str) -> String {
    let h = h.trim();
    h.strip_prefix("sha256:")
        .or_else(|| h.strip_prefix("SHA256:"))
        .unwrap_or(h)
        .to_ascii_lowercase()
}

/// The pinned supervisor image as an image ID (`sha256:<hex>`).
fn supervisor_pin(reference: &ReleaseManifest) -> Result<String, String> {
    reference
        .artifacts
        .get(ARTIFACT_SUPERVISOR_IMAGE)
        .map(|pin| format!("sha256:{pin}"))
        .ok_or_else(|| "the release manifest does not pin the supervisor image".to_string())
}

fn gateway_ready(view: &LedgerView, reference: &ReleaseManifest) -> Claim {
    checked(
        ids::GATEWAY_READY,
        "Gateway configured with its own PKI and the published configuration; CA private key destroyed",
        || {
            let g = view
                .tracker
                .gateway_ready()
                .ok_or("no GATEWAY_READY event")?;
            ensure(g.ca_key_destroyed, "CA key not destroyed")?;
            ensure(
                gateway_version_matches(&g.gateway_version, &reference.openshell_commit),
                format!(
                    "gateway version {:?} is not a build of OpenShell {}",
                    g.gateway_version, reference.openshell_commit
                ),
            )?;
            let pinned = reference
                .artifacts
                .get(ARTIFACT_GATEWAY_TOML)
                .ok_or("the release manifest does not pin gateway.toml")?;
            ensure(
                bool::from(g.gateway_toml_sha256.0.ct_eq(&pinned.0)),
                format!(
                    "gateway.toml sha256 {} is not the published {pinned}",
                    g.gateway_toml_sha256
                ),
            )?;
            Ok(format!(
                "{}; gateway.toml sha256 {} (published); CA cert sha256 {}; CA key destroyed; provisioning certificate sha256 {}, notAfter {} (Unix seconds, by the guest clock)",
                g.gateway_version,
                g.gateway_toml_sha256,
                g.ca_cert_sha256,
                g.provision_cert_sha256,
                g.provision_cert_not_after
            ))
        },
    )
}

/// The image source of a request, for claim details.
fn image_source_text(image: &ImageSource) -> String {
    match image {
        ImageSource::Upload {
            tar_sha256,
            tar_size,
        } => format!("image uploaded as a tar (sha256 {tar_sha256}, {tar_size} bytes)"),
    }
}

/// `deploy.admit`: the boot's one ADMIT, checked against the caller's own
/// inputs. Without ADMIT it fails, naming the caller's expectations about
/// the deployment.
fn deploy_admit(input: &RuntimeInput<'_>) -> Claim {
    let title = "Deployment admitted: signed by your owner key for this boot and access mode";
    let Some(admit) = input.view.tracker.admit() else {
        let expected = input.policy.deployment_expectations();
        let detail = if expected.is_empty() {
            "no ADMIT event: nothing is deployed".to_string()
        } else {
            format!(
                "you expect a deployment ({}), but the ledger has no ADMIT: nothing is deployed",
                expected.join(", ")
            )
        };
        return Claim::fail(ids::DEPLOY_ADMIT, title, detail).with_roots(ADMIT_ROOTS);
    };
    checked(ids::DEPLOY_ADMIT, title, || {
        verify_admit_signature(admit, &input.request.expected_owner_pubkey)
            .map_err(|e| e.to_string())?;
        let req = &admit.request;
        ensure(
            bool::from(req.boot_id.0.ct_eq(&input.view.genesis.boot_id.0)),
            "the request's boot_id is not this boot",
        )?;
        ensure(
            req.access == input.request.expected_access,
            format!(
                "the request's access mode {} differs from the expected {}",
                req.access, input.request.expected_access
            ),
        )?;
        if let Some(expected) = &input.policy.expected_deploy {
            ensure(
                bool::from(admit.request_sha256.0.ct_eq(&expected.0)),
                format!(
                    "ADMIT is not the deployment you expect (request digest {} differs)",
                    admit.request_sha256
                ),
            )?;
        }
        let spec = &req.sandbox;
        let routes: Vec<String> = spec
            .services
            .iter()
            .map(|r| route_text(&spec.name, r))
            .collect();
        let providers: Vec<String> = req
            .providers
            .iter()
            .map(|p| format!("{} ({})", p.name, p.provider_type))
            .collect();
        Ok(format!(
            "sandbox {}; {}; routes {}; providers {}; interactive {}; {} caller key(s); request sha256 {}{}",
            spec.name,
            image_source_text(&req.image),
            routes.join(", "),
            if providers.is_empty() {
                "none".to_string()
            } else {
                providers.join(", ")
            },
            if spec.interactive {
                "declared"
            } else {
                "not declared"
            },
            req.callers.len(),
            admit.request_sha256,
            if input.policy.expected_deploy.is_some() {
                " (as you expect)"
            } else {
                ""
            }
        ))
    })
    .with_roots(ADMIT_ROOTS)
}

/// The closed deployment the workload checks read: ADMIT's request, IMAGE,
/// READBACK and CLOSED.
struct Deployment<'a> {
    request: &'a DeployRequest,
    image: &'a ImageBody,
    readback: &'a ReadbackBody,
    closed: &'a ClosedBody,
    /// The sandbox a workload check looks at: READBACK's entry for it.
    /// With per-caller isolation each check runs once per sandbox
    /// ([`Deployment::each_sandbox`]).
    sb: &'a SandboxReadback,
    /// CLOSED's re-read state of the same sandbox.
    closed_state: &'a SandboxState,
}

impl<'a> Deployment<'a> {
    /// The name of the sandbox [`Self::sb`].
    fn name(&self) -> &'a str {
        self.sb.sandbox.as_str()
    }

    /// One view per sandbox, in caller order (one without per-caller
    /// isolation).
    fn each_sandbox(&self) -> Vec<Deployment<'a>> {
        let states = std::iter::once(&self.closed.sandbox).chain(&self.closed.more_sandboxes);
        self.readback
            .sandboxes()
            .zip(states)
            .map(|(sb, closed_state)| Deployment {
                sb,
                closed_state,
                ..*self
            })
            .collect()
    }
}

/// The closed deployment, or the status and detail of every workload check
/// when there is none: NOT CHECKED while the deployment is in progress,
/// after a FAULT and when nothing is deployed (`deploy.admit` fails then);
/// FAIL for any other ledger without one (the tracker admits none).
fn closed_deployment<'a>(
    input: &RuntimeInput<'a>,
) -> Result<Deployment<'a>, (ClaimStatus, String)> {
    let t = &input.view.tracker;
    let phase = t.phase();
    if t.is_faulted() {
        return Err((
            ClaimStatus::NotChecked,
            "the ledger has a FAULT: the sandbox is not serving".into(),
        ));
    }
    if phase.is_deploying() {
        return Err((
            ClaimStatus::NotChecked,
            format!(
                "the deployment is in progress (phase {phase}): the sandbox is not serving yet"
            ),
        ));
    }
    match (t.request(), t.image(), t.readback(), t.closed()) {
        (Some(request), Some(image), Some(readback), Some(closed)) if t.is_closed() => {
            Ok(Deployment {
                request,
                image,
                readback,
                closed,
                sb: &readback.sandbox,
                closed_state: &closed.sandbox,
            })
        }
        (None, ..) => Err((
            ClaimStatus::NotChecked,
            "prerequisite failed: nothing is deployed (no ADMIT)".into(),
        )),
        _ => Err((
            ClaimStatus::Fail,
            format!("the ledger at phase {phase} records no closed deployment"),
        )),
    }
}

/// Merges the workload claims of each sandbox (`per[i]` for sandbox
/// `names[i]`, all in [`WORKLOAD_CHECKS`] order) into one claim per check:
/// with one sandbox its claims unchanged; with several, a check passes only
/// if it passes for every sandbox (the detail names them and gives the
/// first one's), and otherwise takes the first sandbox's non-PASS claim,
/// its detail prefixed with that sandbox's name.
fn merge_per_sandbox(mut per: Vec<Vec<Claim>>, names: &[&str]) -> Vec<Claim> {
    if per.len() == 1 {
        return per.pop().unwrap_or_default();
    }
    let n = per.len();
    (0..WORKLOAD_CHECKS.len())
        .map(|k| {
            let failing = per
                .iter()
                .zip(names)
                .find(|(claims, _)| claims[k].status != ClaimStatus::Pass);
            match failing {
                Some((claims, name)) => {
                    let mut c = claims[k].clone();
                    c.detail = format!("sandbox {name}: {}", c.detail);
                    c
                }
                None => {
                    let mut c = per[0][k].clone();
                    c.detail = format!(
                        "each of the {n} per-caller sandboxes ({}); {}: {}",
                        names.join(", "),
                        names[0],
                        c.detail
                    );
                    c
                }
            }
        })
        .collect()
}

/// The workload checks ([`WORKLOAD_CHECKS`]), each with its roots.
fn workload_claims(input: &RuntimeInput<'_>) -> Vec<Claim> {
    let claims = match closed_deployment(input) {
        Ok(d) => {
            let per: Vec<Vec<Claim>> = d
                .each_sandbox()
                .iter()
                .map(|d| {
                    vec![
                        deploy_image(input, d),
                        policy_readback(input, d),
                        policy_effective(input, d),
                        policy_landlock(d).with_assumptions(&[assumptions::IMAGE_NOT_CHECKED]),
                        workload_confined(d),
                        workload_resources(d),
                        workload_live(input, d),
                        routes_exposed(d),
                    ]
                })
                .collect();
            merge_per_sandbox(
                per,
                &d.readback
                    .sandboxes()
                    .map(|s| s.sandbox.as_str())
                    .collect::<Vec<_>>(),
            )
        }
        Err((status, why)) => WORKLOAD_CHECKS
            .iter()
            .map(|(id, title, _)| Claim::new(id, title, status, why.clone()))
            .collect(),
    };
    claims
        .into_iter()
        .zip(WORKLOAD_CHECKS)
        .map(|(c, (id, _, roots))| {
            debug_assert_eq!(c.id, id);
            c.with_roots(roots)
        })
        .collect()
}

fn deploy_image(input: &RuntimeInput<'_>, d: &Deployment<'_>) -> Claim {
    checked(ids::DEPLOY_IMAGE, IMAGE_TITLE, || {
        let image_id = &d.image.image_id;
        let workload = &d.sb.workload.image_id;
        ensure(
            workload == image_id,
            format!("the read-back workload image {workload} is not IMAGE's {image_id}"),
        )?;
        if let Some(expected) = &input.policy.expected_image {
            let want = format_sha256_ref(expected);
            ensure(
                *image_id == want,
                format!("the image {image_id} is not the image you expect ({want})"),
            )?;
        }
        let expected = if input.policy.expected_image.is_some() {
            " (as you expect)"
        } else {
            ""
        };
        Ok(match &d.request.image {
            ImageSource::Upload { .. } => format!(
                "{} loaded as {image_id}{expected}; the workload runs it",
                image_source_text(&d.request.image)
            ),
        })
    })
}

fn policy_readback(input: &RuntimeInput<'_>, d: &Deployment<'_>) -> Claim {
    let rb = d.sb;
    checked(ids::POLICY_READBACK, READBACK_TITLE, || {
        ensure(
            rb.admission.state.eq_ignore_ascii_case("accepted"),
            format!("admission state is {:?}, not accepted", rb.admission.state),
        )?;
        let hash = normalize_policy_hash(&rb.admission.policy_hash);
        ensure(!hash.is_empty(), "no policy hash in the admission tuple")?;
        if let Some(expected) = &input.policy.expected_policy_hash {
            ensure(
                hash == normalize_policy_hash(expected),
                format!("policy hash {hash} is not the expected {expected}"),
            )?;
        }
        proposals_off(&d.readback.settings_global, &rb.settings)?;
        let pinned = supervisor_pin(input.reference)?;
        ensure(
            rb.supervisor_image_id == pinned,
            format!(
                "the supervisor runs {}, not the published {pinned}",
                rb.supervisor_image_id
            ),
        )?;
        Ok(format!(
            "admission accepted; agent policy proposals off; supervisor image published; policy_version {}; policy_hash {}; config_revision {}; provider_env_revision {}{}",
            rb.admission.policy_version,
            rb.admission.policy_hash,
            rb.admission.config_revision,
            rb.admission.provider_env_revision,
            if input.policy.expected_policy_hash.is_some() {
                " (as you expect)"
            } else {
                ""
            }
        ))
    })
}

/// The additions upstream made to the admitted policy: READBACK's effective
/// policy compared with ADMIT's policy and the admitted providers.
fn policy_additions(d: &Deployment<'_>) -> Result<super::policy::PolicyAdditions, String> {
    let admitted = super::policy::admitted_policy(&d.request.sandbox.policy_yaml)?;
    let effective = super::policy::effective_policy(&d.sb.effective_policy)?;
    super::policy::compare(&admitted, &effective, &d.request.providers)
}

fn policy_effective(input: &RuntimeInput<'_>, d: &Deployment<'_>) -> Claim {
    checked(ids::POLICY_EFFECTIVE, EFFECTIVE_TITLE, || {
        let expected = input.policy.expected_policy.as_deref();
        if let Some(want) = expected {
            ensure(
                d.request.sandbox.policy_yaml.as_bytes() == want.as_bytes(),
                "ADMIT's policy YAML differs from the expected policy",
            )?;
        }
        let additions = policy_additions(d)?;
        Ok(format!(
            "equal to ADMIT's policy{} after OpenShell's conversion; added: {}",
            if expected.is_some() {
                " (your expected policy)"
            } else {
                ""
            },
            additions.summary()
        ))
    })
}

/// `policy.landlock`: the Landlock path rules of `vopenshell-policy-check`
/// ([`check_landlock`]: hard_requirement, normalized paths, the `/proc`,
/// `/sys`, `/dev`, `/.openshell` and CA locations, nothing beneath a
/// read-write path) on the admitted policy, never the effective one, and
/// the working directory rule from READBACK's `workspace_root`: recorded
/// exactly when `include_workdir` is in effect, and then a listed
/// read-write path. Whether upstream treats the sandbox as networked (so it
/// adds its baseline paths) is what the comparison of `policy.effective`
/// decides: network rules in the policy, or a rule of an admitted provider;
/// NOT CHECKED when that comparison fails.
///
/// [`check_landlock`]: super::policy::check_landlock
fn policy_landlock(d: &Deployment<'_>) -> Claim {
    let (id, title) = (ids::POLICY_LANDLOCK, LANDLOCK_TITLE);
    let spec = &d.request.sandbox;
    let rb = d.sb;
    let networked_by_providers = match policy_additions(d) {
        Ok(additions) => !additions.provider_rules.is_empty(),
        Err(e) => {
            return Claim::not_checked(
                id,
                title,
                format!(
                    "prerequisite failed: whether upstream adds its baseline paths follows from the comparison of {}, which fails: {e}",
                    ids::POLICY_EFFECTIVE
                ),
            );
        }
    };
    checked(id, title, || {
        let include = super::policy::include_workdir_effective(&spec.policy_yaml)?;
        let root = rb.workspace_root.as_deref();
        match (include, root) {
            (true, None) => {
                return Err(
                    "include_workdir is in effect for the policy, but READBACK records no workspace root"
                        .into(),
                );
            }
            (false, Some(r)) => {
                return Err(format!(
                    "READBACK records the workspace root {r:?}, but the policy sets include_workdir: false"
                ));
            }
            _ => {}
        }
        let facts = super::policy::check_landlock(&spec.policy_yaml, networked_by_providers, root)?;
        Ok(match &facts.workdir {
            Some(w) => {
                format!("Landlock hard_requirement; working directory {w} (read-write, listed)")
            }
            None => "Landlock hard_requirement; include_workdir false".to_string(),
        })
    })
}

fn workload_confined(d: &Deployment<'_>) -> Claim {
    checked(ids::WORKLOAD_CONFINED, CONFINED_TITLE, || {
        let w = &d.sb.workload;
        let problems = confinement_problems(w);
        ensure(problems.is_empty(), problems.join("; "))?;
        let apparmor = w
            .security_opt
            .iter()
            .find(|o| o.starts_with("apparmor"))
            .map_or("AppArmor default", String::as_str);
        Ok(format!(
            "container {}: network none, cap_drop ALL, no cap_add, not privileged, no-new-privileges, private namespaces, no devices, default seccomp, {} mount(s) without host binds; {apparmor} (not appraised)",
            w.container_id,
            w.mounts.len()
        ))
    })
}

/// `workload.resources`: the workload container's limits READBACK records
/// are the owner-signed CPU and memory limits (a limit not signed reads
/// back as 0, none) and a positive PIDs limit, and the container's own
/// cgroup limits agree with them; a request that signs no limits has none
/// recorded. The detail states the time scope: the limits
/// are read at READBACK, not in evidence-time `live`.
fn workload_resources(d: &Deployment<'_>) -> Claim {
    checked(ids::WORKLOAD_RESOURCES, RESOURCES_TITLE, || {
        let w = &d.sb.workload;
        match (&d.request.sandbox.resources, &w.resources) {
            (None, None) => Ok(
                "the owner signed no CPU or memory limit and READBACK records none; the deployment does not constrain this container's CPU or memory"
                    .to_string(),
            ),
            (None, Some(_)) => Err("READBACK records resource limits the owner did not sign".into()),
            (Some(_), None) => {
                Err("READBACK records no resource limits for the workload container".into())
            }
            (Some(signed), Some(got)) => {
                ensure(
                    got.nano_cpus == signed.nano_cpus() && got.memory_bytes == signed.memory(),
                    format!(
                        "the workload container reads back with {}, not the signed {}",
                        got.describe(),
                        signed.describe()
                    ),
                )?;
                ensure(
                    got.pids_limit > 0,
                    "the workload container reads back with no PIDs limit",
                )?;
                got.cgroup
                    .check(got.nano_cpus, got.memory_bytes, got.pids_limit)
                    .map_err(|e| format!("the workload container: {e}"))?;
                Ok(format!(
                    "container {}: {} as the owner signed; its own {} (an upper bound for its processes: an ancestor cgroup may lower it; the supervisor and other resources shared with the VM's services are not covered, and which kernel work and memory count against it follows the kernel's cgroup accounting); read at READBACK, not in evidence-time live; the limits bound this container only, not the VM's own services",
                    w.container_id,
                    got.describe(),
                    got.cgroup.describe()
                ))
            }
        }
    })
}

/// Live check (a): the workload and supervisor containers READBACK
/// recorded (in its `live`) are in evidence-time `live`, unchanged.
fn workload_live(input: &RuntimeInput<'_>, d: &Deployment<'_>) -> Claim {
    let rb = d.sb;
    let then = &d.readback.live;
    let name = d.name();
    checked(ids::WORKLOAD_LIVE, LIVE_TITLE, || {
        let pin = supervisor_pin(input.reference)?;
        let mut parts = Vec::new();
        for (what, id, role, image_id) in [
            (
                "workload",
                &rb.workload_container_id,
                ContainerRole::Workload,
                &d.image.image_id,
            ),
            (
                "supervisor",
                &rb.supervisor_container_id,
                ContainerRole::Supervisor,
                &pin,
            ),
        ] {
            let t = then.container(id).ok_or_else(|| {
                format!("the {what} container {id} is not in READBACK's live record")
            })?;
            let n = input
                .live
                .container(id)
                .ok_or_else(|| format!("the {what} container {id} is gone"))?;
            ensure(
                t.running && n.running,
                format!("the {what} container {id} is not running"),
            )?;
            ensure(
                n.started_at == t.started_at,
                format!(
                    "the {what} container restarted (started {} at read-back, {} now)",
                    t.started_at, n.started_at
                ),
            )?;
            ensure(
                n.restart_count == t.restart_count,
                format!(
                    "the {what} container's restart count is {} (read back {})",
                    n.restart_count, t.restart_count
                ),
            )?;
            if role == ContainerRole::Workload {
                ensure(
                    n.restart_count == 0,
                    format!(
                        "the workload container's restart count is {}",
                        n.restart_count
                    ),
                )?;
            }
            ensure(
                n.role == role && n.owner == name && t.role == role && t.owner == name,
                format!(
                    "the {what} container {id} is shown as {} of {:?}, not {role} of {name:?}",
                    n.role, n.owner
                ),
            )?;
            ensure(
                &n.image_id == image_id && &t.image_id == image_id,
                format!(
                    "the {what} container's image is {} (read back {}), not {image_id}",
                    n.image_id, t.image_id
                ),
            )?;
            parts.push(format!(
                "{what} {id} running since {}, restart count {}",
                n.started_at, n.restart_count
            ));
        }
        Ok(parts.join("; "))
    })
}

/// The path at which a route of `sandbox` is reached: `/agent/<sandbox>/`,
/// or `/agent/<sandbox>--<route>/` for a named route.
fn route_path(sandbox: &str, route: &ServiceSpec) -> String {
    if route.is_default() {
        format!("{AGENT_PREFIX}{sandbox}/")
    } else {
        format!("{AGENT_PREFIX}{sandbox}{SERVICE_SEPARATOR}{}/", route.name)
    }
}

/// One admitted route for a claim detail: its path, port and limits.
fn route_text(sandbox: &str, route: &ServiceSpec) -> String {
    let path = route_path(sandbox, route);
    if route.websocket {
        format!(
            "{path} -> port {} (HTTP and WebSocket sessions, request bodies up to {} bytes, at most {} session{})",
            route.port,
            route.max_request_bytes,
            route.max_sessions,
            if route.max_sessions == 1 { "" } else { "s" }
        )
    } else {
        format!(
            "{path} -> port {} (HTTP, request bodies up to {} bytes)",
            route.port, route.max_request_bytes
        )
    }
}

/// Who may open a WebSocket session on a route in `access` mode.
fn session_openers(access: AccessMode) -> &'static str {
    match access {
        AccessMode::Restricted => {
            "WebSocket sessions: every listed caller key may open them (the owner key only if listed), each with a signed upgrade request, all sharing this one sandbox"
        }
        AccessMode::Public => {
            "WebSocket sessions: anyone who reaches the endpoint may open them, without a signature, all sharing this one sandbox"
        }
    }
}

/// `routes.exposed`: READBACK's service routes are exactly the admitted ones
/// (name, port, Authorization stripped), and CLOSED's re-read of the
/// sandbox kept their `services_sha256`. The detail lists each route with
/// its limits, the owner's interactive declaration, who may open WebSocket
/// sessions under the access mode and the time scope: routes are read at
/// READBACK and CLOSED, not in evidence-time `live`.
fn routes_exposed(d: &Deployment<'_>) -> Claim {
    let spec = &d.request.sandbox;
    let rb = d.sb;
    let name = d.name();
    checked(ids::ROUTES_EXPOSED, ROUTES_TITLE, || {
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
                        "{:?} -> port {} ({})",
                        r.name, r.target_port, r.authorization_mode
                    )
                })
                .collect();
            format!("[{}]", parts.join(", "))
        };
        ensure(
            rb.services == expected,
            format!(
                "the service routes read back as {}, not the admitted {}",
                show(&rb.services),
                show(&expected)
            ),
        )?;
        let digest = rb.state().map_err(|e| e.to_string())?.services_sha256;
        ensure(
            d.closed_state.services_sha256 == digest,
            "the service routes changed after READBACK: CLOSED re-read them with another services_sha256",
        )?;
        let mut parts: Vec<String> = spec.services.iter().map(|r| route_text(name, r)).collect();
        parts.push(format!(
            "interactive: {} by the owner (the verifier cannot check what the image serves)",
            if spec.interactive {
                "declared"
            } else {
                "not declared"
            }
        ));
        parts.push(if spec.services.iter().any(|r| r.websocket) {
            if d.request.is_per_caller() {
                format!(
                    "WebSocket sessions: only the caller key that owns sandbox {} may open them, each with a signed upgrade request",
                    d.name()
                )
            } else {
                session_openers(d.request.access).to_string()
            }
        } else {
            "no route accepts WebSocket sessions".to_string()
        });
        parts.push(
            "Authorization headers are stripped (OpenShell's authorization mode strip)".into(),
        );
        parts.push(
            "as read back at READBACK and re-read at CLOSED; evidence-time live does not include service routes"
                .into(),
        );
        Ok(parts.join("; "))
    })
}

/// `deploy.closed`: CLOSED destroyed the provisioning identity (the only
/// OpenShell admin credential), both barrier probes refused admin access
/// without it, and its re-read of the sandbox and the global settings
/// equals READBACK's. NOT CHECKED while the deployment is in progress;
/// FAIL without CLOSED otherwise.
fn deploy_closed(input: &RuntimeInput<'_>) -> Claim {
    let t = &input.view.tracker;
    let id = ids::DEPLOY_CLOSED;
    let title = "Deployment closed: the provisioning identity destroyed, admin access without it refused, the sandbox and global settings unchanged since read-back";
    let Some(c) = t.closed() else {
        let phase = t.phase();
        return if t.is_faulted() {
            Claim::fail(id, title, "the ledger has a FAULT and no CLOSED")
        } else if phase.is_deploying() {
            Claim::not_checked(
                id,
                title,
                format!(
                    "the deployment is in progress (phase {phase}): CLOSED is not recorded yet"
                ),
            )
        } else {
            Claim::fail(id, title, "no CLOSED event: nothing is deployed")
        };
    };
    let not_after = t.gateway_ready().map_or(0, |g| g.provision_cert_not_after);
    checked(id, title, || {
        ensure(
            c.destroyed == CLOSED_DESTROYED,
            format!("destroyed is {:?}, not {CLOSED_DESTROYED:?}", c.destroyed),
        )?;
        ensure(
            c.admin_rpc_without_cert_refused,
            "an admin RPC without a client certificate was not refused",
        )?;
        ensure(
            c.server_cert_as_client_refused,
            "the server certificate was not refused as a client certificate",
        )?;
        let rb = t.readback().ok_or("no READBACK event")?;
        let states = t.readback_states();
        let closed: Vec<&SandboxState> =
            std::iter::once(&c.sandbox).chain(&c.more_sandboxes).collect();
        ensure(
            closed.len() == states.len(),
            format!(
                "CLOSED re-read {} sandboxes, READBACK recorded {}",
                closed.len(),
                states.len()
            ),
        )?;
        for (got, state) in closed.iter().zip(states) {
            ensure(
                *got == state,
                format!(
                    "the sandbox {} re-read at CLOSED differs from its READBACK",
                    got.sandbox
                ),
            )?;
        }
        ensure(
            c.settings_global_sha256 == rb.settings_global_sha256().map_err(|e| e.to_string())?,
            "the global settings re-read at CLOSED differ from READBACK's",
        )?;
        Ok(format!(
            "destroyed {:?}; admin RPC without a client certificate refused; server certificate refused as a client; sandbox {} re-read equal to its READBACK (admission, effective policy, settings, service routes) and the global settings unchanged. No admin credential exists, provided no root compromise of the CVM occurred before CLOSED; a credential copied before CLOSED can open new admin connections until the provisioning certificate's notAfter {not_after} (Unix seconds, by the guest clock); {}",
            c.destroyed,
            closed.iter().map(|s| s.sandbox.as_str()).collect::<Vec<_>>().join(", "),
            ids::NOT_AFTER_OPEN_CONNECTIONS
        ))
    })
    .with_assumptions(&[assumptions::CLOSED])
}

/// The critical units of a `live` record: (unit name, InvocationID).
fn unit_ids(live: &LiveState) -> [(&'static str, &str); 3] {
    [
        ("dockerd", &live.units.dockerd),
        ("openshell-gateway", &live.units.openshell_gateway),
        ("vopenshell-guest", &live.units.vopenshell_guest),
    ]
}

/// Every critical unit was running when `live` was read: its InvocationID
/// is present (systemd reports none for a unit that is not running) and
/// well-formed.
fn units_running(live: &LiveState, record: &str) -> Result<(), String> {
    for (name, id) in unit_ids(live) {
        ensure(
            !id.is_empty(),
            format!("unit {name} was not running in the {record} live record (no InvocationID)"),
        )?;
        ensure(
            check_invocation_id(id).is_ok(),
            format!("unit {name} has a malformed InvocationID in the {record} live record"),
        )?;
    }
    Ok(())
}

/// Live check (c): how `now` differs from `then`.
fn live_differences(then: &LiveState, now: &LiveState) -> Vec<String> {
    let mut out = Vec::new();
    for t in &then.containers {
        match now.containers.iter().find(|c| c.id == t.id) {
            None => out.push(format!("container {} ({}) is gone", t.id, t.name)),
            Some(n) if n != t => {
                let mut changes = Vec::new();
                let mut field = |what: &str, a: String, b: String| {
                    if a != b {
                        changes.push(format!("{what} {a} -> {b}"));
                    }
                };
                field("name", t.name.clone(), n.name.clone());
                field("running", t.running.to_string(), n.running.to_string());
                field("started_at", t.started_at.clone(), n.started_at.clone());
                field(
                    "restart_count",
                    t.restart_count.to_string(),
                    n.restart_count.to_string(),
                );
                field("image", t.image_id.clone(), n.image_id.clone());
                field("role", t.role.to_string(), n.role.to_string());
                field("owner", format!("{:?}", t.owner), format!("{:?}", n.owner));
                out.push(format!(
                    "container {} ({}) changed: {}",
                    t.id,
                    t.name,
                    changes.join(", ")
                ));
            }
            Some(_) => {}
        }
    }
    for n in &now.containers {
        if !then.containers.iter().any(|c| c.id == n.id) {
            out.push(format!("new container {} ({})", n.id, n.name));
        }
    }
    for ((name, t), (_, n)) in unit_ids(then).into_iter().zip(unit_ids(now)) {
        if t != n {
            out.push(format!("unit {name} restarted (invocation {t} -> {n})"));
        }
    }
    if out.is_empty() && then != now {
        out.push("live record differs (container order or duplicates)".into());
    }
    out
}

/// Live check (d): every container in `live` is one the ledger records (the
/// workload and supervisor of the serving sandbox), with the role, owner
/// and image the ledger gives it, and every recorded container is present.
fn accounting_problems(input: &RuntimeInput<'_>) -> Result<Vec<String>, String> {
    let t = &input.view.tracker;
    let mut expected: BTreeMap<&str, (ContainerRole, &str, String)> = BTreeMap::new();
    if t.serving_sandbox().is_some() {
        let rb = t.readback().ok_or("the serving sandbox has no READBACK")?;
        let image = t.image().ok_or("the serving sandbox has no IMAGE record")?;
        let pin = supervisor_pin(input.reference)?;
        for sb in rb.sandboxes() {
            expected.insert(
                &sb.workload_container_id,
                (ContainerRole::Workload, &sb.sandbox, image.image_id.clone()),
            );
            expected.insert(
                &sb.supervisor_container_id,
                (ContainerRole::Supervisor, &sb.sandbox, pin.clone()),
            );
        }
    }
    let mut problems = Vec::new();
    if t.is_faulted() {
        problems.push("the ledger has a FAULT: no sandbox is serving".to_string());
    }
    for c in &input.live.containers {
        match expected.remove(c.id.as_str()) {
            None if c.role == ContainerRole::Unknown => problems.push(format!(
                "unknown container {} ({}), not accounted for by the ledger",
                c.id, c.name
            )),
            None => problems.push(format!(
                "container {} ({}) is shown as {} of {:?}, but the ledger records no such container",
                c.id, c.name, c.role, c.owner
            )),
            Some((role, owner, image)) => {
                if c.role != role || c.owner != owner || c.image_id != image {
                    problems.push(format!(
                        "container {} ({}) is shown as {} of {:?} with image {}; the ledger records {role} of {owner:?} with image {image}",
                        c.id, c.name, c.role, c.owner, c.image_id
                    ));
                }
            }
        }
    }
    for (id, (role, owner, _)) in expected {
        problems.push(format!("the {role} container {id} of {owner} is missing"));
    }
    Ok(problems)
}

/// Stage `pre-deploy`: nothing is deployed, so evidence-time `live` must
/// list no container at all (an OpenShell or unknown container is
/// unaccounted for by the ledger) and every critical unit must be
/// running. The owner's secrets are uploaded only after this stage passes.
fn live_predeploy(input: &RuntimeInput<'_>) -> Claim {
    checked(
        ids::LIVE_PREDEPLOY,
        "Before deploy: no container, every critical unit running",
        || {
            units_running(input.live, "evidence-time")?;
            let containers: Vec<String> = input
                .live
                .containers
                .iter()
                .map(|c| {
                    format!(
                        "{} ({}, shown as {} of {:?} with image {}, running {})",
                        c.id, c.name, c.role, c.owner, c.image_id, c.running
                    )
                })
                .collect();
            ensure(
                containers.is_empty(),
                format!(
                    "{} container(s) before deploy, none accounted for by the ledger: {}",
                    containers.len(),
                    containers.join("; ")
                ),
            )?;
            Ok(
                "evidence-time live lists no container; dockerd, openshell-gateway and vopenshell-guest each have a running invocation"
                    .to_string(),
            )
        },
    )
}

fn live_matches(input: &RuntimeInput<'_>) -> Claim {
    let t = &input.view.tracker;
    let title = "Nothing changed since read-back: same containers, each accounted for by the ledger, no restarts, same service invocations";
    let phase = t.phase();
    if phase.is_deploying() {
        return Claim::not_checked(
            ids::LIVE_MATCHES,
            title,
            format!(
                "the deployment is in progress (phase {phase}): live is compared with the ledger only once CLOSED is recorded"
            ),
        );
    }
    checked(ids::LIVE_MATCHES, title, || {
        let then = t.readback_live().ok_or("no READBACK event")?;
        units_running(then, "READBACK")?;
        units_running(input.live, "evidence-time")?;
        let mut problems = live_differences(then, input.live);
        problems.extend(accounting_problems(input)?);
        ensure(problems.is_empty(), problems.join("; "))?;
        let count = |role: ContainerRole| {
            input
                .live
                .containers
                .iter()
                .filter(|c| c.role == role)
                .count()
        };
        Ok(format!(
            "{} container(s) ({} workload, {} supervisor) and 3 unit invocations equal READBACK's, each accounted for by the ledger",
            input.live.containers.len(),
            count(ContainerRole::Workload),
            count(ContainerRole::Supervisor)
        ))
    })
}

/// Appraises the runtime. Roots are set here; the core adds the
/// assumptions of the group each claim is placed in.
pub fn appraise(input: &RuntimeInput<'_>) -> Vec<Claim> {
    let v = input.view;
    let mut claims = vec![gateway_ready(v, input.reference).with_roots(&[roots::PUB, roots::PRB])];
    if input.request.stage == Stage::PreDeploy {
        claims.push(live_predeploy(input).with_roots(&[roots::PUB, roots::PRB]));
        if !input.policy.deployment_expectations().is_empty() {
            claims.push(deploy_admit(input));
        }
        return claims;
    }
    claims.push(deploy_admit(input));
    claims.extend(workload_claims(input));
    claims.push(deploy_closed(input).with_roots(CLOSED_ROOTS));
    claims.push(live_matches(input).with_roots(&[roots::PUB, roots::PRB]));
    claims
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn policy_hash_normalization() {
        assert_eq!(normalize_policy_hash("sha256:ABcd"), "abcd");
        assert_eq!(normalize_policy_hash(" abcd "), "abcd");
        assert_eq!(normalize_policy_hash(""), "");
    }

    fn confined() -> WorkloadProjection {
        WorkloadProjection {
            container_id: "c".into(),
            image_id: format!("sha256:{}", "a".repeat(64)),
            network_mode: "none".into(),
            cap_drop: vec!["ALL".into()],
            cap_add: vec![],
            privileged: false,
            readonly_rootfs: false,
            no_new_privileges: true,
            security_opt: vec![
                "apparmor=unconfined".into(),
                "no-new-privileges:true".into(),
            ],
            pid_mode: String::new(),
            ipc_mode: "private".into(),
            uts_mode: String::new(),
            userns_mode: String::new(),
            cgroupns_mode: "private".into(),
            devices: vec![],
            device_requests: vec![],
            mounts: vec![vopenshell_protocol::MountSummary {
                kind: "volume".into(),
                destination: "/.openshell/channel".into(),
                read_only: false,
                source: None,
                volume: None,
            }],
            resources: None,
        }
    }

    #[test]
    fn confinement() {
        use vopenshell_protocol::MountSummary;
        assert!(confinement_problems(&confined()).is_empty());
        fn bind(src: &str, dst: &str, ro: bool) -> MountSummary {
            MountSummary {
                kind: "bind".into(),
                destination: dst.into(),
                read_only: ro,
                source: Some(src.into()),
                volume: None,
            }
        }
        // The upstream channel volume and a tmpfs pass.
        let mut ok = confined();
        ok.mounts.push(MountSummary {
            kind: "tmpfs".into(),
            destination: "/run/openshell-supervisor-ca/material".into(),
            read_only: false,
            source: None,
            volume: None,
        });
        assert!(confinement_problems(&ok).is_empty());
        // Every host bind fails, read-only or not, wherever it is mounted:
        // `/`, `/var` and `/run` contain the container engine sockets.
        for (src, dst, ro) in [
            ("/", "/.openshell/root", true),
            ("/var", "/.openshell/var", true),
            ("/run", "/.openshell/run", true),
            ("/var/run/docker.sock", "/.openshell/d", true),
            ("/var/lib/openshell/sup", "/.openshell/bin", true),
            ("/srv", "/.openshell/srv", false),
            ("/etc", "/host-etc", true),
        ] {
            let mut w = confined();
            w.mounts.push(bind(src, dst, ro));
            let p = confinement_problems(&w).join("; ");
            assert!(
                p.contains(&format!("host bind mount {src} at {dst}")),
                "{src}: {p}"
            );
        }
        type Edit = Box<dyn Fn(&mut WorkloadProjection)>;
        let cases: Vec<(&str, Edit)> = vec![
            ("network", Box::new(|w| w.network_mode = "host".into())),
            ("PID", Box::new(|w| w.pid_mode = "host".into())),
            ("IPC", Box::new(|w| w.ipc_mode = "container:abc".into())),
            ("UTS", Box::new(|w| w.uts_mode = "host".into())),
            ("user", Box::new(|w| w.userns_mode = "host".into())),
            ("cgroup", Box::new(|w| w.cgroupns_mode = "host".into())),
            (
                "devices",
                Box::new(|w| w.devices = vec!["/dev/kvm:/dev/kvm:rwm".into()]),
            ),
            (
                "device requests",
                Box::new(|w| w.device_requests = vec!["cdi:0:gpu".into()]),
            ),
            (
                "seccomp",
                Box::new(|w| w.security_opt.push("seccomp=unconfined".into())),
            ),
            (
                "seccomp",
                Box::new(|w| w.security_opt.push("seccomp:unconfined".into())),
            ),
            (
                "systempaths",
                Box::new(|w| w.security_opt.push("systempaths=unconfined".into())),
            ),
            (
                "'..'",
                Box::new(|w| w.mounts[0].destination = "/.openshell/..".into()),
            ),
            (
                "'..'",
                Box::new(|w| w.mounts[0].destination = "/.openshell/../etc".into()),
            ),
            (
                "'..'",
                Box::new(|w| w.mounts[0].destination = ".openshell/channel".into()),
            ),
            (
                "'..'",
                Box::new(|w| w.mounts.push(bind("/etc", "/.openshell/../etc", true))),
            ),
            (
                "without a source",
                Box::new(|w| {
                    let mut m = bind("", "/.openshell/x", true);
                    m.source = None;
                    w.mounts.push(m)
                }),
            ),
            (
                "kind",
                Box::new(|w| {
                    w.mounts.push(MountSummary {
                        kind: "npipe".into(),
                        destination: "/x".into(),
                        read_only: true,
                        source: None,
                        volume: None,
                    })
                }),
            ),
            ("privileged", Box::new(|w| w.privileged = true)),
            (
                "no-new-privileges",
                Box::new(|w| w.no_new_privileges = false),
            ),
            (
                "capabilities",
                Box::new(|w| w.cap_add = vec!["NET_ADMIN".into()]),
            ),
        ];
        for (needle, edit) in cases {
            let mut w = confined();
            edit(&mut w);
            let p = confinement_problems(&w).join("; ");
            assert!(p.contains(needle), "{needle}: {p}");
        }
    }

    #[test]
    fn gateway_version_pinning() {
        let commit = "8719fc9f37a93dd96435cf6753ae53c8ee8809e6";
        assert!(gateway_version_matches(
            "openshell-gateway 0.1.3-dev.61+g8719fc9f3",
            commit
        ));
        assert!(gateway_version_matches(
            "openshell-gateway 0.1.3+g8719fc9",
            commit
        ));
        assert!(!gateway_version_matches(
            "openshell-gateway 0.1.3+g8719fc9.dirty",
            commit
        ));
        assert!(!gateway_version_matches(
            "openshell-gateway 0.1.3+g8719fc8f3",
            commit
        ));
        assert!(!gateway_version_matches(
            "openshell-gateway 0.1.3+g8719",
            commit
        ));
        assert!(!gateway_version_matches("openshell-gateway 0.1.3", commit));
    }

    #[test]
    fn proposals_off_reads_global_and_sandbox_scope() {
        let global = json!({"scope": "global", "settings": {
            PROPOSALS_KEY: "false", APPROVAL_MODE_KEY: "manual"}});
        let sandbox = json!({"settings": {
            PROPOSALS_KEY: {"scope": "global", "value": "false"},
            APPROVAL_MODE_KEY: {"scope": "global", "value": "manual"}}});
        proposals_off(&global, &sandbox).unwrap();
        // Proposals on globally.
        let mut g = global.clone();
        g["settings"][PROPOSALS_KEY] = json!("true");
        assert!(
            proposals_off(&g, &sandbox)
                .unwrap_err()
                .contains("global scope")
        );
        // Overridden for the sandbox.
        let mut s = sandbox.clone();
        s["settings"][PROPOSALS_KEY] = json!({"scope": "sandbox", "value": "false"});
        assert!(proposals_off(&global, &s).unwrap_err().contains("scope"));
        // The old combined snapshot shape is refused.
        let combined = json!({"global": global, "sandbox": sandbox});
        assert!(proposals_off(&combined, &combined).is_err());
    }

    /// A deployed fixture whose sandbox has `policy_yaml`, and its replayed
    /// ledger.
    fn fixture(policy_yaml: &'static str) -> (crate::test_support::Fixture, LedgerView) {
        use crate::test_support::{Deployment, Fixture, FixtureSpec};
        let f = Fixture::build(
            &FixtureSpec::mock(AccessMode::Restricted, Stage::Deployed).with_deployment(
                Deployment {
                    policy_yaml,
                    ..Deployment::STANDARD
                },
            ),
        );
        let view =
            crate::evidence::ledger::replay_and_parse(&f.bundle.ledger, &f.bundle.boot_id).unwrap();
        (f, view)
    }

    fn runtime<'a>(f: &'a crate::test_support::Fixture, view: &'a LedgerView) -> RuntimeInput<'a> {
        RuntimeInput {
            view,
            live: &f.bundle.live,
            request: &f.request,
            policy: &f.policy,
            reference: &f.manifest,
        }
    }

    /// The deployment of `view` with `readback` in place of its READBACK.
    fn with_readback<'a>(view: &'a LedgerView, readback: &'a ReadbackBody) -> Deployment<'a> {
        let t = &view.tracker;
        let closed = t.closed().unwrap();
        Deployment {
            request: t.request().unwrap(),
            image: t.image().unwrap(),
            readback,
            closed,
            sb: &readback.sandbox,
            closed_state: &closed.sandbox,
        }
    }

    /// The working directory rule reads READBACK's workspace root, which
    /// the ledger tracker already requires exactly when include_workdir is
    /// in effect; and the rules need the comparison of `policy.effective`
    /// to know whether the sandbox is networked.
    #[test]
    fn policy_landlock_reads_the_workspace_root() {
        let (f, view) = fixture(crate::test_support::values::POLICY_YAML);
        let input = runtime(&f, &view);
        let rb = view.tracker.readback().unwrap().clone();
        let c = policy_landlock(&with_readback(&view, &rb));
        assert_eq!(c.status, ClaimStatus::Pass, "{}", c.detail);
        // No workspace root while include_workdir is in effect.
        let mut none = rb.clone();
        none.sandbox.workspace_root = None;
        let c = policy_landlock(&with_readback(&view, &none));
        assert_eq!(c.status, ClaimStatus::Fail);
        assert_eq!(
            c.detail,
            "include_workdir is in effect for the policy, but READBACK records no workspace root"
        );
        // A working directory beneath a listed read-write path.
        let mut beneath = rb.clone();
        beneath.sandbox.workspace_root = Some("/sandbox/app".into());
        let c = policy_landlock(&with_readback(&view, &beneath));
        assert_eq!(c.status, ClaimStatus::Fail);
        assert!(
            c.detail
                .contains(r#"the working directory "/sandbox/app" is beneath "/sandbox""#),
            "{}",
            c.detail
        );
        // An effective policy that does not compare: NOT CHECKED, the
        // failure is policy.effective's.
        let mut other = rb.clone();
        other.sandbox.effective_policy["filesystem_policy"]["read_write"] =
            json!(["/sandbox", "/srv"]);
        let c = policy_landlock(&with_readback(&view, &other));
        assert_eq!(c.status, ClaimStatus::NotChecked);
        assert!(
            c.detail
                .starts_with("prerequisite failed: whether upstream adds its baseline paths follows from the comparison of policy.effective, which fails"),
            "{}",
            c.detail
        );
        assert_eq!(
            policy_effective(&input, &with_readback(&view, &other)).status,
            ClaimStatus::Fail
        );

        // include_workdir false: no workspace root is recorded, and one
        // that is fails.
        const NO_WORKDIR: &str = "version: 1
filesystem_policy:
  include_workdir: false
  read_only: [/usr, /lib, /etc]
  read_write: [/tmp]
landlock:
  compatibility: hard_requirement
";
        let (_, view) = fixture(NO_WORKDIR);
        let rb = view.tracker.readback().unwrap().clone();
        assert_eq!(rb.sandbox.workspace_root, None);
        let c = policy_landlock(&with_readback(&view, &rb));
        assert_eq!(c.status, ClaimStatus::Pass, "{}", c.detail);
        assert_eq!(c.detail, "Landlock hard_requirement; include_workdir false");
        let mut some = rb.clone();
        some.sandbox.workspace_root = Some("/sandbox".into());
        let c = policy_landlock(&with_readback(&view, &some));
        assert_eq!(c.status, ClaimStatus::Fail);
        assert_eq!(
            c.detail,
            r#"READBACK records the workspace root "/sandbox", but the policy sets include_workdir: false"#
        );
    }

    /// `routes.exposed` compares READBACK's routes with the admitted ones
    /// and CLOSED's re-read of their digest with READBACK's.
    #[test]
    fn routes_exposed_checks_the_routes_and_their_re_read() {
        let (_, view) = fixture(crate::test_support::values::POLICY_YAML);
        let rb = view.tracker.readback().unwrap().clone();
        assert_eq!(
            routes_exposed(&with_readback(&view, &rb)).status,
            ClaimStatus::Pass
        );
        type Edit = Box<dyn Fn(&mut Vec<ServiceReadback>)>;
        let edits: Vec<Edit> = vec![
            Box::new(|s| s[1].target_port = 7682),
            Box::new(|s| s[1].authorization_mode = "pass-through".into()),
            Box::new(|s| {
                s.pop();
            }),
            Box::new(|s| {
                s.push(ServiceReadback {
                    name: "zz".into(),
                    target_port: 22,
                    authorization_mode: "strip".into(),
                })
            }),
        ];
        for edit in edits {
            let mut changed = rb.clone();
            edit(&mut changed.sandbox.services);
            let c = routes_exposed(&with_readback(&view, &changed));
            assert_eq!(c.status, ClaimStatus::Fail);
            assert!(
                c.detail.starts_with("the service routes read back as ["),
                "{}",
                c.detail
            );
            assert!(
                c.detail.ends_with(
                    r#"not the admitted ["" -> port 8080 (strip), "term" -> port 7681 (strip)]"#
                ),
                "{}",
                c.detail
            );
        }
        // Routes admitted and read back on another port, but CLOSED re-read
        // the ones of the ledger: the digests differ.
        let mut request = view.tracker.request().unwrap().clone();
        request.sandbox.services[1].port = 7682;
        let mut repointed = rb.clone();
        repointed.sandbox.services[1].target_port = 7682;
        let d = Deployment {
            request: &request,
            ..with_readback(&view, &repointed)
        };
        let c = routes_exposed(&d);
        assert_eq!(c.status, ClaimStatus::Fail);
        assert_eq!(
            c.detail,
            "the service routes changed after READBACK: CLOSED re-read them with another services_sha256"
        );
    }
}
