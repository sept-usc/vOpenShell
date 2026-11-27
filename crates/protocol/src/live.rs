// SPDX-License-Identifier: Apache-2.0

//! The `live` record: state read at evidence time and bound into rd.
//!
//! `live_hash = SHA-256(canonical(live))`. attestd collects `live` itself
//! (the network-facing endpoint has no Docker or systemd access) and
//! hashes the typed value, so the verifier can recompute the hash from the
//! bundle.
//!
//! This module also holds the pure collection rules, so that attestd and
//! the tests produce identical records: which containers are listed
//! ([`LiveScope`]), how a `docker container inspect` object becomes a
//! [`LiveContainer`] ([`container_from_inspect`]), the default-deny
//! classification and masking rule ([`LiveMask`], [`classify`]) and the
//! consistency checks of [`assemble_live`].
//!
//! Masking is default-deny (design section 2). A container's image ID is shown
//! only if it is the pinned supervisor image (for a supervisor) or the
//! image IMAGE records for the sandbox (for its workload). Every other
//! container is classified [`ContainerRole::Unknown`] and shows
//! [`UNKNOWN_IMAGE_ID`]: evidence still renders (and the verifier fails it
//! as unknown), and the READBACK-time `live` op refuses
//! ([`LiveState::ensure_classified`]). Workloads are classified by
//! OpenShell's `openshell.ai/sandbox-name` label and role `sandbox`;
//! supervisors by role label `supervisor` **and** the pinned supervisor
//! image.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::bytes::Digest32;
use crate::canonical::to_canonical_vec;
use crate::deploy::parse_sha256_ref;
use crate::encoding::sha256;
use crate::error::{ProtocolError, Result};

/// Docker label naming the managing system (`openshell` for containers of
/// OpenShell's Docker driver; upstream `openshell-core::driver_utils`).
pub const LABEL_MANAGED_BY: &str = "openshell.ai/managed-by";
/// Value of [`LABEL_MANAGED_BY`] on OpenShell containers.
pub const MANAGED_BY_OPENSHELL: &str = "openshell";
/// Docker label with the container's role: `sandbox`, `supervisor`, ...
pub const LABEL_ISOLATION_ROLE: &str = "openshell.ai/isolation-role";
/// Role label of a workload container.
pub const ROLE_SANDBOX: &str = "sandbox";
/// Role label of a supervisor container.
pub const ROLE_SUPERVISOR: &str = "supervisor";
/// Docker label with the sandbox name, on workload and supervisor
/// containers.
pub const LABEL_SANDBOX_NAME: &str = "openshell.ai/sandbox-name";
/// Docker label with the gateway's sandbox namespace (the run label in local
/// tests).
pub const LABEL_SANDBOX_NAMESPACE: &str = "openshell.ai/sandbox-namespace";

/// Which containers `live` lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LiveScope {
    /// Every container on the host (appliance).
    All,
    /// Only the containers of one local test run (mock platform only):
    /// OpenShell containers with `openshell.ai/sandbox-namespace=<label>`.
    Namespace(String),
}

impl LiveScope {
    /// The `docker` arguments whose output, parsed with
    /// [`parse_container_ids`], is the full IDs of the containers in scope.
    /// Fails for a label that is empty, longer than 128 bytes or not of
    /// `[A-Za-z0-9._-]`.
    pub fn ps_command(&self) -> Result<Vec<String>> {
        let mut args: Vec<String> = ["ps", "-a", "-q", "--no-trunc"]
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        if let LiveScope::Namespace(label) = self {
            if label.is_empty()
                || label.len() > 128
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                return Err(invalid("live scope", format!("bad run label {label:?}")));
            }
            args.push("--filter".into());
            args.push(format!("label={LABEL_SANDBOX_NAMESPACE}={label}"));
        }
        Ok(args)
    }
}

fn invalid(what: &'static str, reason: impl Into<String>) -> ProtocolError {
    ProtocolError::Invalid {
        what,
        reason: reason.into(),
    }
}

/// True for a full Docker container ID (64 lowercase hex characters).
pub fn is_container_id(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Parses `docker ps -q --no-trunc` output: full IDs, sorted and
/// deduplicated. Any other line fails.
pub fn parse_container_ids(stdout: &str) -> Result<Vec<String>> {
    let mut ids = Vec::new();
    for line in stdout.lines() {
        let id = line.trim();
        if id.is_empty() {
            continue;
        }
        if !is_container_id(id) {
            return Err(invalid("docker ps output", "malformed container ID"));
        }
        ids.push(id.to_string());
    }
    ids.sort();
    ids.dedup();
    Ok(ids)
}

/// Checks a systemd InvocationID (32 lowercase hex characters, or empty
/// when the unit is not running).
pub fn check_invocation_id(v: &str) -> Result<()> {
    if v.is_empty()
        || (v.len() == 32
            && v.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    {
        Ok(())
    } else {
        Err(invalid(
            "systemd InvocationID",
            format!("{v:?} is malformed"),
        ))
    }
}

/// A label of a `docker inspect` container object.
pub fn container_label<'a>(inspect: &'a Value, key: &str) -> Option<&'a str> {
    inspect.get("Config")?.get("Labels")?.get(key)?.as_str()
}

/// What the ledger says about the containers `live` may show (see the
/// module docs). [`crate::tracker::LedgerTracker::live_mask`] builds it from
/// the ledger; attestd adds the supervisor image from its own
/// configuration. Comparing two masks tells whether the ledger changed the
/// classification during a collection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LiveMask {
    /// The pinned supervisor image ID (`sha256:<hex>`). Without it, no
    /// container is classified as a supervisor.
    pub supervisor_image_id: Option<String>,
    /// Sandbox name -> the image ID IMAGE records for it (`sha256:<hex>`),
    /// for the admitted sandbox once IMAGE is recorded.
    pub sandbox_images: BTreeMap<String, String>,
}

/// The image ID `live` shows for a container whose image the ledger does
/// not account for ([`ContainerRole::Unknown`]; see the module docs). It is
/// not of the `sha256:<hex>` form, so it never equals an image ID the
/// ledger records or a verifier expects.
pub const UNKNOWN_IMAGE_ID: &str = "unknown";

/// The role a [`LiveContainer`] was classified with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ContainerRole {
    /// The workload container of an admitted sandbox.
    Workload,
    /// The supervisor container of an admitted sandbox, running the pinned
    /// supervisor image.
    Supervisor,
    /// Anything else. Its image ID is [`UNKNOWN_IMAGE_ID`]; the verifier
    /// fails it and READBACK refuses it.
    Unknown,
}

impl ContainerRole {
    /// Wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            ContainerRole::Workload => "workload",
            ContainerRole::Supervisor => "supervisor",
            ContainerRole::Unknown => "unknown",
        }
    }
}

impl fmt::Display for ContainerRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Classifies a container and chooses the image ID `live` shows for it
/// (see the module docs). `actual_image` is the container's `Image` as
/// Docker reports it. Returns `(role, owner, image_id)`.
pub fn classify(
    inspect: &Value,
    actual_image: &str,
    mask: &LiveMask,
) -> (ContainerRole, String, String) {
    let unknown = || {
        (
            ContainerRole::Unknown,
            String::new(),
            UNKNOWN_IMAGE_ID.to_string(),
        )
    };
    if container_label(inspect, LABEL_MANAGED_BY) != Some(MANAGED_BY_OPENSHELL) {
        return unknown();
    }
    let Some(sandbox) = container_label(inspect, LABEL_SANDBOX_NAME) else {
        return unknown();
    };
    let Some(recorded) = mask.sandbox_images.get(sandbox) else {
        return unknown();
    };
    match container_label(inspect, LABEL_ISOLATION_ROLE) {
        Some(ROLE_SUPERVISOR)
            if parse_sha256_ref(actual_image).is_ok()
                && mask.supervisor_image_id.as_deref() == Some(actual_image) =>
        {
            (
                ContainerRole::Supervisor,
                sandbox.to_string(),
                actual_image.to_string(),
            )
        }
        Some(ROLE_SANDBOX)
            if parse_sha256_ref(actual_image).is_ok() && recorded == actual_image =>
        {
            (
                ContainerRole::Workload,
                sandbox.to_string(),
                actual_image.to_string(),
            )
        }
        _ => unknown(),
    }
}

fn str_at<'a>(v: &'a Value, path: &[&str]) -> Result<&'a str> {
    let mut cur = v;
    for p in path {
        cur = cur
            .get(*p)
            .ok_or_else(|| invalid("docker inspect", format!("missing {}", path.join("."))))?;
    }
    cur.as_str().ok_or_else(|| {
        invalid(
            "docker inspect",
            format!("{} is not a string", path.join(".")),
        )
    })
}

/// Converts one `docker container inspect` object into a [`LiveContainer`],
/// classified and masked with `mask` ([`classify`]).
pub fn container_from_inspect(inspect: &Value, mask: &LiveMask) -> Result<LiveContainer> {
    let id = str_at(inspect, &["Id"])?;
    let name = str_at(inspect, &["Name"])?;
    let image = str_at(inspect, &["Image"])?;
    let restart_count = inspect
        .get("RestartCount")
        .and_then(Value::as_u64)
        .ok_or_else(|| invalid("docker inspect", "missing RestartCount"))?;
    let running = inspect
        .get("State")
        .and_then(|s| s.get("Running"))
        .and_then(Value::as_bool)
        .ok_or_else(|| invalid("docker inspect", "State.Running is not a boolean"))?;
    let (role, owner, image_id) = classify(inspect, image, mask);
    Ok(LiveContainer {
        id: id.to_string(),
        name: name.strip_prefix('/').unwrap_or(name).to_string(),
        running,
        started_at: str_at(inspect, &["State", "StartedAt"])?.to_string(),
        restart_count,
        image_id,
        role,
        owner,
    })
}

/// Builds `live` from the listed container IDs (from
/// [`parse_container_ids`]), the `docker container inspect` output for
/// exactly those IDs, and the unit invocation IDs. Fails unless the
/// inspect output describes exactly the listed containers (the container
/// set changed in between).
pub fn assemble_live(
    ids: &[String],
    inspect: &Value,
    units: LiveUnits,
    mask: &LiveMask,
) -> Result<LiveState> {
    let objects: &[Value] = if ids.is_empty() {
        &[]
    } else {
        inspect
            .as_array()
            .ok_or_else(|| invalid("docker inspect", "output is not an array"))?
    };
    let mut containers = objects
        .iter()
        .map(|o| container_from_inspect(o, mask))
        .collect::<Result<Vec<_>>>()?;
    containers.sort_by(|a, b| a.id.cmp(&b.id));
    if containers.len() != ids.len() || containers.iter().zip(ids).any(|(c, id)| &c.id != id) {
        return Err(invalid(
            "live",
            "the container set changed during collection",
        ));
    }
    for u in [
        &units.dockerd,
        &units.openshell_gateway,
        &units.vopenshell_guest,
    ] {
        check_invocation_id(u)?;
    }
    let mut live = LiveState { containers, units };
    live.normalize();
    Ok(live)
}

/// One Docker container as seen at evidence time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveContainer {
    /// Full container ID (64 hex characters).
    pub id: String,
    /// Container name without the leading `/`.
    pub name: String,
    /// `State.Running`.
    pub running: bool,
    /// `State.StartedAt`, exactly as Docker reports it.
    pub started_at: String,
    /// `RestartCount`.
    pub restart_count: u64,
    /// The image ID shown under the default-deny rule: `sha256:<hex>`, or
    /// [`UNKNOWN_IMAGE_ID`] for an unknown container.
    pub image_id: String,
    /// The role the container was classified with.
    pub role: ContainerRole,
    /// The sandbox it belongs to; empty for an unknown container.
    pub owner: String,
}

/// systemd `InvocationID`s of the critical units (32 lowercase hex
/// characters each; empty if the unit is not running).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveUnits {
    /// `docker.service`.
    pub dockerd: String,
    /// `openshell-gateway.service`.
    pub openshell_gateway: String,
    /// `vopenshell-guest-endpoint.service` (the long-lived guest unit).
    pub vopenshell_guest: String,
}

impl LiveUnits {
    /// Checks that every unit is running: a non-empty, well-formed
    /// InvocationID each (required in READBACK's record).
    pub fn ensure_running(&self) -> Result<()> {
        for (unit, id) in [
            ("dockerd", &self.dockerd),
            ("openshell_gateway", &self.openshell_gateway),
            ("vopenshell_guest", &self.vopenshell_guest),
        ] {
            if id.is_empty() {
                return Err(invalid(
                    "live units",
                    format!("unit {unit} is not running (empty InvocationID)"),
                ));
            }
            check_invocation_id(id)?;
        }
        Ok(())
    }
}

/// State read at evidence time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveState {
    /// Containers, sorted by `id` (see [`LiveState::normalize`]).
    pub containers: Vec<LiveContainer>,
    /// Unit invocation IDs.
    pub units: LiveUnits,
}

impl LiveState {
    /// Sorts containers by ID so equal states hash equally. attestd calls
    /// this on every record before hashing it into rd and on READBACK's
    /// record before appending it ([`assemble_live`] does too).
    pub fn normalize(&mut self) {
        self.containers.sort_by(|a, b| a.id.cmp(&b.id));
    }

    /// Checks that the containers are sorted by ID without duplicates and
    /// every ID is a full container ID (the form READBACK records).
    pub fn check_normalized(&self) -> Result<()> {
        if !self.containers.iter().all(|c| is_container_id(&c.id)) {
            return Err(invalid("live", "a container ID is not a full container ID"));
        }
        if !self.containers.windows(2).all(|w| w[0].id < w[1].id) {
            return Err(invalid(
                "live",
                "containers are not sorted by ID or are listed twice",
            ));
        }
        Ok(())
    }

    /// Fails if any container is [`ContainerRole::Unknown`]. The `live` op
    /// whose record READBACK embeds runs this, so a READBACK never records
    /// an unaccounted container.
    pub fn ensure_classified(&self) -> Result<()> {
        match self
            .containers
            .iter()
            .find(|c| c.role == ContainerRole::Unknown)
        {
            Some(c) => Err(invalid(
                "live",
                format!(
                    "container {} ({}) is not accounted for by the ledger",
                    c.id, c.name
                ),
            )),
            None => Ok(()),
        }
    }

    /// The container with `id`.
    pub fn container(&self, id: &str) -> Option<&LiveContainer> {
        self.containers.iter().find(|c| c.id == id)
    }

    /// Canonical JSON bytes of this record.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        to_canonical_vec(self)
    }

    /// `SHA-256(canonical(live))`.
    pub fn live_hash(&self) -> Result<Digest32> {
        Ok(sha256(&self.canonical_bytes()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample() -> LiveState {
        LiveState {
            containers: vec![LiveContainer {
                id: "c1".into(),
                name: "sandbox-demo".into(),
                running: true,
                started_at: "2026-10-06T00:00:00.000000000Z".into(),
                restart_count: 0,
                image_id: "sha256:00".into(),
                role: ContainerRole::Workload,
                owner: "demo".into(),
            }],
            units: LiveUnits {
                dockerd: "aa".into(),
                openshell_gateway: "bb".into(),
                vopenshell_guest: "cc".into(),
            },
        }
    }

    #[test]
    fn canonical_form_and_hash_vector() {
        let live = sample();
        let s = String::from_utf8(live.canonical_bytes().unwrap()).unwrap();
        assert_eq!(
            s,
            r#"{"containers":[{"id":"c1","image_id":"sha256:00","name":"sandbox-demo","owner":"demo","restart_count":0,"role":"workload","running":true,"started_at":"2026-10-06T00:00:00.000000000Z"}],"units":{"dockerd":"aa","openshell_gateway":"bb","vopenshell_guest":"cc"}}"#
        );
        assert_eq!(
            live.live_hash().unwrap(),
            crate::encoding::sha256(s.as_bytes())
        );
    }

    #[test]
    fn normalize_sorts_and_unknown_fields_rejected() {
        let mut live = sample();
        let mut c2 = live.containers[0].clone();
        c2.id = "a0".into();
        live.containers.push(c2);
        live.normalize();
        assert_eq!(live.containers[0].id, "a0");
        let bad = r#"{"containers":[],"units":{"dockerd":"","openshell_gateway":"","vopenshell_guest":"","extra":""}}"#;
        assert!(serde_json::from_str::<LiveState>(bad).is_err());
        // Roles are lowercase wire names.
        assert!(serde_json::from_value::<ContainerRole>(json!("Workload")).is_err());
        assert_eq!(
            serde_json::to_value(ContainerRole::Unknown).unwrap(),
            json!("unknown")
        );
    }

    #[test]
    fn normalized_and_classified_checks() {
        let c = |id: char, role: ContainerRole| LiveContainer {
            id: id.to_string().repeat(64),
            name: "n".into(),
            running: true,
            started_at: "t".into(),
            restart_count: 0,
            image_id: "sha256:00".into(),
            role,
            owner: "demo".into(),
        };
        let units = LiveUnits {
            dockerd: "0123456789abcdef0123456789abcdef".into(),
            openshell_gateway: "0123456789abcdef0123456789abcdef".into(),
            vopenshell_guest: "0123456789abcdef0123456789abcdef".into(),
        };
        let mut live = LiveState {
            containers: vec![
                c('a', ContainerRole::Workload),
                c('b', ContainerRole::Supervisor),
            ],
            units,
        };
        live.check_normalized().unwrap();
        live.ensure_classified().unwrap();
        live.units.ensure_running().unwrap();
        live.containers.reverse();
        assert!(live.check_normalized().is_err());
        live.containers = vec![
            c('a', ContainerRole::Workload),
            c('a', ContainerRole::Workload),
        ];
        assert!(live.check_normalized().is_err());
        live.containers = vec![c('a', ContainerRole::Unknown)];
        let e = live.ensure_classified().unwrap_err().to_string();
        assert!(e.contains("not accounted for"), "{e}");
        live.containers[0].id = "short".into();
        assert!(live.check_normalized().is_err());
        live.units.openshell_gateway = String::new();
        assert!(live.units.ensure_running().is_err());
        live.units.openshell_gateway = "XYZ".into();
        assert!(live.units.ensure_running().is_err());
    }

    fn inspect(id: &str, labels: &[(&str, String)], image: &str) -> Value {
        let labels: serde_json::Map<String, Value> = labels
            .iter()
            .map(|(k, v)| ((*k).to_string(), json!(v)))
            .collect();
        json!({
            "Id": id,
            "Name": format!("/c-{}", &id[..4]),
            "Image": image,
            "RestartCount": 0,
            "State": {"Running": true, "StartedAt": "2026-10-06T00:00:00.123456789Z"},
            "Config": {"Labels": labels},
        })
    }

    fn sha(c: char) -> String {
        format!("sha256:{}", c.to_string().repeat(64))
    }

    fn openshell(role: &str, sandbox: &str) -> Vec<(&'static str, String)> {
        vec![
            (LABEL_MANAGED_BY, MANAGED_BY_OPENSHELL.to_string()),
            (LABEL_ISOLATION_ROLE, role.to_string()),
            (LABEL_SANDBOX_NAME, sandbox.to_string()),
        ]
    }

    fn mask() -> LiveMask {
        LiveMask {
            supervisor_image_id: Some(sha('5')),
            sandbox_images: BTreeMap::from([("plain".to_string(), sha('1'))]),
        }
    }

    fn one(
        m: &LiveMask,
        labels: &[(&'static str, String)],
        image: &str,
        id: &str,
    ) -> (ContainerRole, String, String) {
        let c = container_from_inspect(&inspect(id, labels, image), m).unwrap();
        (c.role, c.owner, c.image_id)
    }

    #[test]
    fn classification_is_default_deny() {
        // The masked value is a wire value and never an image ID.
        assert_eq!(UNKNOWN_IMAGE_ID, "unknown");
        assert!(parse_sha256_ref(UNKNOWN_IMAGE_ID).is_err());
        let m = mask();
        let a = "a".repeat(64);
        let unknown = (
            ContainerRole::Unknown,
            String::new(),
            UNKNOWN_IMAGE_ID.to_string(),
        );
        // Workloads: shown only if they run the recorded image.
        assert_eq!(
            one(&m, &openshell("sandbox", "plain"), &sha('1'), &a),
            (ContainerRole::Workload, "plain".into(), sha('1'))
        );
        assert_eq!(
            one(&m, &openshell("sandbox", "plain"), &sha('9'), &a),
            unknown
        );
        // Supervisors need the role label and the pinned image.
        assert_eq!(
            one(&m, &openshell("supervisor", "plain"), &sha('5'), &a),
            (ContainerRole::Supervisor, "plain".into(), sha('5'))
        );
        assert_eq!(
            one(&m, &openshell("supervisor", "plain"), &sha('9'), &a),
            unknown
        );
        let no_pin = LiveMask {
            supervisor_image_id: None,
            ..mask()
        };
        assert_eq!(
            one(&no_pin, &openshell("supervisor", "plain"), &sha('5'), &a),
            unknown
        );
        // A sandbox the ledger does not know, a missing name, another role,
        // or an image that only claims some labels.
        for labels in [
            openshell("sandbox", "stranger"),
            vec![
                (LABEL_MANAGED_BY, MANAGED_BY_OPENSHELL.to_string()),
                (LABEL_ISOLATION_ROLE, "sandbox".to_string()),
            ],
            openshell("staging", "plain"),
            openshell("identity", "plain"),
            vec![
                (LABEL_ISOLATION_ROLE, "sandbox".to_string()),
                (LABEL_SANDBOX_NAME, "plain".to_string()),
            ],
            vec![],
        ] {
            assert_eq!(one(&m, &labels, &sha('1'), &a), unknown, "{labels:?}");
        }
        // Projection details.
        let c = container_from_inspect(&inspect(&a, &openshell("sandbox", "plain"), &sha('1')), &m)
            .unwrap();
        assert_eq!(c.name, "c-aaaa");
        assert!(c.running);
        let mut bad = inspect(&a, &[], &sha('1'));
        bad["State"]["Running"] = json!("yes");
        assert!(container_from_inspect(&bad, &m).is_err());
    }

    #[test]
    fn ids_units_and_assembly() {
        let a = "a".repeat(64);
        let b = "b".repeat(64);
        assert_eq!(
            parse_container_ids(&format!("{b}\n{a}\n\n{a}\n")).unwrap(),
            vec![a.clone(), b.clone()]
        );
        assert!(parse_container_ids("abc\n").is_err());
        assert!(parse_container_ids(&"A".repeat(64)).is_err());
        check_invocation_id("").unwrap();
        check_invocation_id("0123456789abcdef0123456789abcdef").unwrap();
        assert!(check_invocation_id("XYZ").is_err());
        assert_eq!(
            LiveScope::All.ps_command().unwrap(),
            vec!["ps", "-a", "-q", "--no-trunc"]
        );
        assert_eq!(
            LiveScope::Namespace("e2e-pv-1a2b3c".into())
                .ps_command()
                .unwrap(),
            vec![
                "ps",
                "-a",
                "-q",
                "--no-trunc",
                "--filter",
                "label=openshell.ai/sandbox-namespace=e2e-pv-1a2b3c"
            ]
        );
        for bad in ["", "a b", "a=b", "x,label=y"] {
            assert!(
                LiveScope::Namespace(bad.into()).ps_command().is_err(),
                "{bad}"
            );
        }

        let units = LiveUnits {
            dockerd: "0123456789abcdef0123456789abcdef".into(),
            openshell_gateway: String::new(),
            vopenshell_guest: String::new(),
        };
        let ids = vec![a.clone(), b.clone()];
        let arr = json!([
            inspect(&b, &openshell("supervisor", "plain"), &sha('5')),
            inspect(&a, &openshell("sandbox", "plain"), &sha('1'))
        ]);
        let live = assemble_live(&ids, &arr, units.clone(), &mask()).unwrap();
        assert_eq!(live.containers[0].id, a);
        assert_eq!(live.containers[1].role, ContainerRole::Supervisor);
        live.ensure_classified().unwrap();
        // A container that appeared or vanished in between.
        assert!(assemble_live(&ids[..1], &arr, units.clone(), &mask()).is_err());
        assert!(assemble_live(&ids, &json!([arr[0].clone()]), units.clone(), &mask()).is_err());
        // No containers: inspect is not run.
        let empty = assemble_live(&[], &Value::Null, units.clone(), &mask()).unwrap();
        assert!(empty.containers.is_empty());
        let mut bad_units = units;
        bad_units.vopenshell_guest = "nope".into();
        assert!(assemble_live(&[], &Value::Null, bad_units, &mask()).is_err());
    }
}
