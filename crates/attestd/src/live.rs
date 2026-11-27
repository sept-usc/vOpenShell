// SPDX-License-Identifier: Apache-2.0

//! The `live` record (design section 2, evidence binding), read by attestd
//! itself.
//!
//! The network-facing endpoint runs as an unprivileged user without Docker
//! or systemd access, so it cannot read (or forge) `live`. attestd lists
//! every container in scope (`docker ps`), inspects them
//! (`docker container inspect`), reads the systemd
//! `InvocationID`s of `docker.service`, `openshell-gateway.service` and
//! `vopenshell-guest-endpoint.service`, and applies the pure rules of
//! `vopenshell_protocol::live`: default-deny classification and masking
//! with the ledger's part of the mask
//! ([`crate::ledger::Ledger::live_mask`]) plus the pinned supervisor image
//! ([`SupervisorPin`]), ordering and consistency. A container the ledger
//! does not account for shows role `unknown` and image `unknown`
//! (`vopenshell_protocol::live::UNKNOWN_IMAGE_ID`): evidence still renders
//! (the verifier fails it), and the controller-only `live` op, whose record
//! READBACK embeds, refuses it ([`crate::server`]). An unchanged system
//! yields an identical record.
//!
//! A unit's `InvocationID` is recorded only while the unit is `active`;
//! any other state (stopped, failed, restarting, missing) is recorded as an
//! empty ID, meaning "not running". systemd keeps the last `InvocationID`
//! of a unit that has stopped, so the ID alone would not show that the
//! unit is gone. A unit that is not running never makes evidence fail
//! (a FAULTed machine still answers); the ledger refuses a READBACK that
//! shows one ([`crate::ledger`]).
//!
//! Child processes run with a timeout, stdin closed and bounded output.
//! `UnitsSource::Static`, `LiveScope::Namespace` and
//! [`SupervisorPin::Unpinned`] are mock-platform options (enforced in
//! [`crate::config`]).

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context as _, anyhow, bail};
use tokio::io::{AsyncRead, AsyncReadExt as _};
use vopenshell_protocol::deploy::parse_sha256_ref;
use vopenshell_protocol::live::{assemble_live, check_invocation_id, parse_container_ids};
use vopenshell_protocol::{LiveMask, LiveScope, LiveState, LiveUnits};

/// Timeout of one child process.
const CMD_TIMEOUT: Duration = Duration::from_secs(20);
/// Maximum captured stdout of one child process.
const MAX_STDOUT: usize = 16 * 1024 * 1024;
/// Largest image list read ([`SupervisorPin::ImagesList`]).
const MAX_IMAGES_LIST_BYTES: u64 = 64 * 1024;

/// Where unit invocation IDs come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnitsSource {
    /// `systemctl show --property=ActiveState,InvocationID <unit>` (see
    /// [`unit_invocation_id`]).
    Systemd {
        /// `systemctl` binary.
        systemctl: PathBuf,
        /// Docker unit.
        dockerd_unit: String,
        /// Gateway unit.
        gateway_unit: String,
        /// Endpoint unit.
        guest_unit: String,
    },
    /// Fixed values (mock platform only).
    Static(LiveUnits),
}

impl UnitsSource {
    /// Parses `DOCKERD,GATEWAY,GUEST` (each 32 lowercase hex characters or
    /// empty).
    pub fn parse_static(s: &str) -> anyhow::Result<Self> {
        let parts: Vec<&str> = s.split(',').collect();
        let [d, g, e] = parts.as_slice() else {
            bail!("static units need three comma-separated values");
        };
        for v in [d, g, e] {
            check_invocation_id(v)?;
        }
        Ok(Self::Static(LiveUnits {
            dockerd: (*d).to_string(),
            openshell_gateway: (*g).to_string(),
            vopenshell_guest: (*e).to_string(),
        }))
    }
}

/// Where attestd takes the pinned supervisor image ID from. `live`
/// classifies a container as a supervisor only if it carries OpenShell's
/// supervisor role label **and** runs exactly this image
/// (`vopenshell_protocol::live::classify`); the verifier compares the
/// recorded supervisor image with the release manifest's pin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SupervisorPin {
    /// Given on the command line (`--supervisor-image-id`, `sha256:<hex>`).
    Fixed(String),
    /// The entry for `reference` in the measured image list (gce default:
    /// `/usr/share/vopenshell/images/images.tsv` in the verity-protected
    /// root, one `<tar> <tar sha256> <image ref> <image id>` per line, the
    /// IDs `vopenshell-images.service` checks Docker reports).
    ImagesList {
        /// The image list.
        path: PathBuf,
        /// The supervisor image reference to look up.
        reference: String,
    },
    /// No pin (mock only): no container is classified as a supervisor, so
    /// every supervisor shows as unknown and no READBACK can be recorded.
    Unpinned,
}

impl SupervisorPin {
    /// Resolves the pin at start (before GENESIS). A missing or malformed
    /// list, or one that does not name the reference exactly once, is an
    /// error.
    pub fn resolve(&self) -> anyhow::Result<Option<String>> {
        match self {
            SupervisorPin::Fixed(id) => {
                parse_sha256_ref(id).map_err(|e| anyhow!("supervisor image ID {id:?}: {e}"))?;
                Ok(Some(id.clone()))
            }
            SupervisorPin::ImagesList { path, reference } => {
                let file = std::fs::File::open(path)
                    .with_context(|| format!("opening the image list {}", path.display()))?;
                let mut text = String::new();
                file.take(MAX_IMAGES_LIST_BYTES + 1)
                    .read_to_string(&mut text)
                    .with_context(|| format!("reading the image list {}", path.display()))?;
                anyhow::ensure!(
                    text.len() as u64 <= MAX_IMAGES_LIST_BYTES,
                    "the image list {} is larger than {MAX_IMAGES_LIST_BYTES} bytes",
                    path.display()
                );
                image_id_from_list(&text, reference)
                    .map(Some)
                    .with_context(|| format!("image list {}", path.display()))
            }
            SupervisorPin::Unpinned => Ok(None),
        }
    }
}

/// The image ID an image list (`<tar> <tar sha256> <image ref> <image id>`
/// per line; blank lines and `#` comments skipped) records for
/// `reference`. Every line must have exactly four fields, the reference
/// must appear exactly once, and its ID must be `sha256:<hex>`.
pub fn image_id_from_list(text: &str, reference: &str) -> anyhow::Result<String> {
    let mut found = None;
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [_tar, _sha, image_ref, id] = fields.as_slice() else {
            bail!("line {} does not have exactly four fields", n + 1);
        };
        if *image_ref != reference {
            continue;
        }
        if found.is_some() {
            bail!("{reference} is listed more than once");
        }
        parse_sha256_ref(id).map_err(|e| anyhow!("the image ID of {reference}: {e}"))?;
        found = Some((*id).to_string());
    }
    found.ok_or_else(|| anyhow!("{reference} is not listed"))
}

/// Reads `live`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveCollector {
    /// `docker` CLI binary.
    pub docker: PathBuf,
    /// Unit source.
    pub units: UnitsSource,
    /// Container scope.
    pub scope: LiveScope,
    /// The pinned supervisor image ID (`sha256:<hex>`), resolved at start
    /// from the configured [`SupervisorPin`]. `None`: no container is
    /// classified as a supervisor.
    pub supervisor_image_id: Option<String>,
}

async fn read_bounded<R: AsyncRead + Unpin>(mut r: R, max: usize) -> anyhow::Result<Vec<u8>> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = r.read(&mut chunk).await?;
        if n == 0 {
            return Ok(buf);
        }
        if buf.len() + n > max {
            bail!("output larger than {max} bytes");
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// Runs `program args` and returns stdout; fails on a non-zero exit, a
/// timeout or oversized output. stderr is discarded.
async fn run(program: &Path, args: &[String]) -> anyhow::Result<Vec<u8>> {
    let name = program
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut child = tokio::process::Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("starting {name}"))?;
    let stdout = child.stdout.take().ok_or_else(|| anyhow!("no stdout"))?;
    let work = async {
        let (out, status) = tokio::join!(read_bounded(stdout, MAX_STDOUT), child.wait());
        let out = out?;
        let status = status?;
        if !status.success() {
            bail!("{name} failed ({status})");
        }
        Ok(out)
    };
    match tokio::time::timeout(CMD_TIMEOUT, work).await {
        Ok(r) => r,
        Err(_) => bail!("{name} timed out after {} s", CMD_TIMEOUT.as_secs()),
    }
}

/// The `InvocationID` to record from `systemctl show
/// --property=ActiveState,InvocationID` output: the ID while the unit is
/// `active`, empty (not running) in any other state. Both properties must
/// be present and the ID well formed.
pub fn unit_invocation_id(show: &str) -> anyhow::Result<String> {
    let (mut active, mut id) = (None, None);
    for line in show.lines() {
        match line.split_once('=') {
            Some(("ActiveState", v)) => active = Some(v.trim()),
            Some(("InvocationID", v)) => id = Some(v.trim()),
            _ => {}
        }
    }
    let (Some(active), Some(id)) = (active, id) else {
        bail!("systemctl show did not report ActiveState and InvocationID");
    };
    check_invocation_id(id)?;
    Ok(if active == "active" {
        id.to_string()
    } else {
        String::new()
    })
}

impl LiveCollector {
    async fn unit_id(systemctl: &Path, unit: &str) -> anyhow::Result<String> {
        let args: Vec<String> = ["show", "--property=ActiveState,InvocationID", "--", unit]
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let out = run(systemctl, &args).await?;
        unit_invocation_id(
            std::str::from_utf8(&out).map_err(|_| anyhow!("systemctl output is not UTF-8"))?,
        )
    }

    async fn units(&self) -> anyhow::Result<LiveUnits> {
        match &self.units {
            UnitsSource::Static(u) => Ok(u.clone()),
            UnitsSource::Systemd {
                systemctl,
                dockerd_unit,
                gateway_unit,
                guest_unit,
            } => Ok(LiveUnits {
                dockerd: Self::unit_id(systemctl, dockerd_unit).await?,
                openshell_gateway: Self::unit_id(systemctl, gateway_unit).await?,
                vopenshell_guest: Self::unit_id(systemctl, guest_unit).await?,
            }),
        }
    }

    /// The full mask: the ledger's part (the sandbox's image) with this
    /// collector's pinned supervisor image.
    pub fn mask(&self, ledger: &LiveMask) -> LiveMask {
        LiveMask {
            supervisor_image_id: self.supervisor_image_id.clone(),
            ..ledger.clone()
        }
    }

    async fn collect_once(&self, mask: &LiveMask) -> anyhow::Result<LiveState> {
        let listed = run(&self.docker, &self.scope.ps_command()?).await?;
        let ids = parse_container_ids(
            std::str::from_utf8(&listed).map_err(|_| anyhow!("docker ps output is not UTF-8"))?,
        )?;
        let inspect = if ids.is_empty() {
            serde_json::Value::Null
        } else {
            let mut args = vec!["container".to_string(), "inspect".to_string()];
            args.extend(ids.iter().cloned());
            let out = run(&self.docker, &args).await?;
            serde_json::from_slice(&out).context("docker inspect JSON")?
        };
        let units = self.units().await?;
        Ok(assemble_live(&ids, &inspect, units, mask)?)
    }

    /// Reads `live`: containers sorted by ID, each classified and masked
    /// with the ledger's part of the mask `ledger_mask` and the pinned
    /// supervisor image. Retries once if a container appears or disappears
    /// between listing and inspection.
    pub async fn collect(&self, ledger_mask: &LiveMask) -> anyhow::Result<LiveState> {
        let mask = self.mask(ledger_mask);
        match self.collect_once(&mask).await {
            Ok(l) => Ok(l),
            Err(e) => {
                tracing::debug!(error = %format!("{e:#}"), "live collection failed once; retrying");
                self.collect_once(&mask).await
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::testutil::{TestDir, supervisor_image};
    use serde_json::{Value, json};
    use std::collections::BTreeMap;
    use vopenshell_protocol::live::{
        LABEL_ISOLATION_ROLE, LABEL_MANAGED_BY, LABEL_SANDBOX_NAME, LABEL_SANDBOX_NAMESPACE,
        MANAGED_BY_OPENSHELL, UNKNOWN_IMAGE_ID,
    };
    use vopenshell_protocol::{ContainerRole, LiveMask};

    /// Writes an executable shell script. A child process writes it, so
    /// this process never holds a writable descriptor that a concurrently
    /// forked child could inherit (exec would then fail with ETXTBSY).
    pub(crate) fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
        use std::io::Write as _;
        let path = dir.join(name);
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "cat > \"$1\" && chmod 0755 \"$1\"", "sh"])
            .arg(&path)
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(format!("#!/bin/sh\n{body}\n").as_bytes())
            .unwrap();
        assert!(child.wait().unwrap().success());
        path
    }

    /// A `docker container inspect` object.
    pub(crate) fn inspect(id: &str, labels: &[(&str, &str)], image: &str) -> Value {
        let labels: serde_json::Map<String, Value> = labels
            .iter()
            .map(|(k, v)| ((*k).to_string(), json!(v)))
            .collect();
        json!({
            "Id": id,
            "Name": format!("/c-{}", &id[..8]),
            "Image": image,
            "RestartCount": 0,
            "State": {"Running": true, "StartedAt": "2026-10-06T00:00:00.1Z"},
            "Config": {"Labels": labels},
        })
    }

    /// The labels OpenShell puts on a sandbox's `role` container.
    pub(crate) fn openshell_labels<'a>(role: &'a str, sandbox: &'a str) -> Vec<(&'a str, &'a str)> {
        vec![
            (LABEL_MANAGED_BY, MANAGED_BY_OPENSHELL),
            (LABEL_ISOLATION_ROLE, role),
            (LABEL_SANDBOX_NAME, sandbox),
        ]
    }

    /// Turns a `docker ps --filter` value into a file name.
    fn filter_file(filter: &str) -> String {
        let safe: String = filter
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect();
        format!("ps-{safe}")
    }

    /// A fake `docker` serving `containers` (inspect objects): `ps` lists
    /// every ID, or with `--filter label=K=V` the IDs whose label K is V;
    /// `container inspect ID...` prints exactly those objects.
    pub(crate) fn fake_docker_with(dir: &Path, containers: &[Value]) -> PathBuf {
        let data = dir.join("docker-data");
        std::fs::create_dir_all(&data).unwrap();
        let mut by_filter: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut all = Vec::new();
        for c in containers {
            let id = c["Id"].as_str().unwrap().to_string();
            std::fs::write(data.join(format!("{id}.json")), c.to_string()).unwrap();
            if let Some(labels) = c["Config"]["Labels"].as_object() {
                for (k, v) in labels {
                    let filter = format!("label={k}={}", v.as_str().unwrap());
                    by_filter
                        .entry(filter_file(&filter))
                        .or_default()
                        .push(id.clone());
                }
            }
            all.push(id);
        }
        std::fs::write(data.join("ps-all"), all.join("\n") + "\n").unwrap();
        for (file, ids) in by_filter {
            std::fs::write(data.join(file), ids.join("\n") + "\n").unwrap();
        }
        let d = data.display();
        script(
            dir,
            "docker",
            &format!(
                r#"d="{d}"
case "$1" in
 ps)
  if [ "$5" = --filter ]; then
   f=$(printf '%s' "$6" | tr -c 'A-Za-z0-9' '_')
   [ -f "$d/ps-$f" ] && cat "$d/ps-$f"
   exit 0
  fi
  cat "$d/ps-all" ;;
 container)
  shift 2; sep=; printf '['
  for id in "$@"; do printf '%s' "$sep"; cat "$d/$id.json" || exit 5; sep=,; done
  printf ']' ;;
 *) exit 3 ;;
esac"#
            ),
        )
    }

    /// The image the workload of [`fake_docker`] runs.
    fn workload_image() -> String {
        format!("sha256:{}", "1".repeat(64))
    }

    /// A fake `docker` listing the workload (`a...`, sandbox `demo`) and the
    /// supervisor (`b...`) of one sandbox.
    pub(crate) fn fake_docker(dir: &Path) -> PathBuf {
        fake_docker_with(
            dir,
            &[
                inspect(
                    &"a".repeat(64),
                    &openshell_labels("sandbox", "demo"),
                    &workload_image(),
                ),
                inspect(
                    &"b".repeat(64),
                    &openshell_labels("supervisor", "demo"),
                    &supervisor_image(),
                ),
            ],
        )
    }

    fn collector(docker: PathBuf, scope: LiveScope) -> LiveCollector {
        LiveCollector {
            docker,
            units: UnitsSource::parse_static(",,").unwrap(),
            scope,
            supervisor_image_id: Some(supervisor_image()),
        }
    }

    #[test]
    fn static_units() {
        let id = "0123456789abcdef0123456789abcdef";
        let s = UnitsSource::parse_static(&format!("{id},,{id}")).unwrap();
        assert!(matches!(s, UnitsSource::Static(ref u) if u.openshell_gateway.is_empty()));
        assert!(UnitsSource::parse_static("a,b").is_err());
        assert!(UnitsSource::parse_static("XYZ,,").is_err());
    }

    #[tokio::test]
    async fn collects_classified_and_sorted_with_systemd_units() {
        let tmp = TestDir::new("live");
        let docker = fake_docker(tmp.path());
        let systemctl = script(
            tmp.path(),
            "systemctl",
            "printf 'InvocationID=0123456789abcdef0123456789abcdef\\nActiveState=active\\n'",
        );
        let col = LiveCollector {
            docker,
            units: UnitsSource::Systemd {
                systemctl,
                dockerd_unit: "docker.service".into(),
                gateway_unit: "openshell-gateway.service".into(),
                guest_unit: "vopenshell-guest-endpoint.service".into(),
            },
            scope: LiveScope::All,
            supervisor_image_id: Some(supervisor_image()),
        };
        let mask = LiveMask {
            sandbox_images: BTreeMap::from([("demo".to_string(), workload_image())]),
            ..LiveMask::default()
        };
        let live = col.collect(&mask).await.unwrap();
        assert_eq!(live.containers.len(), 2);
        assert_eq!(live.containers[0].id, "a".repeat(64));
        assert_eq!(live.containers[0].role, ContainerRole::Workload);
        assert_eq!(live.containers[0].owner, "demo");
        assert_eq!(live.containers[0].image_id, workload_image());
        assert_eq!(live.containers[1].role, ContainerRole::Supervisor);
        assert_eq!(live.containers[1].image_id, supervisor_image());
        assert_eq!(live.units.dockerd, "0123456789abcdef0123456789abcdef");
        live.ensure_classified().unwrap();
        // Identical state gives an identical record.
        assert_eq!(col.collect(&mask).await.unwrap(), live);
        // The collector adds its own supervisor pin to the ledger's mask.
        let pinned_elsewhere = LiveMask {
            supervisor_image_id: Some(format!("sha256:{}", "9".repeat(64))),
            ..mask.clone()
        };
        assert_eq!(col.collect(&pinned_elsewhere).await.unwrap(), live);
        // The ledger records another image for the sandbox: its workload is
        // unknown, while its supervisor runs the pinned image.
        let other = LiveMask {
            sandbox_images: BTreeMap::from([(
                "demo".to_string(),
                format!("sha256:{}", "2".repeat(64)),
            )]),
            ..LiveMask::default()
        };
        let swapped = col.collect(&other).await.unwrap();
        assert_eq!(swapped.containers[0].role, ContainerRole::Unknown);
        assert_eq!(swapped.containers[0].image_id, UNKNOWN_IMAGE_ID);
        assert_eq!(swapped.containers[1].role, ContainerRole::Supervisor);
        assert!(swapped.ensure_classified().is_err());
        // Without the ledger's mask, nothing is accounted for: both
        // containers are unknown and show no image.
        let bare = col.collect(&LiveMask::default()).await.unwrap();
        for c in &bare.containers {
            assert_eq!(c.role, ContainerRole::Unknown);
            assert_eq!(c.image_id, UNKNOWN_IMAGE_ID);
            assert!(c.owner.is_empty());
        }
        assert!(bare.ensure_classified().is_err());
        // Without a supervisor pin, the supervisor is unknown.
        let unpinned = LiveCollector {
            supervisor_image_id: None,
            ..col.clone()
        };
        let live = unpinned.collect(&mask).await.unwrap();
        assert_eq!(live.containers[0].role, ContainerRole::Workload);
        assert_eq!(live.containers[1].role, ContainerRole::Unknown);
        assert_eq!(live.containers[1].image_id, UNKNOWN_IMAGE_ID);
    }

    #[tokio::test]
    async fn namespace_scope_lists_one_run() {
        let tmp = TestDir::new("live-ns");
        let mut ours = openshell_labels("sandbox", "demo");
        ours.push((LABEL_SANDBOX_NAMESPACE, "run-1"));
        let mut theirs = openshell_labels("sandbox", "demo");
        theirs.push((LABEL_SANDBOX_NAMESPACE, "run-2"));
        let (a, b, c) = ("a".repeat(64), "b".repeat(64), "c".repeat(64));
        let docker = fake_docker_with(
            tmp.path(),
            &[
                inspect(&a, &ours, &workload_image()),
                inspect(&b, &theirs, &workload_image()),
                // Not an OpenShell container: no namespace label.
                inspect(&c, &[], &workload_image()),
            ],
        );
        let ids = |l: &LiveState| {
            l.containers
                .iter()
                .map(|c| c.id.clone())
                .collect::<Vec<_>>()
        };
        let run1 = collector(docker.clone(), LiveScope::Namespace("run-1".into()));
        let live = run1.collect(&LiveMask::default()).await.unwrap();
        assert_eq!(ids(&live), vec![a.clone()]);
        let all = collector(docker.clone(), LiveScope::All);
        assert_eq!(
            ids(&all.collect(&LiveMask::default()).await.unwrap()),
            vec![a, b, c]
        );
        // A run with nothing listed has no containers (and no inspect).
        let none = collector(docker.clone(), LiveScope::Namespace("run-3".into()));
        assert!(
            none.collect(&LiveMask::default())
                .await
                .unwrap()
                .containers
                .is_empty()
        );
        // A bad run label fails before docker runs.
        let bad = collector(docker, LiveScope::Namespace("a=b".into()));
        assert!(bad.collect(&LiveMask::default()).await.is_err());
    }

    #[test]
    fn unit_state() {
        let id = "0123456789abcdef0123456789abcdef";
        let show = |active: &str, inv: &str| format!("ActiveState={active}\nInvocationID={inv}\n");
        assert_eq!(unit_invocation_id(&show("active", id)).unwrap(), id);
        // Property order does not matter.
        assert_eq!(
            unit_invocation_id(&format!("InvocationID={id}\nActiveState=active\n")).unwrap(),
            id
        );
        // Any other state is recorded as not running, although systemd
        // keeps reporting the last InvocationID of a stopped unit.
        for state in [
            "inactive",
            "failed",
            "activating",
            "deactivating",
            "reloading",
        ] {
            assert_eq!(unit_invocation_id(&show(state, id)).unwrap(), "", "{state}");
        }
        // A missing unit.
        assert_eq!(unit_invocation_id(&show("inactive", "")).unwrap(), "");
        assert_eq!(unit_invocation_id(&show("active", "")).unwrap(), "");
        // Malformed or incomplete output is an error.
        assert!(unit_invocation_id(&show("active", "XYZ")).is_err());
        assert!(unit_invocation_id(&format!("InvocationID={id}\n")).is_err());
        assert!(unit_invocation_id("ActiveState=active\n").is_err());
        assert!(unit_invocation_id(id).is_err());
    }

    #[tokio::test]
    async fn stopped_units_are_recorded_as_not_running() {
        let tmp = TestDir::new("live-stopped");
        // The gateway unit has stopped but still reports its last ID.
        let systemctl = script(
            tmp.path(),
            "systemctl",
            "case \"$4\" in openshell-gateway.service) s=failed ;; *) s=active ;; esac\nprintf 'ActiveState=%s\\nInvocationID=0123456789abcdef0123456789abcdef\\n' \"$s\"",
        );
        let col = LiveCollector {
            docker: fake_docker(tmp.path()),
            units: UnitsSource::Systemd {
                systemctl,
                dockerd_unit: "docker.service".into(),
                gateway_unit: "openshell-gateway.service".into(),
                guest_unit: "vopenshell-guest-endpoint.service".into(),
            },
            scope: LiveScope::All,
            supervisor_image_id: None,
        };
        let live = col.collect(&LiveMask::default()).await.unwrap();
        assert_eq!(live.units.dockerd, "0123456789abcdef0123456789abcdef");
        assert_eq!(live.units.openshell_gateway, "");
        assert_eq!(
            live.units.vopenshell_guest,
            "0123456789abcdef0123456789abcdef"
        );
    }

    #[tokio::test]
    async fn failures_are_errors() {
        let tmp = TestDir::new("live-fail");
        let col = collector(
            script(tmp.path(), "docker", "exit 1"),
            LiveScope::Namespace("run-1".into()),
        );
        let none = LiveMask::default();
        assert!(col.collect(&none).await.is_err());
        let col = LiveCollector {
            docker: script(tmp.path(), "docker2", "echo not-an-id"),
            ..col
        };
        assert!(col.collect(&none).await.is_err());
        // `docker ps` filters by exactly the run's label: a fake that
        // accepts only run-1's filter lists nothing for run-1 and fails for
        // run-2.
        let col = LiveCollector {
            docker: script(
                tmp.path(),
                "docker3",
                "[ \"$6\" = label=openshell.ai/sandbox-namespace=run-1 ] || exit 2",
            ),
            ..col
        };
        assert!(col.collect(&none).await.unwrap().containers.is_empty());
        let col = LiveCollector {
            scope: LiveScope::Namespace("run-2".into()),
            ..col
        };
        assert!(col.collect(&none).await.is_err());
        // No containers: no inspect call.
        let col = LiveCollector {
            docker: script(
                tmp.path(),
                "docker4",
                "case \"$1\" in ps) exit 0 ;; *) exit 4 ;; esac",
            ),
            ..col
        };
        assert!(col.collect(&none).await.unwrap().containers.is_empty());
    }

    #[test]
    fn supervisor_pin() {
        let id = supervisor_image();
        let list = format!(
            "# tar sha ref id\n\nopenshell-supervisor-vos1.tar {sha} openshell/supervisor:vos1 {id}\nopenshell-sandbox-vos1.tar {sha} openshell/sandbox:vos1 sha256:{other}\n",
            sha = "ab".repeat(32),
            other = "cd".repeat(32),
        );
        assert_eq!(
            image_id_from_list(&list, "openshell/supervisor:vos1").unwrap(),
            id
        );
        // Not listed, listed twice, a malformed line or a malformed ID.
        for (text, want) in [
            (list.clone(), "not listed"),
            (
                format!("{list}{}", list.lines().nth(2).unwrap()),
                "more than once",
            ),
            (format!("{list}x y z\n"), "four fields"),
            (
                list.replace(&id, "sha256:XYZ"),
                "image ID of openshell/supervisor:vos1",
            ),
        ] {
            let reference = if want == "not listed" {
                "openshell/supervisor:other"
            } else {
                "openshell/supervisor:vos1"
            };
            let e = image_id_from_list(&text, reference)
                .unwrap_err()
                .to_string();
            assert!(e.contains(want), "{want}: {e}");
        }

        let tmp = TestDir::new("pin");
        let path = tmp.path().join("images.tsv");
        std::fs::write(&path, &list).unwrap();
        let pin = SupervisorPin::ImagesList {
            path: path.clone(),
            reference: "openshell/supervisor:vos1".into(),
        };
        assert_eq!(pin.resolve().unwrap(), Some(id.clone()));
        // A missing or oversized list is an error.
        let missing = SupervisorPin::ImagesList {
            path: tmp.path().join("none.tsv"),
            reference: "openshell/supervisor:vos1".into(),
        };
        assert!(missing.resolve().is_err());
        std::fs::write(&path, "#".repeat(MAX_IMAGES_LIST_BYTES as usize + 1)).unwrap();
        assert!(pin.resolve().unwrap_err().to_string().contains("larger"));
        assert_eq!(
            SupervisorPin::Fixed(id.clone()).resolve().unwrap(),
            Some(id)
        );
        assert!(SupervisorPin::Fixed("sha256:11".into()).resolve().is_err());
        assert_eq!(SupervisorPin::Unpinned.resolve().unwrap(), None);
    }
}
