// SPDX-License-Identifier: Apache-2.0

//! Command line and configuration.

use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, ValueEnum};
use vopenshell_protocol::attestd_api::{ATTESTD_SOCKET, TOKEN_DIR};
use vopenshell_protocol::deploy::parse_sha256_ref;
use vopenshell_protocol::{AccessMode, LiveScope};

use crate::auth::{WriterUids, resolve_user};
use crate::live::{LiveCollector, SupervisorPin, UnitsSource};
use crate::platform::gce::metadata::METADATA_ADDR;

/// The endpoint service's user on the appliance.
pub const ENDPOINT_USER: &str = "vopenshell-endpoint";

/// Default location of the optional release description in the image.
pub const RELEASE_FILE: &str = "/etc/vopenshell/release.json";
/// Default kernel command line source.
pub const CMDLINE_FILE: &str = "/proc/cmdline";
/// Default TPM TCTI (the in-kernel resource manager).
pub const TPM_TCTI: &str = "device:/dev/tpmrm0";
/// Default TCG event log location.
pub const EVENT_LOG_FILE: &str = "/sys/kernel/security/tpm0/binary_bios_measurements";
/// Default configfs-tsm report directory (gce-tdx).
pub const TSM_REPORT_DIR: &str = "/sys/kernel/config/tsm/report";
/// Default ACPI CCEL table (gce-tdx).
pub const CCEL_TABLE_FILE: &str = "/sys/firmware/acpi/tables/CCEL";
/// Default CCEL log area, the TD firmware's CC event log (gce-tdx).
pub const CCEL_DATA_FILE: &str = "/sys/firmware/acpi/tables/data/CCEL";
/// Release ID recorded when the boot has no dm-verity root hash.
pub const UNMEASURED_RELEASE: &str = "unmeasured";
/// The measured list of the runtime images baked into the appliance image
/// (`<tar> <tar sha256> <image ref> <image id>` per line), whose IDs
/// `vopenshell-images.service` checks Docker reports at boot.
pub const IMAGES_LIST: &str = "/usr/share/vopenshell/images/images.tsv";
/// The supervisor image reference the gateway runs.
pub const SUPERVISOR_IMAGE: &str = "openshell/supervisor:vos1";

/// Which platform backend to use. `gce` and `gce-tdx` differ only in the
/// TEE; everything else (vTPM ledger, metadata, release ID, endpoint user,
/// supervisor pin, boot wait) is the same Google Cloud backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum PlatformKind {
    /// Google Cloud SEV-SNP with Google's vTPM (needs features `tpm` and `snp`).
    Gce,
    /// Google Cloud C3 Intel TDX with Google's vTPM (needs features `tpm`
    /// and `tdx`).
    #[value(name = "gce-tdx")]
    GceTdx,
    /// Software mock (tests only; refused unless `--allow-mock`).
    Mock,
}

/// How attestd waits for the boot measurements to become final before it
/// reads PCR 8 and serves evidence (design section 10.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum BootWait {
    /// Poll `systemd-pcrphase.service` until it is active (the `ready`
    /// phase has been measured into PCR 11), or until systemd reports that
    /// its conditions failed (not a measured UKI boot: nothing will be
    /// measured). A failed or missing unit is fatal.
    Pcrphase,
    /// Poll `systemctl is-system-running` until `running` or `degraded`.
    /// Only use this if attestd is not a dependency of the boot
    /// transaction (otherwise it deadlocks).
    SystemRunning,
    /// Do not wait; rely on unit ordering (`After=systemd-pcrphase.service`).
    #[value(name = "none")]
    Skip,
}

/// Command-line arguments.
#[derive(Debug, Clone, Parser)]
#[command(
    name = "vopenshell-attestd",
    version,
    about = "vopenshell attestation daemon"
)]
pub struct Args {
    /// Platform backend.
    #[arg(long, value_enum)]
    pub platform: PlatformKind,
    /// Required together with `--platform mock`.
    #[arg(long)]
    pub allow_mock: bool,
    /// Socket path.
    #[arg(long, default_value = ATTESTD_SOCKET)]
    pub socket: PathBuf,
    /// Directory for writer tokens.
    #[arg(long, default_value = TOKEN_DIR)]
    pub token_dir: PathBuf,
    /// Boot readiness wait (default: `pcrphase` on gce and gce-tdx, `none`
    /// on mock).
    #[arg(long, value_enum)]
    pub boot_wait: Option<BootWait>,
    /// Give up waiting for boot readiness after this many seconds.
    #[arg(long, default_value_t = 600)]
    pub boot_wait_timeout_secs: u64,
    /// Kernel command line source (the release ID is its `roothash=`).
    #[arg(long, default_value = CMDLINE_FILE)]
    pub cmdline_file: PathBuf,
    /// Optional release description in the image, logged for operators.
    #[arg(long, default_value = RELEASE_FILE)]
    pub release_file: PathBuf,
    /// gce, gce-tdx: TPM TCTI configuration.
    #[arg(long, default_value = TPM_TCTI)]
    pub tpm_tcti: String,
    /// gce, gce-tdx: metadata server address.
    #[arg(long, default_value = METADATA_ADDR)]
    pub metadata_addr: String,
    /// gce, gce-tdx: give up fetching instance metadata after this many
    /// seconds.
    #[arg(long, default_value_t = 120)]
    pub metadata_timeout_secs: u64,
    /// gce, gce-tdx: TCG event log to include in evidence (not appraised in
    /// the MVP).
    #[arg(long, default_value = EVENT_LOG_FILE)]
    pub event_log: PathBuf,
    /// gce-tdx only: the configfs-tsm report directory (default
    /// `/sys/kernel/config/tsm/report`).
    #[arg(long)]
    pub tsm_report_dir: Option<PathBuf>,
    /// gce-tdx only: the ACPI CCEL table, read once at start (default
    /// `/sys/firmware/acpi/tables/CCEL`).
    #[arg(long)]
    pub ccel_table: Option<PathBuf>,
    /// gce-tdx only: the CCEL log area, the TD firmware's CC event log
    /// carried in evidence when a client asks for it; read once at start
    /// (default `/sys/firmware/acpi/tables/data/CCEL`).
    #[arg(long)]
    pub ccel_data: Option<PathBuf>,
    /// gce, gce-tdx: the endpoint service's user (name or uid; default
    /// `vopenshell-endpoint`). Only its uid may use the endpoint token,
    /// which is given to it; it must not be root.
    #[arg(long)]
    pub endpoint_user: Option<String>,
    /// `docker` CLI binary (for `live`).
    #[arg(long, default_value = "/usr/bin/docker")]
    pub docker_bin: PathBuf,
    /// `systemctl` binary (boot readiness wait and `live`).
    #[arg(long, default_value = "/usr/bin/systemctl")]
    pub systemctl_bin: PathBuf,
    /// Docker unit (for `live`).
    #[arg(long, default_value = "docker.service")]
    pub dockerd_unit: String,
    /// Gateway unit (for `live`).
    #[arg(long, default_value = "openshell-gateway.service")]
    pub gateway_unit: String,
    /// Endpoint unit (for `live`).
    #[arg(long, default_value = "vopenshell-guest-endpoint.service")]
    pub endpoint_unit: String,
    /// The pinned supervisor image ID (`sha256:<hex>`): `live` classifies a
    /// container as a supervisor only if it runs this image. Default on
    /// gce and gce-tdx: the ID `--images-list` records for
    /// `--supervisor-image`; on mock: none, so every supervisor container
    /// is unknown.
    #[arg(long)]
    pub supervisor_image_id: Option<String>,
    /// Image list to take the supervisor image ID from (default on gce and
    /// gce-tdx: `/usr/share/vopenshell/images/images.tsv`).
    #[arg(long)]
    pub images_list: Option<PathBuf>,
    /// The supervisor image reference looked up in the image list.
    #[arg(long, default_value = SUPERVISOR_IMAGE)]
    pub supervisor_image: String,
    /// Mock only: file with the owner's raw 32-byte Ed25519 public key, base64.
    #[arg(long)]
    pub mock_owner_key_file: Option<PathBuf>,
    /// Mock only: the owner's raw 32-byte Ed25519 public key, base64.
    #[arg(long)]
    pub mock_owner_key: Option<String>,
    /// Mock only: access mode (`restricted` or `public`).
    #[arg(long)]
    pub mock_access: Option<String>,
    /// Mock only: state directory for the signer key (outside the repo, for
    /// example under `~/.local/state/vopenshell/`). Without it the signer
    /// key is ephemeral.
    #[arg(long)]
    pub mock_state_dir: Option<PathBuf>,
    /// Mock only: release ID recorded in GENESIS (default `unmeasured`).
    #[arg(long)]
    pub mock_release_id: Option<String>,
    /// Mock only: an additional peer uid allowed on the socket (for local
    /// runs without root). uid 0 is always allowed. Both writer services
    /// may use either uid; their tokens still tell them apart.
    #[arg(long)]
    pub mock_allow_uid: Option<u32>,
    /// Mock only: fixed unit invocation IDs `DOCKERD,GATEWAY,GUEST` in
    /// `live` instead of systemd's.
    #[arg(long)]
    pub mock_static_units: Option<String>,
    /// Mock only: list in `live` only the containers of one local test
    /// run, labeled `openshell.ai/sandbox-namespace=<LABEL>`, instead of
    /// every container on the host.
    #[arg(long, value_name = "LABEL")]
    pub mock_live_namespace: Option<String>,
}

/// gce and gce-tdx settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GceConfig {
    /// TPM TCTI.
    pub tpm_tcti: String,
    /// Metadata server address.
    pub metadata_addr: String,
    /// Overall metadata deadline.
    pub metadata_timeout: Duration,
    /// Event log path.
    pub event_log: PathBuf,
    /// configfs-tsm report directory (used by gce-tdx only).
    pub tsm_report_dir: PathBuf,
    /// ACPI CCEL table (used by gce-tdx only).
    pub ccel_table: PathBuf,
    /// CCEL log area (used by gce-tdx only).
    pub ccel_data: PathBuf,
}

/// Where the mock owner key comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnerKeySource {
    /// A file holding base64.
    File(PathBuf),
    /// Base64 given on the command line.
    Inline(String),
}

/// Mock platform settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MockConfig {
    /// Owner public key source.
    pub owner_key: OwnerKeySource,
    /// Access mode.
    pub access: AccessMode,
    /// State directory.
    pub state_dir: Option<PathBuf>,
    /// Release ID for GENESIS.
    pub release_id: String,
    /// Extra allowed peer uid.
    pub allow_uid: Option<u32>,
}

/// Validated configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Platform backend.
    pub platform: PlatformKind,
    /// Socket path.
    pub socket: PathBuf,
    /// Token directory.
    pub token_dir: PathBuf,
    /// Boot readiness wait.
    pub boot_wait: BootWait,
    /// Boot readiness deadline.
    pub boot_wait_timeout: Duration,
    /// `systemctl` binary for the boot readiness wait.
    pub systemctl: PathBuf,
    /// Kernel command line source.
    pub cmdline_file: PathBuf,
    /// Release description file.
    pub release_file: PathBuf,
    /// gce and gce-tdx settings (ignored on mock).
    pub gce: GceConfig,
    /// Mock settings, present only for `PlatformKind::Mock`.
    pub mock: Option<MockConfig>,
    /// gce, gce-tdx: the endpoint service's user (resolved at start).
    pub endpoint_user: Option<String>,
    /// How `live` is read (its supervisor image ID is resolved at start
    /// from [`Config::supervisor`]).
    pub live: LiveCollector,
    /// Where the pinned supervisor image ID comes from.
    pub supervisor: SupervisorPin,
}

/// Parses an access mode (`restricted` or `public`, exact lowercase,
/// surrounding whitespace ignored). The earlier `private` and `allowlist`
/// are refused.
pub fn parse_access(value: &str) -> anyhow::Result<AccessMode> {
    let v = value.trim();
    AccessMode::from_wire(v)
        .ok_or_else(|| anyhow::anyhow!("access mode must be `restricted` or `public`, got {v:?}"))
}

fn validate_image_reference(value: &str) -> anyhow::Result<()> {
    let ok = !value.is_empty() && value.len() <= 256 && value.bytes().all(|b| b.is_ascii_graphic());
    anyhow::ensure!(
        ok,
        "--supervisor-image must be 1-256 printable ASCII characters without spaces"
    );
    Ok(())
}

fn validate_release_id(value: &str) -> anyhow::Result<()> {
    let ok = !value.is_empty() && value.len() <= 256 && value.bytes().all(|b| b.is_ascii_graphic());
    anyhow::ensure!(
        ok,
        "release ID must be 1-256 printable ASCII characters without spaces"
    );
    Ok(())
}

impl Config {
    /// Validates arguments: mock requires `--allow-mock` and the mock
    /// options; gce and gce-tdx reject mock options; `--tsm-report-dir`,
    /// `--ccel-table` and `--ccel-data` are only valid with gce-tdx.
    pub fn from_args(args: Args) -> anyhow::Result<Self> {
        match args.platform {
            PlatformKind::GceTdx => {}
            PlatformKind::Gce | PlatformKind::Mock => {
                anyhow::ensure!(
                    args.tsm_report_dir.is_none(),
                    "--tsm-report-dir is only valid with --platform gce-tdx"
                );
                anyhow::ensure!(
                    args.ccel_table.is_none() && args.ccel_data.is_none(),
                    "--ccel-table and --ccel-data are only valid with --platform gce-tdx"
                );
            }
        }
        let gce = GceConfig {
            tpm_tcti: args.tpm_tcti,
            metadata_addr: args.metadata_addr,
            metadata_timeout: Duration::from_secs(args.metadata_timeout_secs),
            event_log: args.event_log,
            tsm_report_dir: args
                .tsm_report_dir
                .unwrap_or_else(|| PathBuf::from(TSM_REPORT_DIR)),
            ccel_table: args
                .ccel_table
                .unwrap_or_else(|| PathBuf::from(CCEL_TABLE_FILE)),
            ccel_data: args
                .ccel_data
                .unwrap_or_else(|| PathBuf::from(CCEL_DATA_FILE)),
        };
        anyhow::ensure!(
            args.boot_wait_timeout_secs > 0,
            "--boot-wait-timeout-secs must be positive"
        );
        let mut live = LiveCollector {
            docker: args.docker_bin.clone(),
            units: UnitsSource::Systemd {
                systemctl: args.systemctl_bin.clone(),
                dockerd_unit: args.dockerd_unit.clone(),
                gateway_unit: args.gateway_unit.clone(),
                guest_unit: args.endpoint_unit.clone(),
            },
            scope: LiveScope::All,
            supervisor_image_id: None,
        };
        validate_image_reference(&args.supervisor_image)?;
        let supervisor = match (args.supervisor_image_id, args.images_list) {
            (Some(_), Some(_)) => {
                anyhow::bail!("give at most one of --supervisor-image-id and --images-list")
            }
            (Some(id), None) => {
                parse_sha256_ref(&id).map_err(|e| anyhow::anyhow!("--supervisor-image-id: {e}"))?;
                SupervisorPin::Fixed(id)
            }
            (None, Some(path)) => SupervisorPin::ImagesList {
                path,
                reference: args.supervisor_image.clone(),
            },
            (None, None) => match args.platform {
                PlatformKind::Gce | PlatformKind::GceTdx => SupervisorPin::ImagesList {
                    path: PathBuf::from(IMAGES_LIST),
                    reference: args.supervisor_image.clone(),
                },
                PlatformKind::Mock => SupervisorPin::Unpinned,
            },
        };
        let mock = match args.platform {
            PlatformKind::Gce | PlatformKind::GceTdx => {
                let mock_flags = args.allow_mock
                    || args.mock_owner_key_file.is_some()
                    || args.mock_owner_key.is_some()
                    || args.mock_access.is_some()
                    || args.mock_state_dir.is_some()
                    || args.mock_release_id.is_some()
                    || args.mock_allow_uid.is_some()
                    || args.mock_static_units.is_some()
                    || args.mock_live_namespace.is_some();
                anyhow::ensure!(
                    !mock_flags,
                    "--allow-mock and --mock-* options are only valid with --platform mock"
                );
                anyhow::ensure!(
                    gce.metadata_timeout > Duration::ZERO,
                    "--metadata-timeout-secs must be positive"
                );
                None
            }
            PlatformKind::Mock => {
                anyhow::ensure!(
                    args.allow_mock,
                    "--platform mock proves nothing and requires --allow-mock"
                );
                let owner_key = match (args.mock_owner_key_file, args.mock_owner_key) {
                    (Some(path), None) => OwnerKeySource::File(path),
                    (None, Some(b64)) => OwnerKeySource::Inline(b64),
                    _ => anyhow::bail!(
                        "--platform mock needs exactly one of --mock-owner-key-file and --mock-owner-key"
                    ),
                };
                let access = parse_access(
                    args.mock_access
                        .as_deref()
                        .ok_or_else(|| anyhow::anyhow!("--platform mock needs --mock-access"))?,
                )?;
                anyhow::ensure!(
                    args.endpoint_user.is_none(),
                    "--endpoint-user is a gce option; the mock uses --mock-allow-uid"
                );
                let release_id = args
                    .mock_release_id
                    .unwrap_or_else(|| UNMEASURED_RELEASE.to_string());
                validate_release_id(&release_id)?;
                if let Some(units) = &args.mock_static_units {
                    live.units = UnitsSource::parse_static(units)?;
                }
                if let Some(label) = args.mock_live_namespace {
                    let scope = LiveScope::Namespace(label);
                    scope
                        .ps_command()
                        .map_err(|e| anyhow::anyhow!("--mock-live-namespace: {e}"))?;
                    live.scope = scope;
                }
                Some(MockConfig {
                    owner_key,
                    access,
                    state_dir: args.mock_state_dir,
                    release_id,
                    allow_uid: args.mock_allow_uid,
                })
            }
        };
        let boot_wait = args.boot_wait.unwrap_or(match args.platform {
            PlatformKind::Gce | PlatformKind::GceTdx => BootWait::Pcrphase,
            PlatformKind::Mock => BootWait::Skip,
        });
        Ok(Self {
            platform: args.platform,
            socket: args.socket,
            token_dir: args.token_dir,
            boot_wait,
            boot_wait_timeout: Duration::from_secs(args.boot_wait_timeout_secs),
            systemctl: args.systemctl_bin,
            cmdline_file: args.cmdline_file,
            release_file: args.release_file,
            gce,
            mock,
            endpoint_user: match args.platform {
                PlatformKind::Gce | PlatformKind::GceTdx => Some(
                    args.endpoint_user
                        .unwrap_or_else(|| ENDPOINT_USER.to_string()),
                ),
                PlatformKind::Mock => None,
            },
            live,
            supervisor,
        })
    }

    /// Peer uids allowed on the socket: always root, plus the mock's extra
    /// uid if configured (gce: see [`Config::writer_uids`]).
    pub fn allowed_uids(&self) -> Vec<u32> {
        let mut uids = vec![0];
        if let Some(uid) = self.mock.as_ref().and_then(|m| m.allow_uid)
            && uid != 0
        {
            uids.push(uid);
        }
        uids
    }

    /// The uids of the writer services. gce: the controller is root and
    /// the endpoint is `--endpoint-user`, which must exist and must not be
    /// root. Mock: both may use any allowed uid (their tokens still differ).
    pub fn writer_uids(&self) -> anyhow::Result<WriterUids> {
        match &self.endpoint_user {
            Some(user) => {
                let (uid, gid) = resolve_user(user)?;
                anyhow::ensure!(
                    uid != 0,
                    "the endpoint user {user:?} is root; it must be an unprivileged user"
                );
                Ok(WriterUids {
                    endpoint: vec![uid],
                    controller: vec![0],
                    endpoint_owner: Some((uid, gid)),
                })
            }
            None => {
                let uids = self.allowed_uids();
                Ok(WriterUids {
                    endpoint: uids.clone(),
                    controller: uids,
                    endpoint_owner: None,
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> anyhow::Result<Config> {
        let mut argv = vec!["vopenshell-attestd"];
        argv.extend_from_slice(args);
        Config::from_args(Args::try_parse_from(argv)?)
    }

    const MOCK: [&str; 3] = ["--platform", "mock", "--allow-mock"];

    fn mock(extra: &[&str]) -> anyhow::Result<Config> {
        let mut v = MOCK.to_vec();
        v.extend_from_slice(extra);
        parse(&v)
    }

    fn sup() -> String {
        format!("sha256:{}", "5".repeat(64))
    }

    #[test]
    fn mock_needs_allow_mock_and_options() {
        assert!(
            parse(&[
                "--platform",
                "mock",
                "--mock-owner-key",
                "x",
                "--mock-access",
                "restricted"
            ])
            .is_err()
        );
        let c = mock(&["--mock-owner-key", "x", "--mock-access", "public"]).unwrap();
        let m = c.mock.as_ref().unwrap();
        assert_eq!(m.access, AccessMode::Public);
        assert_eq!(m.release_id, UNMEASURED_RELEASE);
        assert_eq!(m.owner_key, OwnerKeySource::Inline("x".into()));
        assert_eq!(c.boot_wait, BootWait::Skip);
        assert_eq!(c.allowed_uids(), vec![0]);
        // Without a pin, the mock classifies no supervisor.
        assert_eq!(c.supervisor, SupervisorPin::Unpinned);
        assert_eq!(c.live.supervisor_image_id, None);
        // Missing access mode, bad access mode, the retired flag.
        assert!(mock(&["--mock-owner-key", "x"]).is_err());
        for bad in ["Private", "s1", "open", ""] {
            assert!(
                mock(&["--mock-owner-key", "x", "--mock-access", bad]).is_err(),
                "{bad}"
            );
        }
        assert!(mock(&["--mock-owner-key", "x", "--mock-scenario", "s1"]).is_err());
        // Both owner key sources, or neither.
        assert!(
            mock(&[
                "--mock-owner-key",
                "x",
                "--mock-owner-key-file",
                "/k",
                "--mock-access",
                "restricted"
            ])
            .is_err()
        );
        assert!(mock(&["--mock-access", "restricted"]).is_err());
        // Bad release ID.
        assert!(
            mock(&[
                "--mock-owner-key",
                "x",
                "--mock-access",
                "restricted",
                "--mock-release-id",
                "has space"
            ])
            .is_err()
        );
        let c = mock(&[
            "--mock-owner-key-file",
            "/k",
            "--mock-access",
            "restricted",
            "--mock-allow-uid",
            "1000",
            "--boot-wait",
            "pcrphase",
            "--mock-release-id",
            "rel-1",
        ])
        .unwrap();
        assert_eq!(c.allowed_uids(), vec![0, 1000]);
        let w = c.writer_uids().unwrap();
        assert_eq!(w.endpoint, vec![0, 1000]);
        assert_eq!(w.controller, vec![0, 1000]);
        assert_eq!(w.endpoint_owner, None);
        assert_eq!(c.boot_wait, BootWait::Pcrphase);
        assert_eq!(c.live.scope, LiveScope::All);
        assert!(matches!(c.live.units, UnitsSource::Systemd { .. }));
        assert_eq!(c.mock.as_ref().unwrap().access, AccessMode::Restricted);
        assert_eq!(c.mock.unwrap().release_id, "rel-1");
        // Mock live options.
        let c = mock(&[
            "--mock-owner-key",
            "x",
            "--mock-access",
            "restricted",
            "--mock-static-units",
            ",,",
            "--mock-live-namespace",
            "e2e-pv-1a2b3c",
            "--docker-bin",
            "/opt/docker",
            "--supervisor-image-id",
            &sup(),
        ])
        .unwrap();
        assert_eq!(c.live.scope, LiveScope::Namespace("e2e-pv-1a2b3c".into()));
        assert!(matches!(c.live.units, UnitsSource::Static(_)));
        assert_eq!(c.live.docker, PathBuf::from("/opt/docker"));
        assert_eq!(c.supervisor, SupervisorPin::Fixed(sup()));
        for bad in [
            vec!["--mock-static-units", "bad"],
            vec!["--endpoint-user", "nobody"],
            // A run label that is not a plain label.
            vec!["--mock-live-namespace", "a=b"],
            vec!["--mock-live-namespace", ""],
            vec!["--mock-live-scope", "openshell"],
        ] {
            let mut args = vec!["--mock-owner-key", "x", "--mock-access", "restricted"];
            args.extend(bad.iter().copied());
            assert!(mock(&args).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn supervisor_pin_options() {
        let base = ["--mock-owner-key", "x", "--mock-access", "restricted"];
        let with = |extra: &[&str]| {
            let mut v = base.to_vec();
            v.extend_from_slice(extra);
            mock(&v)
        };
        // An explicit list on mock, with the default reference.
        let c = with(&["--images-list", "/l.tsv"]).unwrap();
        assert_eq!(
            c.supervisor,
            SupervisorPin::ImagesList {
                path: PathBuf::from("/l.tsv"),
                reference: SUPERVISOR_IMAGE.into(),
            }
        );
        let c = with(&["--images-list", "/l.tsv", "--supervisor-image", "r/s:1"]).unwrap();
        assert!(
            matches!(c.supervisor, SupervisorPin::ImagesList { ref reference, .. } if reference == "r/s:1")
        );
        // Both sources, a malformed ID, a malformed reference.
        let s = sup();
        assert!(with(&["--images-list", "/l.tsv", "--supervisor-image-id", &s]).is_err());
        assert!(with(&["--supervisor-image-id", "sha256:11"]).is_err());
        assert!(with(&["--supervisor-image-id", &s.replace("sha256:", "")]).is_err());
        assert!(with(&["--images-list", "/l.tsv", "--supervisor-image", "a b"]).is_err());
        assert!(with(&["--supervisor-image", ""]).is_err());
        // gce reads the measured list by default.
        let c = parse(&["--platform", "gce"]).unwrap();
        assert_eq!(
            c.supervisor,
            SupervisorPin::ImagesList {
                path: PathBuf::from(IMAGES_LIST),
                reference: SUPERVISOR_IMAGE.into(),
            }
        );
        let c = parse(&["--platform", "gce", "--supervisor-image-id", &s]).unwrap();
        assert_eq!(c.supervisor, SupervisorPin::Fixed(s));
    }

    #[test]
    fn gce_rejects_mock_options() {
        let c = parse(&["--platform", "gce"]).unwrap();
        assert!(c.mock.is_none());
        assert_eq!(c.boot_wait, BootWait::Pcrphase);
        assert_eq!(c.allowed_uids(), vec![0]);
        assert_eq!(c.socket, PathBuf::from(ATTESTD_SOCKET));
        assert_eq!(c.gce.tpm_tcti, TPM_TCTI);
        assert_eq!(c.systemctl, PathBuf::from("/usr/bin/systemctl"));
        let c2 = parse(&["--platform", "gce", "--systemctl-bin", "/opt/systemctl"]).unwrap();
        assert_eq!(c2.systemctl, PathBuf::from("/opt/systemctl"));
        assert!(
            matches!(&c2.live.units, UnitsSource::Systemd { systemctl, .. } if systemctl == &PathBuf::from("/opt/systemctl"))
        );
        assert!(parse(&["--platform", "gce", "--allow-mock"]).is_err());
        assert!(parse(&["--platform", "gce", "--mock-access", "restricted"]).is_err());
        assert!(parse(&["--platform", "gce", "--mock-allow-uid", "5"]).is_err());
        // Mock-only live knobs are refused on gce.
        assert!(parse(&["--platform", "gce", "--mock-static-units", ",,"]).is_err());
        assert!(parse(&["--platform", "gce", "--mock-live-namespace", "run"]).is_err());
        assert_eq!(c.endpoint_user.as_deref(), Some(ENDPOINT_USER));
        assert_eq!(c.live.scope, LiveScope::All);
        // The endpoint user must exist and must not be root.
        let c = parse(&["--platform", "gce", "--endpoint-user", "root"]).unwrap();
        assert!(c.writer_uids().is_err());
        let c = parse(&[
            "--platform",
            "gce",
            "--endpoint-user",
            "vos-no-such-user-xyz",
        ])
        .unwrap();
        assert!(c.writer_uids().is_err());
        let c = parse(&["--platform", "gce", "--boot-wait", "none"]).unwrap();
        assert_eq!(c.boot_wait, BootWait::Skip);
        assert!(parse(&["--platform", "gce", "--metadata-timeout-secs", "0"]).is_err());
        assert!(parse(&["--platform", "gce", "--boot-wait-timeout-secs", "0"]).is_err());
    }

    #[test]
    fn gce_tdx_is_gce_with_a_tdx_tee() {
        let c = parse(&["--platform", "gce-tdx"]).unwrap();
        assert_eq!(c.platform, PlatformKind::GceTdx);
        // The same defaults as gce.
        let gce = parse(&["--platform", "gce"]).unwrap();
        assert_eq!(c.boot_wait, BootWait::Pcrphase);
        assert_eq!(c.endpoint_user.as_deref(), Some(ENDPOINT_USER));
        assert_eq!(c.supervisor, gce.supervisor);
        assert_eq!(c.live, gce.live);
        assert_eq!(c.allowed_uids(), vec![0]);
        assert!(c.mock.is_none());
        assert_eq!(c.gce, gce.gce);
        assert_eq!(c.gce.tsm_report_dir, PathBuf::from(TSM_REPORT_DIR));
        assert_eq!(c.gce.tpm_tcti, TPM_TCTI);
        assert_eq!(c.gce.event_log, PathBuf::from(EVENT_LOG_FILE));
        assert_eq!(c.gce.ccel_table, PathBuf::from(CCEL_TABLE_FILE));
        assert_eq!(c.gce.ccel_data, PathBuf::from(CCEL_DATA_FILE));
        // The configfs-tsm directory and the CCEL files can be moved
        // (tests).
        let c = parse(&[
            "--platform",
            "gce-tdx",
            "--tsm-report-dir",
            "/tmp/tsm",
            "--ccel-table",
            "/tmp/t",
            "--ccel-data",
            "/tmp/d",
        ])
        .unwrap();
        assert_eq!(c.gce.tsm_report_dir, PathBuf::from("/tmp/tsm"));
        assert_eq!(c.gce.ccel_table, PathBuf::from("/tmp/t"));
        assert_eq!(c.gce.ccel_data, PathBuf::from("/tmp/d"));
        // ... but only on gce-tdx.
        for flag in ["--tsm-report-dir", "--ccel-table", "--ccel-data"] {
            let e = parse(&["--platform", "gce", flag, "/tmp/x"]).unwrap_err();
            assert!(
                e.to_string().contains("only valid with --platform gce-tdx"),
                "{e}"
            );
            assert!(
                mock(&[
                    "--mock-owner-key",
                    "x",
                    "--mock-access",
                    "restricted",
                    flag,
                    "/tmp/x"
                ])
                .is_err(),
                "{flag}"
            );
        }
        // Mock options and bad values are refused as on gce.
        for bad in [
            vec!["--allow-mock"],
            vec!["--mock-access", "restricted"],
            vec!["--mock-owner-key", "x"],
            vec!["--mock-owner-key-file", "/k"],
            vec!["--mock-state-dir", "/s"],
            vec!["--mock-release-id", "r"],
            vec!["--mock-allow-uid", "5"],
            vec!["--mock-static-units", ",,"],
            vec!["--mock-live-namespace", "run"],
            vec!["--metadata-timeout-secs", "0"],
            vec!["--boot-wait-timeout-secs", "0"],
        ] {
            let mut args = vec!["--platform", "gce-tdx"];
            args.extend(bad.iter().copied());
            assert!(parse(&args).is_err(), "{bad:?}");
        }
        // gce options apply.
        let s = sup();
        let c = parse(&[
            "--platform",
            "gce-tdx",
            "--boot-wait",
            "none",
            "--supervisor-image-id",
            &s,
            "--endpoint-user",
            "root",
        ])
        .unwrap();
        assert_eq!(c.boot_wait, BootWait::Skip);
        assert_eq!(c.supervisor, SupervisorPin::Fixed(s));
        assert!(c.writer_uids().is_err());
        // Only the exact value name.
        for bad in ["gce_tdx", "tdx", "gcp-tdx", "GCE-TDX"] {
            assert!(parse(&["--platform", bad]).is_err(), "{bad}");
        }
    }

    #[test]
    fn access_parsing() {
        assert_eq!(
            parse_access("restricted\n").unwrap(),
            AccessMode::Restricted
        );
        assert_eq!(
            parse_access(" restricted ").unwrap(),
            AccessMode::Restricted
        );
        assert_eq!(parse_access("public").unwrap(), AccessMode::Public);
        // The earlier modes, legacy scenario names, other cases and empty
        // values are refused.
        for bad in [
            "private",
            "allowlist",
            "s1",
            "s2",
            "Public",
            "RESTRICTED",
            "",
            "restricted public",
        ] {
            assert!(parse_access(bad).is_err(), "{bad}");
        }
    }
}
