// SPDX-License-Identifier: Apache-2.0

//! The deployment controller.
//!
//! Runs as root, from boot until the boot's one deployment is closed (or a
//! FAULT). The endpoint (an unprivileged user) is the only peer it accepts
//! on its socket. The `live` record READBACK embeds comes from attestd
//! (`live` op), which reads it the same way for every evidence request.
//! `main` makes the process non-dumpable (`PR_SET_DUMPABLE` 0, no core
//! dumps or ptrace by other users) and, as root, locks its memory
//! best-effort ([`harden_process`]), because the provisioning identity
//! lives in its memory from boot until the close step.
//!
//! Boot ([`boot`]): refuse to run unless the ledger is before
//! GATEWAY_READY (no restart recovery); refuse the test-only
//! `--gateway-launch spawn` unless the platform is mock; generate the PKI
//! ([`pki`]) in tmpfs (the CA key exists only during generation; the
//! provisioning certificate expires 24 h after issue); write gateway.toml
//! and the ready file, start or await the gateway ([`gateway`]); install
//! the provisioning identity in a private CLI home ([`openshell`]); turn
//! agent policy proposals off globally (`agent_policy_proposals_enabled =
//! false`, `proposal_approval_mode = manual`); import the provider profiles
//! of the image and model them for the checks before ADMIT ([`profiles`]);
//! bind the controller socket;
//! wait for ENDPOINT_KEY; append GATEWAY_READY (with the provisioning
//! certificate's hash and `notAfter`); shred the on-disk credential copies
//! (the identity stays in memory).
//!
//! Then deploy sessions ([`session`]) until one is admitted ([`deploy`]):
//! ADMIT, IMAGE, providers and the sandbox, READBACK ([`readback`]), the
//! close step ([`close`]) and CLOSED, after which the controller removes
//! its socket and exits 0. A failure before ADMIT records nothing and the
//! controller keeps listening. Any other failure appends FAULT with a fixed
//! reason that names only the boot or deploy step (the ledger is public;
//! the error text goes to the journal and, for a deploy, to the owner) and
//! exits non-zero (systemd then powers off).
//!
//! Until CLOSED, the only admin credential is held in memory by this
//! measured root process, which uses it only for the owner-signed request
//! recorded in the ledger (ADMIT) before use, and destroys it in the close
//! step. The gateway is never reconfigured or restarted.

pub mod close;
pub mod deploy;
pub mod gateway;
pub mod openshell;
pub mod pki;
pub mod profiles;
pub mod provider_policy;
pub mod readback;
pub mod session;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context as _, anyhow, bail};
use clap::Args;
use tokio::net::UnixListener;
use vopenshell_protocol::{EventBody, GatewayReadyBody, Phase, Platform};

use crate::attestd_client::AttestdClient;
use crate::docker::DockerCli;
use deploy::DeployContext;
use gateway::{GatewayControl, GatewayLaunch, GatewaySettings, SpawnSettings};
use openshell::{GATEWAY_NAME, OpenShellCli};

/// Command-line arguments of `vopenshell-guest controller`.
#[derive(Debug, Clone, Args)]
pub struct ControllerArgs {
    /// attestd socket.
    #[arg(long, default_value = vopenshell_protocol::attestd_api::ATTESTD_SOCKET)]
    pub attestd_socket: PathBuf,
    /// Writer token file for the controller.
    #[arg(long, default_value = "/run/vopenshell/controller.token")]
    pub token_file: PathBuf,
    /// Controller socket the endpoint connects to.
    #[arg(long, default_value = crate::ipc::CONTROLLER_SOCKET)]
    pub socket: PathBuf,
    /// The endpoint service's user (name or uid): the socket is given to
    /// it and only its uid may connect.
    #[arg(long, default_value = "vopenshell-endpoint")]
    pub endpoint_user: String,
    /// tmpfs directory for the gateway PKI.
    #[arg(long, default_value = "/run/vopenshell/pki")]
    pub pki_dir: PathBuf,
    /// tmpfs home of the private `openshell` CLI configuration (holds the
    /// provisioning identity only during boot and from ADMIT until the
    /// close step, which destroys it).
    #[arg(long, default_value = "/run/vopenshell/cli")]
    pub cli_home: PathBuf,
    /// tmpfs scratch directory (the policy file, the close step's probes).
    #[arg(long, default_value = "/run/vopenshell/controller")]
    pub work_dir: PathBuf,
    /// tmpfs directory for the received image tar.
    #[arg(long, default_value = crate::ipc::UPLOAD_DIR)]
    pub upload_dir: PathBuf,
    /// Where to write gateway.toml.
    #[arg(long, default_value = "/run/vopenshell/gateway.toml")]
    pub gateway_toml: PathBuf,
    /// Ready file written after gateway.toml (starts the gateway unit).
    #[arg(long, default_value = "/run/vopenshell/gateway.ready")]
    pub gateway_ready_file: PathBuf,
    /// How the gateway is started.
    #[arg(long, value_enum, default_value = "systemctl")]
    pub gateway_launch: GatewayLaunch,
    /// systemd unit running the gateway (`--gateway-launch systemctl`).
    #[arg(long, default_value = "openshell-gateway.service")]
    pub gateway_unit: String,
    /// `openshell-gateway` binary (version; `--gateway-launch spawn`).
    #[arg(long, default_value = "/usr/bin/openshell-gateway")]
    pub gateway_bin: PathBuf,
    /// State directory for `--gateway-launch spawn`.
    #[arg(long, default_value = "/run/vopenshell/gateway-state")]
    pub gateway_state_dir: PathBuf,
    /// Gateway listener (loopback).
    #[arg(long, default_value = vopenshell_protocol::endpoint_api::GATEWAY_ADDR)]
    pub gateway_addr: SocketAddr,
    /// Gateway health listener (loopback).
    #[arg(long, default_value = "127.0.0.1:17671")]
    pub gateway_health_addr: SocketAddr,
    /// `openshell` CLI binary.
    #[arg(long, default_value = "/usr/bin/openshell")]
    pub openshell_bin: PathBuf,
    /// `docker` CLI binary.
    #[arg(long, default_value = "/usr/bin/docker")]
    pub docker_bin: PathBuf,
    /// Docker socket for the gateway's Docker driver.
    #[arg(long, default_value = "/var/run/docker.sock")]
    pub docker_socket: PathBuf,
    /// `systemctl` binary.
    #[arg(long, default_value = "/usr/bin/systemctl")]
    pub systemctl_bin: PathBuf,
    /// Supervisor image (immutable local tag).
    #[arg(long, default_value = "openshell/supervisor:vos1")]
    pub supervisor_image: String,
    /// Sandbox runtime image (immutable local tag).
    #[arg(long, default_value = "openshell/sandbox:vos1")]
    pub sandbox_image: String,
    /// Docker driver `sandbox_label` (namespace of the containers it owns).
    #[arg(long, default_value = "vopenshell")]
    pub sandbox_label: String,
    /// Provider profiles (upstream profile YAML) imported at boot, from the
    /// measured image. Skipped when the directory does not exist; a deploy
    /// that names a provider type without an imported profile is refused
    /// before ADMIT.
    #[arg(long, default_value = "/usr/share/vopenshell/provider-profiles")]
    pub provider_profiles_dir: PathBuf,
    /// Seconds to wait for ENDPOINT_KEY.
    #[arg(long, default_value_t = 600)]
    pub endpoint_key_timeout_secs: u64,
    /// Seconds to wait for the gateway to become ready.
    #[arg(long, default_value_t = 180)]
    pub gateway_ready_timeout_secs: u64,
    /// Seconds to wait for the sandbox to become Ready.
    #[arg(long, default_value_t = 900)]
    pub sandbox_ready_timeout_secs: u64,
}

/// Validated controller configuration.
#[derive(Debug, Clone)]
pub struct ControllerConfig {
    /// Arguments as given.
    pub args: ControllerArgs,
    /// The endpoint's uid (the only accepted peer).
    pub endpoint_uid: u32,
}

/// Resolves a user given by name or numeric uid to its uid.
pub fn resolve_uid(user: &str) -> anyhow::Result<u32> {
    let found = if !user.is_empty() && user.bytes().all(|b| b.is_ascii_digit()) {
        let uid: u32 = user.parse().map_err(|_| anyhow!("invalid uid {user:?}"))?;
        nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid))
    } else {
        nix::unistd::User::from_name(user)
    }
    .map_err(|e| anyhow!("looking up user {user:?}: {e}"))?
    .ok_or_else(|| anyhow!("user {user:?} does not exist"))?;
    Ok(found.uid.as_raw())
}

impl ControllerArgs {
    /// Validates the arguments.
    pub fn into_config(self) -> anyhow::Result<ControllerConfig> {
        for p in [
            &self.pki_dir,
            &self.cli_home,
            &self.work_dir,
            &self.upload_dir,
            &self.gateway_toml,
            &self.gateway_ready_file,
            &self.socket,
            &self.gateway_state_dir,
        ] {
            if !p.is_absolute() {
                bail!("{} must be an absolute path", p.display());
            }
        }
        if !self.gateway_addr.ip().is_loopback() || !self.gateway_health_addr.ip().is_loopback() {
            bail!("the gateway addresses must be loopback");
        }
        let endpoint_uid = resolve_uid(&self.endpoint_user)
            .with_context(|| format!("--endpoint-user {}", self.endpoint_user))?;
        Ok(ControllerConfig {
            args: self,
            endpoint_uid,
        })
    }
}

/// The base gateway.toml for these arguments. It depends only on the
/// arguments that shape the gateway (fixed paths and settings, no key
/// material), so the release manifest can pin its SHA-256 for the
/// appliance's defaults (`vopenshell-guest gateway-toml`); the gateway
/// runs with it for the whole boot.
pub fn render_gateway_toml(a: &ControllerArgs) -> anyhow::Result<String> {
    let settings = GatewaySettings {
        bind: a.gateway_addr,
        health_bind: a.gateway_health_addr,
        docker_socket: a.docker_socket.clone(),
        supervisor_image: a.supervisor_image.clone(),
        sandbox_image: a.sandbox_image.clone(),
        sandbox_label: a.sandbox_label.clone(),
    };
    gateway::render_gateway_toml(&pki::PkiPaths::under(&a.pki_dir), &settings)
}

/// The steps of the controller boot; a failed boot's FAULT reason names
/// only the step (`boot failed at step <step>`), like a failed deploy's
/// ([`session::fault_reason`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootStep {
    /// Waiting for attestd; checking the ledger phase and the platform.
    Ledger,
    /// Generating the PKI.
    Pki,
    /// Rendering and writing gateway.toml and the ready file.
    GatewayConfig,
    /// Starting the gateway and waiting until it is ready.
    GatewayStart,
    /// Installing the provisioning identity and waiting for the API.
    OpenshellCli,
    /// Turning agent policy proposals off.
    Settings,
    /// Importing provider profiles.
    ProviderProfiles,
    /// Binding the controller socket.
    Socket,
    /// Waiting for ENDPOINT_KEY.
    EndpointKey,
    /// Recording GATEWAY_READY.
    GatewayReady,
}

impl BootStep {
    /// The step's name in FAULT reasons.
    pub fn as_str(self) -> &'static str {
        match self {
            BootStep::Ledger => "ledger",
            BootStep::Pki => "pki",
            BootStep::GatewayConfig => "gateway-config",
            BootStep::GatewayStart => "gateway-start",
            BootStep::OpenshellCli => "openshell-cli",
            BootStep::Settings => "settings",
            BootStep::ProviderProfiles => "provider-profiles",
            BootStep::Socket => "socket",
            BootStep::EndpointKey => "endpoint-key",
            BootStep::GatewayReady => "gateway-ready",
        }
    }
}

/// The FAULT reason of a boot that failed at `step`.
pub fn boot_fault_reason(step: BootStep) -> String {
    format!("boot failed at step {}", step.as_str())
}

/// The FAULT reason of a failure around the deploy session (accepting the
/// endpoint's connection) that the session did not record itself.
pub const SESSION_FAULT_REASON: &str = "controller session failed";

/// Makes the controller process non-dumpable (`PR_SET_DUMPABLE` 0: no
/// core dumps, and `/proc/<pid>/mem` and ptrace only for root) and, when
/// running as root, locks its current and future memory best-effort
/// (`mlockall`; a failure is logged). The provisioning identity lives in
/// this process's memory until the close step. Called by `main` before
/// [`run`]; a failure to set the dumpable flag is an error.
pub fn harden_process() -> anyhow::Result<()> {
    nix::sys::prctl::set_dumpable(false).map_err(|e| anyhow!("PR_SET_DUMPABLE: {e}"))?;
    if nix::unistd::geteuid().is_root() {
        use nix::sys::mman::{MlockAllFlags, mlockall};
        if let Err(e) = mlockall(MlockAllFlags::MCL_CURRENT | MlockAllFlags::MCL_FUTURE) {
            tracing::warn!(error = %e, "could not lock the controller's memory");
        }
    }
    Ok(())
}

/// True if the ledger is at a phase the controller may boot from: after
/// GENESIS and before GATEWAY_READY (no restart recovery).
fn bootable(phase: Phase) -> bool {
    matches!(phase, Phase::Genesis | Phase::OwnerKey | Phase::EndpointKey)
}

/// Boot: everything up to and including GATEWAY_READY. `step` tracks
/// progress for the FAULT reason.
pub async fn boot(
    config: &ControllerConfig,
    attestd: AttestdClient,
    step: &mut BootStep,
) -> anyhow::Result<(DeployContext, UnixListener)> {
    let a = &config.args;
    // attestd writes GENESIS and OWNER_KEY at start; wait until it answers.
    *step = BootStep::Ledger;
    let status = attestd
        .wait_for_phase(
            |p| p != Phase::Empty,
            |_| false,
            Duration::from_secs(120),
            "attestd",
        )
        .await?;
    if !bootable(status.phase) {
        bail!(
            "ledger is already in phase {} (controller restart is not supported)",
            status.phase
        );
    }
    // Test options apply only on the mock platform, never on real hardware.
    let mock_platform = match status.platform {
        Platform::Mock => true,
        Platform::GcpSnp | Platform::GcpTdx => false,
    };
    if a.gateway_launch == GatewayLaunch::Spawn && !mock_platform {
        bail!(
            "--gateway-launch spawn is a test option, refused on platform {}",
            status.platform
        );
    }

    *step = BootStep::Pki;
    let pki = pki::generate(&a.pki_dir, crate::now_unix()).context("generate PKI")?;
    tracing::info!(
        ca = %pki.ca_cert_sha256,
        provision_cert_not_after = pki.provision_cert_not_after,
        "PKI generated; CA key destroyed"
    );

    *step = BootStep::GatewayConfig;
    let base_toml = render_gateway_toml(a)?;
    let toml_sha256 = gateway::write_config(&a.gateway_toml, &base_toml, &a.gateway_ready_file)?;
    *step = BootStep::GatewayStart;
    let mut gateway_control = GatewayControl::new(
        a.gateway_launch,
        a.gateway_unit.clone(),
        a.systemctl_bin.clone(),
        SpawnSettings {
            bin: a.gateway_bin.clone(),
            config: a.gateway_toml.clone(),
            state_dir: a.gateway_state_dir.clone(),
        },
        a.gateway_health_addr,
        Duration::from_secs(a.gateway_ready_timeout_secs),
    );
    gateway_control.start().await.context("start the gateway")?;
    let gateway_version = gateway::gateway_version(&a.gateway_bin).await?;
    tracing::info!(%gateway_version, "gateway ready");

    *step = BootStep::OpenshellCli;
    let cli = OpenShellCli::new(&a.openshell_bin, &a.cli_home, a.gateway_addr);
    {
        let client = pki
            .client
            .as_ref()
            .ok_or_else(|| anyhow!("provisioning identity missing"))?;
        OpenShellCli::install_identity(
            &a.cli_home,
            GATEWAY_NAME,
            &pki.ca_cert_pem,
            &client.cert_pem,
            &client.key_pem,
        )?;
    }
    cli.wait_api(Duration::from_secs(120)).await?;
    *step = BootStep::Settings;
    cli.set_global_setting(readback::PROPOSALS_KEY, "false")
        .await?;
    cli.set_global_setting(readback::APPROVAL_MODE_KEY, "manual")
        .await?;
    let global = cli.global_settings().await?;
    readback::check_global_settings(&global)
        .context("agent policy proposals could not be turned off")?;
    tracing::info!("agent policy proposals are off");
    *step = BootStep::ProviderProfiles;
    let provider_profiles = if a.provider_profiles_dir.is_dir() {
        cli.import_provider_profiles(&a.provider_profiles_dir)
            .await?;
        let p = profiles::load_dir(&a.provider_profiles_dir)?;
        tracing::info!(
            dir = %a.provider_profiles_dir.display(),
            profiles = p.len(),
            "provider profiles imported"
        );
        p
    } else {
        tracing::warn!(
            dir = %a.provider_profiles_dir.display(),
            "no provider profile directory; deploys with providers are refused"
        );
        profiles::ProviderProfiles::default()
    };

    *step = BootStep::Socket;
    let listener = session::bind_socket(&a.socket, config.endpoint_uid)?;
    *step = BootStep::EndpointKey;
    attestd
        .wait_for_phase(
            |p| p == Phase::EndpointKey,
            |p| !matches!(p, Phase::Genesis | Phase::OwnerKey | Phase::EndpointKey),
            Duration::from_secs(a.endpoint_key_timeout_secs),
            "ENDPOINT_KEY",
        )
        .await?;
    *step = BootStep::GatewayReady;
    attestd
        .append_body(&EventBody::GatewayReady(GatewayReadyBody {
            gateway_version,
            gateway_toml_sha256: toml_sha256,
            ca_cert_sha256: pki.ca_cert_sha256,
            ca_key_destroyed: pki.ca_key_destroyed,
            provision_cert_sha256: pki.provision_cert_sha256,
            provision_cert_not_after: pki.provision_cert_not_after,
        }))
        .await?;
    // Until ADMIT, the identity exists only in memory.
    close::shred_disk_credentials(&cli, &pki)?;
    tracing::info!("GATEWAY_READY recorded; waiting for a deploy");

    let ctx = DeployContext {
        attestd,
        cli,
        docker: DockerCli::new(&a.docker_bin),
        pki,
        gateway: a.gateway_addr,
        upload_dir: a.upload_dir.clone(),
        work_dir: a.work_dir.clone(),
        supervisor_image: a.supervisor_image.clone(),
        sandbox_image: a.sandbox_image.clone(),
        ready_timeout: Duration::from_secs(a.sandbox_ready_timeout_secs),
        settle_interval: Duration::from_millis(500),
        provider_profiles,
        cgroup_fs: readback::CgroupFs::default(),
    };
    Ok((ctx, listener))
}

/// Best effort after a failed boot: shreds the provisioning client files
/// and the CLI home, which the boot may have written before it failed. The
/// VM powers off on the FAULT anyway; this keeps the key off the disk
/// until then. Errors are logged, not returned.
fn shred_boot_credentials(a: &ControllerArgs) {
    let paths = pki::PkiPaths::under(&a.pki_dir);
    for f in [&paths.client_key, &paths.client_cert] {
        if let Err(e) = crate::shred_file(f) {
            tracing::warn!(path = %f.display(), error = %format!("{e:#}"), "could not shred after a failed boot");
        }
    }
    if let Err(e) = crate::shred_dir_contents(&a.cli_home) {
        tracing::warn!(error = %format!("{e:#}"), "could not shred the CLI home after a failed boot");
    }
}

/// Runs the controller until CLOSED (Ok) or FAULT (Err).
pub async fn run(config: ControllerConfig) -> anyhow::Result<()> {
    let attestd =
        AttestdClient::with_token_file(&config.args.attestd_socket, &config.args.token_file)?;
    let mut step = BootStep::Ledger;
    let (mut ctx, listener) = match boot(&config, attestd.clone(), &mut step).await {
        Ok(x) => x,
        Err(e) => {
            // The ledger is public: FAULT names only the step. The error
            // text (child process output, paths) goes only to the journal.
            tracing::error!(step = step.as_str(), error = %format!("{e:#}"), "controller boot failed");
            session::append_fault(&attestd, &boot_fault_reason(step)).await;
            shred_boot_credentials(&config.args);
            return Err(e);
        }
    };
    match session::serve(listener, &config.args.socket, config.endpoint_uid, &mut ctx).await {
        Ok(resp) => {
            tracing::info!(
                ledger_len = resp.ledger_len,
                "deployment closed; controller exiting"
            );
            Ok(())
        }
        Err(e) => {
            // The session appends FAULT itself; cover failures around it,
            // with a fixed reason as well.
            if !matches!(attestd.status().await, Ok(s) if s.phase == Phase::Faulted) {
                tracing::error!(error = %format!("{e:#}"), "controller session failed");
                session::append_fault(&attestd, SESSION_FAULT_REASON).await;
            }
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boots_only_before_gateway_ready() {
        for p in Phase::ALL {
            let ok = matches!(p, Phase::Genesis | Phase::OwnerKey | Phase::EndpointKey);
            assert_eq!(bootable(p), ok, "{p}");
        }
    }
}
