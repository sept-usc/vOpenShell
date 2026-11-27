// SPDX-License-Identifier: Apache-2.0

//! The boot's one deployment (design section 6). The controller runs it
//! in the first endpoint session whose request passes the checks before
//! ADMIT.
//!
//! Before ADMIT (a failure records nothing; the session ends with
//! `Done{ok: false}` and `/v1/deploy` reopens):
//! 1. Read the ledger through attestd and authorize the request
//!    ([`crate::deploy_check::verify_deploy`]: the shared
//!    `vopenshell_protocol::admit_check`, credentials, upstream's limits on
//!    the sandbox's environment and command, and the sandbox policy through
//!    `vopenshell_policy_check`, the Landlock path rules over its text
//!    included), and check each provider against the profiles imported at
//!    boot ([`crate::deploy_check::check_providers`]; a request has at most
//!    one provider), and the policy with the provider's rules composed in
//!    ([`super::provider_policy`]), and the sandbox's CPU limit against the
//!    machine's CPUs ([`check_cpu_limits`]: Docker would refuse a limit above
//!    them at `sandbox create`, after ADMIT).
//! 2. Ask the endpoint for the image and receive it into a tmpfs file that
//!    is unlinked right after it is created (so no process can swap the
//!    bytes by path), hashing it as it is written: an upload is exactly
//!    `tar_size` bytes whose hash must be `tar_sha256`.
//!    [`vopenshell_protocol::deploy::MAX_IMAGE_BYTES`].
//!
//! The controller does not read the image. An image Docker or OpenShell
//! cannot run fails after ADMIT, as a FAULT: the owner reboots and deploys
//! again. What keeps the deployment honest is checked on what Docker and
//! OpenShell actually did, after the load (steps 4 to 6).
//!
//! ADMIT is appended only after all of this. From then on a failure
//! appends FAULT (there is no rollback; the boot is over):
//! 3. Materialize the private CLI home from the in-memory provisioning
//!    identity.
//! 4. `docker load` the tar from its open file on stdin. The protected tags
//!    (the OpenShell runtime images) must exist before and resolve to the
//!    same IDs after the load; the tar holds exactly one image, tagged
//!    [`image_tag`] (a local name only). Append IMAGE: the image ID (Docker's
//!    `Id`, under the containerd image store the index or manifest digest,
//!    not the config digest) and the repo digests that fit IMAGE's bounds
//!    (`recorded_repo_digests`).
//! 5. Create the providers (credentials only to OpenShell), then the
//!    sandbox from its immutable image ID (`--from sha256:<hex>`) with every
//!    provider attached, its default route (`--expose <port>`) if it has
//!    one, then its named routes (`service expose <sandbox> <port> <name>`),
//!    and wait for it to be Ready with an accepted admission; while
//!    waiting, a workload container that runs any other image or has a
//!    health check fails the deployment at once.
//! 6. Wait until the sandbox's state (with its routes, `service list`, and
//!    the workspace root its supervisor runs with when its policy includes
//!    the working directory, which the Landlock text rules must accept) and
//!    `live` (read by attestd) are stable and the READBACK passes the ledger
//!    tracker locally; append READBACK.
//! 7. The close step: re-read the sandbox's state and the global settings
//!    (both must equal READBACK's), then [`super::close::run_close`]
//!    (positive controls, every copy of the provisioning identity
//!    destroyed, negative probes); append CLOSED.
//!
//! Any error is returned to the session with the [`Step`] that failed.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, anyhow, bail};
use serde_json::Value;
use sha2::Digest as _;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, BufReader};
use vopenshell_protocol::canonical::canonical_bytes;
use vopenshell_protocol::endpoint_api::DeployResponse;
use vopenshell_protocol::events::{MAX_REPO_DIGESTS, is_recordable_repo_digest};
use vopenshell_protocol::{
    AdmitBody, DeployRequest, Digest32, EventBody, ImageBody, ImageSource, LiveState, Phase,
    ReadbackBody, SandboxReadback, SandboxSpec, SandboxState, ServiceReadback, SignedDeployRequest,
    sha256,
};

use super::close::{self, CloseInputs};
use super::openshell::{OpenShellCli, SandboxCreate};
use super::pki::GatewayPki;
use super::profiles::ProviderProfiles;
use super::provider_policy;
use super::readback::{self, SandboxContainers, SandboxRoutes};
use crate::attestd_client::AttestdClient;
use crate::docker::{
    DockerCli, LABEL_ISOLATION_ROLE, LABEL_SANDBOX_NAME, LoadedRef, ROLE_SANDBOX, ROLE_SUPERVISOR,
    json_bool, json_str,
};
use crate::facts::LedgerFacts;
use crate::ipc::{ControllerMessage, write_msg};
use crate::secrets::SecretsGuard;

/// Longest silence of an upload's stream (the endpoint relays the client's
/// bytes as they arrive).
pub const UPLOAD_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// The repository the loaded image is tagged into ([`image_tag`]).
pub const IMAGE_TAG_REPOSITORY: &str = "vos-agent";
/// Number of stable observations tried before READBACK gives up. Keep the
/// original 60 seconds of polling time at the production 500 ms interval;
/// a faster poll must not also shorten the provisioning grace period.
const MAX_OBSERVATIONS: usize = 120;

/// The steps of the deployment; a failed deployment's FAULT reason names
/// only the step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Reading and authorizing the request (before ADMIT).
    Request,
    /// Receiving and checking the image (before ADMIT).
    Receive,
    /// Recording ADMIT.
    Admit,
    /// `docker load` and resolving the image.
    ImageLoad,
    /// Recording IMAGE.
    ImageRecord,
    /// Creating providers.
    Providers,
    /// Creating the sandbox.
    SandboxCreate,
    /// Waiting for the sandbox to be Ready.
    SandboxReady,
    /// Reading back and recording READBACK.
    Readback,
    /// The close step and CLOSED.
    Close,
}

impl Step {
    /// The step's name in FAULT reasons.
    pub fn as_str(self) -> &'static str {
        match self {
            Step::Request => "request",
            Step::Receive => "receive",
            Step::Admit => "admit",
            Step::ImageLoad => "image-load",
            Step::ImageRecord => "image-record",
            Step::Providers => "providers",
            Step::SandboxCreate => "sandbox-create",
            Step::SandboxReady => "sandbox-ready",
            Step::Readback => "readback",
            Step::Close => "close",
        }
    }

    /// True for the steps before ADMIT: a failure there records nothing.
    pub fn is_before_admit(self) -> bool {
        matches!(self, Step::Request | Step::Receive)
    }
}

/// The loaded image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedImage {
    /// Immutable image ID (`sha256:<hex>`).
    pub image_id: String,
    /// Repo digests reported by Docker, sorted.
    pub repo_digests: Vec<String>,
    /// The local tag created for it.
    pub tag: String,
}

/// What the deployment needs from the boot.
#[derive(Debug)]
pub struct DeployContext {
    /// attestd writer client (also the source of `live`).
    pub attestd: AttestdClient,
    /// OpenShell CLI wrapper.
    pub cli: OpenShellCli,
    /// Docker CLI.
    pub docker: DockerCli,
    /// The PKI; the provisioning identity lives in memory until the close
    /// step.
    pub pki: GatewayPki,
    /// Gateway address.
    pub gateway: SocketAddr,
    /// Upload directory (tmpfs).
    pub upload_dir: PathBuf,
    /// Scratch directory (tmpfs) for the policy file and probe homes.
    pub work_dir: PathBuf,
    /// Supervisor image tag (must not change during `docker load`).
    pub supervisor_image: String,
    /// Sandbox runtime image tag (must not change during `docker load`).
    pub sandbox_image: String,
    /// Time allowed for the sandbox to become Ready.
    pub ready_timeout: Duration,
    /// Pause between the two reads of the stability check.
    pub settle_interval: Duration,
    /// The provider profiles imported at boot.
    pub provider_profiles: ProviderProfiles,
    /// Where the workload container's cgroup limits are read
    /// ([`readback::workload_cgroup_limits`]).
    pub cgroup_fs: readback::CgroupFs,
}

/// How long the controller waits for the image ([`Channel::receive_image`]).
#[derive(Debug, Clone, Copy)]
pub struct ImageWaits {
    /// Longest silence of an upload ([`UPLOAD_IDLE_TIMEOUT`]).
    pub upload_idle: Duration,
}

impl ImageWaits {
    /// The release's waits.
    pub const DEFAULT: Self = Self {
        upload_idle: UPLOAD_IDLE_TIMEOUT,
    };
}

/// How [`receive_tar`] bounds the wait for the image's bytes.
#[derive(Debug, Clone, Copy)]
pub enum StreamWait {
    /// Each read within this time (an upload).
    Idle(Duration),
}

/// The endpoint connection (generic for tests).
pub struct Channel<R, W> {
    /// Reader (buffered; the image follows the first line).
    pub r: BufReader<R>,
    /// Writer.
    pub w: W,
    /// How long the image may take ([`ImageWaits::DEFAULT`]).
    pub waits: ImageWaits,
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> Channel<R, W> {
    /// Wraps a connection.
    pub fn new(r: R, w: W) -> Self {
        Self {
            r: BufReader::new(r),
            w,
            waits: ImageWaits::DEFAULT,
        }
    }

    /// Sends a controller message.
    pub async fn send(&mut self, msg: &ControllerMessage) -> anyhow::Result<()> {
        write_msg(&mut self.w, msg).await
    }

    /// Asks the endpoint for the image and receives it into `upload_dir`
    /// ([`receive_tar`]): an upload must hash to `tar_sha256`. Returns the open, unlinked file and its size.
    pub async fn receive_image(
        &mut self,
        upload_dir: &Path,
        image: &ImageSource,
    ) -> anyhow::Result<(std::fs::File, u64)> {
        self.send(&ControllerMessage::SendImage {}).await?;
        crate::create_private_dir(upload_dir)?;
        let path = upload_dir.join("image.tar");
        match image {
            ImageSource::Upload {
                tar_sha256,
                tar_size,
            } => {
                let wait = StreamWait::Idle(self.waits.upload_idle);
                let (tar, sha) = receive_tar(&mut self.r, &path, *tar_size, wait).await?;
                if sha != *tar_sha256 {
                    bail!("the uploaded tar does not match the request's tar_sha256");
                }
                Ok((tar, *tar_size))
            }
        }
    }
}

/// Streams exactly `size` bytes from `r`, within `wait`, into a new 0600
/// file created at `path` (never an existing file or symlink) and unlinked
/// at once, and returns the open file, positioned at its start, with the
/// SHA-256 of the bytes written. The file has no name while it is filled
/// and loaded, so the hashed bytes are the bytes `docker load` reads.
pub async fn receive_tar<R: AsyncRead + Unpin>(
    r: &mut R,
    path: &Path,
    size: u64,
    wait: StreamWait,
) -> anyhow::Result<(std::fs::File, Digest32)> {
    use std::io::Seek as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let _ = std::fs::remove_file(path);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("create {}", path.display()))?;
    std::fs::remove_file(path).with_context(|| format!("unlink {}", path.display()))?;
    let mut file = tokio::fs::File::from_std(file);
    let mut hasher = sha2::Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut left = size;
    while left > 0 {
        let want = usize::try_from(left.min(buf.len() as u64)).unwrap_or(buf.len());
        let read = r.read(&mut buf[..want]);
        let n = match wait {
            StreamWait::Idle(idle) => tokio::time::timeout(idle, read)
                .await
                .map_err(|_| anyhow!("the image stream stalled for {idle:?}"))??,
        };
        if n == 0 {
            bail!(
                "the image stream ended after {} of {size} bytes",
                size - left
            );
        }
        hasher.update(&buf[..n]);
        file.write_all(&buf[..n]).await?;
        left -= n as u64;
    }
    file.flush().await?;
    let mut file = file.into_std().await;
    file.sync_all()?;
    file.rewind()?;
    Ok((file, Digest32(hasher.finalize().into())))
}

/// The tag of the loaded image with ID `image_id`:
/// `vos-agent:<first 12 hex>` ([`IMAGE_TAG_REPOSITORY`]).
pub fn image_tag(image_id: &str) -> anyhow::Result<String> {
    let hex = image_id
        .strip_prefix("sha256:")
        .filter(|h| h.len() >= 12)
        .ok_or_else(|| anyhow!("unexpected image ID {image_id:?}"))?;
    Ok(format!("{IMAGE_TAG_REPOSITORY}:{}", &hex[..12]))
}

/// `docker load` from `tar` (an open file), then resolve exactly one image
/// ID, refuse it if it has a health check, and tag it `tag_for(image_id)`.
/// Every `protected` image tag must exist before the load and resolve to the
/// same ID after it; a lookup that fails for any reason other than "no such
/// image" aborts the load.
pub async fn load_image(
    docker: &DockerCli,
    tar: std::fs::File,
    protected: &[&str],
    tag_for: impl Fn(&str) -> anyhow::Result<String>,
) -> anyhow::Result<LoadedImage> {
    let mut before = Vec::new();
    for p in protected {
        let id = docker
            .image_id_opt(p)
            .await?
            .ok_or_else(|| anyhow!("the protected image {p} is missing"))?;
        before.push(id);
    }
    let refs = docker.load(tar).await?;
    for (p, b) in protected.iter().zip(&before) {
        if docker.image_id_opt(p).await?.as_ref() != Some(b) {
            bail!("the image tar replaced the protected image {p}");
        }
    }
    let mut ids = Vec::new();
    for r in &refs {
        let id = match r {
            LoadedRef::Id(id) => {
                crate::docker::check_sha256_id(id)?;
                id.clone()
            }
            LoadedRef::Name(name) => docker.image_id(name).await?,
        };
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    let [image_id] = ids.as_slice() else {
        bail!(
            "the image tar must contain exactly one image, found {}",
            ids.len()
        );
    };
    let inspect = docker.image_inspect(image_id).await?;
    if json_str(&inspect, &["Id"])? != image_id {
        bail!("docker image inspect returned another image");
    }
    // Before any container exists: Docker would run a health check in the
    // workload's container, outside the sandbox's confinement. This reads
    // Docker's own view of the image, not the tar.
    readback::check_no_health_check(&inspect).map_err(|e| anyhow!("the loaded image: {e}"))?;
    let repo_digests = recorded_repo_digests(&inspect)?;
    let tag = tag_for(image_id)?;
    docker.tag(image_id, &tag).await?;
    if docker.image_id(&tag).await? != *image_id {
        bail!("tag {tag} does not resolve to the loaded image");
    }
    Ok(LoadedImage {
        image_id: image_id.clone(),
        repo_digests,
        tag,
    })
}

/// The repo digests IMAGE records from `docker image inspect` output: the
/// `RepoDigests` that pass
/// [`vopenshell_protocol::events::is_recordable_repo_digest`], sorted and
/// deduplicated, the first
/// [`vopenshell_protocol::events::MAX_REPO_DIGESTS`] of them. Docker reports
/// one per repository the tar tags the image into, and the controller does
/// not read the tar before ADMIT, so a tar with many tags or a long
/// repository name must not fail IMAGE: the rest are left out (the image's
/// identity is its ID, not its names). A `RepoDigests` that is not an array
/// of strings is an error.
fn recorded_repo_digests(inspect: &Value) -> anyhow::Result<Vec<String>> {
    let mut repo_digests: Vec<String> = match inspect.get("RepoDigests") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(a)) => a
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| anyhow!("bad RepoDigests"))
            })
            .collect::<anyhow::Result<_>>()?,
        Some(_) => bail!("bad RepoDigests"),
    };
    repo_digests.retain(|d| is_recordable_repo_digest(d));
    repo_digests.sort();
    repo_digests.dedup();
    repo_digests.truncate(MAX_REPO_DIGESTS);
    Ok(repo_digests)
}

/// The workload and supervisor containers of `sandbox`, inspected.
async fn sandbox_containers(docker: &DockerCli, sandbox: &str) -> anyhow::Result<(Value, Value)> {
    let mut found = Vec::new();
    for role in [ROLE_SANDBOX, ROLE_SUPERVISOR] {
        let ids = docker
            .container_ids(&[(LABEL_SANDBOX_NAME, sandbox), (LABEL_ISOLATION_ROLE, role)])
            .await?;
        if ids.len() != 1 {
            bail!(
                "expected one {role} container for {sandbox}, found {}",
                ids.len()
            );
        }
        let mut v = docker.inspect_containers(&ids).await?;
        found.push(v.remove(0));
    }
    let supervisor = found.pop().unwrap_or_default();
    let workload = found.pop().unwrap_or_default();
    Ok((workload, supervisor))
}

/// Fails if a workload container of `sandbox` exists and runs another
/// image than `image_id` or has a health check
/// ([`readback::check_no_health_check`]).
async fn check_workload_image(
    docker: &DockerCli,
    sandbox: &str,
    image_id: &str,
) -> anyhow::Result<()> {
    let ids = docker
        .container_ids(&[
            (LABEL_SANDBOX_NAME, sandbox),
            (LABEL_ISOLATION_ROLE, ROLE_SANDBOX),
        ])
        .await?;
    for c in docker.inspect_containers(&ids).await? {
        if json_str(&c, &["Image"])? != image_id {
            bail!("a workload container of {sandbox} runs another image than the imported one");
        }
        readback::check_no_health_check(&c)
            .map_err(|e| anyhow!("a workload container of {sandbox}: {e}"))?;
    }
    Ok(())
}

/// Polls `sandbox get` until the sandbox is Ready with an accepted
/// admission. Fails on `Error`, a rejected admission, or a workload
/// container that does not run `image_id`.
async fn wait_ready(
    cli: &OpenShellCli,
    docker: &DockerCli,
    name: &str,
    image_id: &str,
    timeout: Duration,
) -> anyhow::Result<()> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        check_workload_image(docker, name, image_id).await?;
        let v = cli.sandbox_get(name).await?;
        let phase = readback::sandbox_phase(&v)?.to_string();
        let adm = readback::admission(&v)?;
        match (phase.as_str(), adm.as_ref().map(|a| a.state.as_str())) {
            ("Ready", Some("accepted")) => return Ok(()),
            (_, Some("rejected")) => bail!(
                "OpenShell rejected the configuration of {name}: {}",
                readback::admission_error(&v).unwrap_or_default()
            ),
            ("Error", _) => bail!("sandbox {name} entered phase Error"),
            _ => {}
        }
        if tokio::time::Instant::now() >= deadline {
            bail!(
                "sandbox {name} not Ready after {} s (phase {phase})",
                timeout.as_secs()
            );
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// The service routes of `name` as OpenShell reports them now
/// ([`readback::service_readbacks`]).
async fn read_services(cli: &OpenShellCli, name: &str) -> anyhow::Result<Vec<ServiceReadback>> {
    readback::service_readbacks(name, &cli.service_list(name).await?)
}

/// The state of `name` as OpenShell reports it now, with its service
/// routes (the close step's re-read).
async fn read_state(cli: &OpenShellCli, name: &str) -> anyhow::Result<SandboxState> {
    let get = cli.sandbox_get(name).await?;
    let settings = cli.sandbox_settings(name).await?;
    let services = read_services(cli, name).await?;
    readback::sandbox_state(name, &get, &settings, &services)
}

/// Fails unless `now` is the state READBACK recorded (`recorded`), naming
/// what changed: a route re-pointed or added since READBACK changes
/// `services_sha256`.
pub fn check_unchanged(recorded: &SandboxState, now: &SandboxState) -> anyhow::Result<()> {
    if now == recorded {
        return Ok(());
    }
    let routes = now.services_sha256 != recorded.services_sha256;
    let without_routes = |s: &SandboxState| SandboxState {
        services_sha256: Digest32::ZERO,
        ..s.clone()
    };
    let what = match (without_routes(now) != without_routes(recorded), routes) {
        (true, true) => "admission, effective policy or settings, and service routes",
        (false, true) => "service routes",
        _ => "admission, effective policy or settings",
    };
    bail!(
        "sandbox {} changed since its READBACK ({what})",
        recorded.sandbox
    )
}

/// One observation of the deployment's state.
#[derive(Debug, Clone, PartialEq)]
struct Observation {
    /// Every sandbox, in caller order.
    sandboxes: Vec<SandboxReadback>,
    settings_global: Value,
    live: LiveState,
}

/// The spec of each sandbox `req` creates, in caller order: the request's
/// sandbox, or with per-caller isolation a copy named for each caller
/// ([`DeployRequest::sandbox_names`]).
pub fn sandbox_specs(req: &DeployRequest) -> Vec<SandboxSpec> {
    req.sandbox_names()
        .into_iter()
        .map(|name| SandboxSpec {
            name,
            ..req.sandbox.clone()
        })
        .collect()
}

impl DeployContext {
    /// Fresh ledger facts (the controller's ENDPOINT_KEY binding is
    /// checked against `spki`).
    async fn facts(&self, spki: Digest32) -> anyhow::Result<LedgerFacts> {
        self.attestd
            .ledger_facts(spki)
            .await
            .context("read the ledger")
    }

    /// Loads the image and records IMAGE.
    async fn load(&self, tar: std::fs::File, step: &mut Step) -> anyhow::Result<LoadedImage> {
        *step = Step::ImageLoad;
        let protected = [self.supervisor_image.as_str(), self.sandbox_image.as_str()];
        let loaded = load_image(&self.docker, tar, &protected, image_tag).await?;
        *step = Step::ImageRecord;
        self.attestd
            .append_body(&EventBody::Image(ImageBody {
                image_id: loaded.image_id.clone(),
                repo_digests: loaded.repo_digests.clone(),
            }))
            .await?;
        tracing::info!(image_id = %loaded.image_id, "IMAGE recorded");
        Ok(loaded)
    }

    /// Creates the sandbox with every provider of `req` and its routes, and
    /// waits for it: `sandbox create --expose <port>` for the default
    /// route, then `service expose` for each named route, before the
    /// sandbox is Ready.
    async fn create_sandbox(
        &self,
        req: &DeployRequest,
        s: &SandboxSpec,
        image_id: &str,
        step: &mut Step,
    ) -> anyhow::Result<()> {
        *step = Step::SandboxCreate;
        crate::create_private_dir(&self.work_dir)?;
        let policy_file = self.work_dir.join("policy.yaml");
        let _ = std::fs::remove_file(&policy_file);
        crate::write_private_file(&policy_file, s.policy_yaml.as_bytes())?;
        let created = self
            .cli
            .sandbox_create(&SandboxCreate {
                name: s.name.clone(),
                image: image_id.to_string(),
                policy_file: policy_file.clone(),
                providers: req.providers.iter().map(|p| p.name.clone()).collect(),
                expose_port: s.services.iter().find(|r| r.is_default()).map(|r| r.port),
                env: s.env.clone(),
                command: s.command.clone(),
                resources: s.resources,
            })
            .await;
        let _ = std::fs::remove_file(&policy_file);
        created?;
        for r in s.services.iter().filter(|r| !r.is_default()) {
            self.cli.service_expose(&s.name, r.port, &r.name).await?;
        }
        tracing::info!(sandbox = %s.name, routes = s.services.len(), "sandbox created");
        *step = Step::SandboxReady;
        wait_ready(
            &self.cli,
            &self.docker,
            &s.name,
            image_id,
            self.ready_timeout,
        )
        .await
    }

    /// One observation of the sandbox and `live`. The sandbox's routes are
    /// read back, and its workspace root when its policy includes the
    /// working directory ([`workspace_root`]).
    async fn observe(
        &self,
        specs: &[SandboxSpec],
        image_id: &str,
        networked: bool,
    ) -> anyhow::Result<Observation> {
        let supervisor = self.docker.image_id(&self.supervisor_image).await?;
        let global = self.cli.global_settings().await?;
        readback::check_global_settings(&global)?;
        let mut sandboxes = Vec::with_capacity(specs.len());
        for s in specs {
            sandboxes.push(
                self.observe_sandbox(s, image_id, networked, &supervisor, &global)
                    .await?,
            );
        }
        let live = self.attestd.live().await?;
        Ok(Observation {
            sandboxes,
            settings_global: global,
            live,
        })
    }

    /// The read-back of one sandbox.
    async fn observe_sandbox(
        &self,
        s: &SandboxSpec,
        image_id: &str,
        networked: bool,
        supervisor: &str,
        global: &Value,
    ) -> anyhow::Result<SandboxReadback> {
        let get = self.cli.sandbox_get(&s.name).await?;
        let (adm, _) = readback::accepted_policy(&s.name, &get)?;
        let (workload, sup) = sandbox_containers(&self.docker, &s.name).await?;
        if json_str(&workload, &["Image"])? != image_id {
            bail!(
                "the workload container of {} does not run its image",
                s.name
            );
        }
        if !json_bool(&workload, &["State", "Running"])? {
            bail!("the workload container of {} is not running", s.name);
        }
        readback::check_no_health_check(&workload)
            .map_err(|e| anyhow!("the workload container of {}: {e}", s.name))?;
        // With signed limits, the kernel's view of the container's own
        // cgroup is recorded beside Docker's.
        let cgroup = match s.resources {
            Some(_) => Some(
                readback::workload_cgroup_limits(&workload, &self.cgroup_fs)
                    .with_context(|| format!("the workload container of {}", s.name))?,
            ),
            None => None,
        };
        if json_str(&sup, &["Image"])? != supervisor {
            bail!(
                "the supervisor container of {} does not run {}",
                s.name,
                self.supervisor_image
            );
        }
        if !json_bool(&sup, &["State", "Running"])? {
            bail!("the supervisor container of {} is not running", s.name);
        }
        readback::check_policy_status(&self.cli.policy_get(&s.name).await?, &adm)?;
        let settings = self.cli.sandbox_settings(&s.name).await?;
        readback::check_settings(global, &settings)?;
        let routes = SandboxRoutes {
            services: read_services(&self.cli, &s.name).await?,
            workspace_root: workspace_root(s, &sup, networked)?,
        };
        let sandbox = readback::build_sandbox_readback(
            &s.name,
            &get,
            settings,
            SandboxContainers {
                workload: readback::project_workload(&workload, image_id, cgroup)?,
                supervisor_container_id: json_str(&sup, &["Id"])?.to_string(),
                supervisor_image_id: supervisor.to_string(),
            },
            routes,
        )?;
        Ok(sandbox)
    }

    /// Reads back until two observations `settle_interval` apart agree and
    /// the READBACK they give passes the ledger tracker; records READBACK.
    async fn readback(
        &self,
        s: &[SandboxSpec],
        image_id: &str,
        spki: Digest32,
        networked: bool,
    ) -> anyhow::Result<()> {
        let facts = self.facts(spki).await?;
        let mut prev = self.observe(s, image_id, networked).await?;
        let mut last_refusal = None;
        for _ in 0..MAX_OBSERVATIONS {
            tokio::time::sleep(self.settle_interval).await;
            let cur = self.observe(s, image_id, networked).await?;
            if cur != prev {
                tracing::info!("provisioning has not drained yet");
                prev = cur;
                continue;
            }
            let mut live = cur.live.clone();
            live.normalize();
            let mut entries = cur.sandboxes.iter().cloned();
            let body = EventBody::Readback(Box::new(ReadbackBody {
                settings_global: cur.settings_global.clone(),
                sandbox: entries
                    .next()
                    .ok_or_else(|| anyhow!("no sandbox to read back"))?,
                live,
                more_sandboxes: entries.collect(),
            }));
            // The ledger tracker decides, as attestd will: the bound, the
            // routes, exactly the workload and supervisor containers and
            // their classification.
            if let Err(e) = facts.tracker.clone().apply(&body) {
                tracing::info!(error = %e, "the read-back does not pass the ledger rules yet");
                last_refusal = Some(e);
                prev = cur;
                continue;
            }
            // The state must still be the observed one when READBACK is
            // written.
            if self.attestd.live().await? != cur.live {
                prev = self.observe(s, image_id, networked).await?;
                continue;
            }
            self.attestd.append_body(&body).await?;
            tracing::info!("READBACK recorded");
            return Ok(());
        }
        match last_refusal {
            Some(e) => Err(anyhow!("the read-back does not pass the ledger rules: {e}")),
            None => bail!("the sandbox state did not settle"),
        }
    }

    /// The close step (step 7 of the module docs); returns CLOSED's
    /// sequence number.
    async fn close(&mut self, specs: &[SandboxSpec], spki: Digest32) -> anyhow::Result<u64> {
        let facts = self.facts(spki).await?;
        let recorded = facts.tracker.readback_states();
        if recorded.len() != specs.len() {
            bail!(
                "READBACK recorded {} sandboxes, the request creates {}",
                recorded.len(),
                specs.len()
            );
        }
        let recorded_global = facts
            .tracker
            .readback()
            .ok_or_else(|| anyhow!("no READBACK"))?
            .settings_global_sha256()?;
        let mut now = Vec::with_capacity(specs.len());
        for (s, recorded) in specs.iter().zip(recorded) {
            let state = read_state(&self.cli, &s.name).await?;
            check_unchanged(recorded, &state)?;
            now.push(state);
        }
        let mut now = now.into_iter();
        let first = now.next().ok_or_else(|| anyhow!("no READBACK"))?;
        let global = self.cli.global_settings().await?;
        readback::check_global_settings(&global)?;
        let global_sha256 = sha256(&canonical_bytes(&global)?);
        if global_sha256 != recorded_global {
            bail!("the global settings changed since READBACK");
        }
        let probe_dir = self.work_dir.join("probes");
        let body = close::run_close(
            CloseInputs {
                cli: &self.cli,
                pki: &mut self.pki,
                gateway: self.gateway,
                probe_dir: &probe_dir,
            },
            first,
            now.collect(),
            global_sha256,
        )
        .await?;
        Ok(self
            .attestd
            .append_body(&EventBody::Closed(Box::new(body)))
            .await?
            .seq)
    }
}

/// The workspace root READBACK records for the sandbox `s` whose
/// supervisor container is `sup` (`docker inspect`): `None` unless
/// `include_workdir` is in effect for its policy; else its supervisor's
/// `--workdir` ([`readback::supervisor_workdir`]), which the Landlock text
/// rules must accept (X2 and P6 with that root; `networked` as
/// [`provider_policy::networked_by_providers`] decides). The verifier
/// applies the same rules to the recorded root.
fn workspace_root(s: &SandboxSpec, sup: &Value, networked: bool) -> anyhow::Result<Option<String>> {
    let include = vopenshell_policy_check::include_workdir_effective(&s.policy_yaml)
        .map_err(|e| anyhow!("policy of sandbox {}: {e}", s.name))?;
    if !include {
        return Ok(None);
    }
    let root = readback::supervisor_workdir(sup)
        .map_err(|e| anyhow!("the supervisor container of {}: {e}", s.name))?;
    vopenshell_policy_check::check_landlock(&s.policy_yaml, networked, Some(&root)).map_err(
        |e| {
            anyhow!(
                "sandbox {}: the Landlock path rules refuse the workspace root {root:?}: {e}",
                s.name
            )
        },
    )?;
    Ok(Some(root))
}

/// Refuses a sandbox whose CPU limit exceeds `cpus` CPUs. Docker refuses a
/// `NanoCpus` above the CPUs its daemon may use (checked against Docker
/// 29.8.2: "range of CPUs is from 0.01 to N, as there are only N CPUs
/// available"), and that refusal would come at `sandbox create`, after
/// ADMIT, and FAULT the boot. The controller counts the CPUs it may itself
/// use (`std::thread::available_parallelism`), at most what dockerd counts
/// on the appliance, so the check errs toward refusing.
pub fn check_cpu_limits(req: &DeployRequest, cpus: usize) -> anyhow::Result<()> {
    let limit = u64::try_from(cpus).unwrap_or(u64::MAX).saturating_mul(1000);
    if let Some(m) = req.sandbox.resources.and_then(|r| r.cpu_millis)
        && u64::from(m) > limit
    {
        bail!(
            "sandbox {}: its CPU limit of {m} millicores exceeds the {cpus} CPU(s) of this machine ({limit} millicores); Docker would refuse it",
            req.sandbox.name
        );
    }
    // Per-caller sandboxes run side by side: their limits together must
    // fit too (validation requires both limits for them).
    if req.is_per_caller()
        && let Some(m) = req.sandbox.resources.and_then(|r| r.cpu_millis)
    {
        let n = req.callers.len() as u64;
        let total = u64::from(m).saturating_mul(n);
        if total > limit {
            bail!(
                "the {n} per-caller sandboxes of {} together have a CPU limit of {total} millicores, more than the {cpus} CPU(s) of this machine ({limit} millicores)",
                req.sandbox.name
            );
        }
    }
    Ok(())
}

/// Memory kept free beside per-caller sandboxes for the appliance itself
/// (dockerd, the gateway, attestd, the endpoint, the controller, the page
/// cache of the 4 GiB image tmpfs is counted separately by the machine
/// type): 1 GiB.
pub const PER_CALLER_BASE_RESERVE_BYTES: u64 = 1 << 30;
/// Memory kept free per per-caller sandbox for its supervisor container
/// (unlimited by the request): 256 MiB.
pub const PER_CALLER_SUPERVISOR_RESERVE_BYTES: u64 = 256 << 20;

/// With per-caller isolation, refuses before ADMIT a request whose memory
/// limits together with the reserve ([`PER_CALLER_BASE_RESERVE_BYTES`]
/// plus [`PER_CALLER_SUPERVISOR_RESERVE_BYTES`] per sandbox) exceed
/// `mem_total` (the machine's `MemTotal`). Docker does not refuse
/// overcommitted limits, so without this check the sandboxes could
/// together push the appliance out of memory. Not checked without
/// per-caller isolation (as before).
pub fn check_memory_limits(req: &DeployRequest, mem_total: u64) -> anyhow::Result<()> {
    if !req.is_per_caller() {
        return Ok(());
    }
    let Some(m) = req.sandbox.resources.and_then(|r| r.memory_bytes) else {
        bail!(
            "per-caller sandbox {} has no memory limit",
            req.sandbox.name
        );
    };
    let n = req.callers.len() as u64;
    let need = m
        .saturating_mul(n)
        .saturating_add(PER_CALLER_BASE_RESERVE_BYTES)
        .saturating_add(PER_CALLER_SUPERVISOR_RESERVE_BYTES.saturating_mul(n));
    if need > mem_total {
        bail!(
            "the {n} per-caller sandboxes of {} need {need} bytes with the appliance's reserve, more than this machine's {mem_total} bytes of memory",
            req.sandbox.name
        );
    }
    Ok(())
}

/// `MemTotal` of `/proc/meminfo`, in bytes.
pub fn mem_total() -> anyhow::Result<u64> {
    let text = std::fs::read_to_string("/proc/meminfo").context("read /proc/meminfo")?;
    parse_mem_total(&text)
}

fn parse_mem_total(text: &str) -> anyhow::Result<u64> {
    let line = text
        .lines()
        .find_map(|l| l.strip_prefix("MemTotal:"))
        .ok_or_else(|| anyhow!("/proc/meminfo has no MemTotal"))?;
    let kib: u64 = line
        .trim()
        .strip_suffix("kB")
        .ok_or_else(|| anyhow!("MemTotal is not in kB"))?
        .trim()
        .parse()
        .context("MemTotal")?;
    kib.checked_mul(1024)
        .ok_or_else(|| anyhow!("MemTotal overflows"))
}

/// Runs the deployment and returns the response for the endpoint. `step`
/// tracks progress for the FAULT reason; a failure at a step before ADMIT
/// ([`Step::is_before_admit`]) recorded nothing.
pub async fn run<R, W>(
    ctx: &mut DeployContext,
    ch: &mut Channel<R, W>,
    signed: SignedDeployRequest,
    secrets: SecretsGuard,
    endpoint_spki_sha256: Digest32,
    step: &mut Step,
) -> anyhow::Result<DeployResponse>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let spki = endpoint_spki_sha256;
    // 1. Authorize (nothing is recorded on failure).
    *step = Step::Request;
    let facts = ctx.facts(spki).await?;
    crate::deploy_check::verify_deploy(&facts, &signed, &secrets, crate::now_unix())?;
    let req = signed.request.clone();
    crate::deploy_check::check_providers(&req, &secrets, &ctx.provider_profiles)?;
    provider_policy::check(&req, &ctx.provider_profiles)?;
    let cpus = std::thread::available_parallelism()
        .context("count the CPUs available for the sandbox's CPU limit")?;
    check_cpu_limits(&req, cpus.get())?;
    if req.is_per_caller() {
        check_memory_limits(&req, mem_total()?)?;
    }
    let networked = provider_policy::networked_by_providers(&req, &ctx.provider_profiles);

    // 2. Receive and check the image (nothing is recorded on failure).
    *step = Step::Receive;
    let (tar, _) = ch.receive_image(&ctx.upload_dir, &req.image).await?;

    // 3. ADMIT.
    *step = Step::Admit;
    let admit = EventBody::Admit(Box::new(AdmitBody {
        request_sha256: req.digest()?,
        request: req.clone(),
        signature_b64: signed.signature_b64.clone(),
    }));
    if let Err(e) = ctx.attestd.append_body(&admit).await {
        // The deployment is refused before ADMIT only if attestd cannot have
        // recorded it: the append was never sent, or attestd answered and
        // refused it, and the ledger did not grow. Any other failure (a
        // timeout, a lost or malformed reply) leaves the outcome unknown:
        // attestd completes an append after its client has gone, so ADMIT
        // may still land after a `status` that shows the old length. The
        // deployment then stays at ADMIT and FAULTs.
        if e.not_carried_out()
            && matches!(ctx.attestd.status().await, Ok(s) if s.ledger_len == facts.len)
        {
            *step = Step::Request;
            return Err(anyhow::Error::new(e).context("ADMIT was not recorded"));
        }
        return Err(anyhow::Error::new(e).context("ADMIT may have been recorded"));
    }
    tracing::info!(
        sandbox = %req.sandbox.name,
        "ADMIT recorded"
    );
    close::materialize_cli_home(&ctx.cli, &ctx.pki)?;

    // 4. The image.
    let loaded = ctx.load(tar, step).await?;

    // 5. Providers and the sandbox.
    *step = Step::Providers;
    for p in &req.providers {
        let empty = BTreeMap::new();
        let creds = secrets.provider_credentials.get(&p.name).unwrap_or(&empty);
        ctx.cli
            .provider_create(&p.name, &p.provider_type, creds)
            .await?;
    }
    drop(secrets);
    // With per-caller isolation one sandbox per caller, all from the same
    // spec; any failure FAULTs the whole boot.
    let specs = sandbox_specs(&req);
    for s in &specs {
        ctx.create_sandbox(&req, s, &loaded.image_id, step).await?;
    }

    // 6. Read back (every sandbox in one READBACK).
    *step = Step::Readback;
    ctx.readback(&specs, &loaded.image_id, spki, networked)
        .await?;

    // 7. The close step.
    *step = Step::Close;
    let seq = ctx.close(&specs, spki).await?;
    tracing::info!(seq, "CLOSED recorded; provisioning identity destroyed");
    Ok(DeployResponse {
        ok: true,
        phase: Phase::Closed,
        ledger_len: seq + 1,
        error: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{TempDir, write_script};

    #[tokio::test]
    async fn receive_tar_exact_and_short() {
        use std::io::Read as _;
        let tmp = TempDir::new("recv");
        let data = b"0123456789abcdefEXTRA".to_vec();
        let mut r = &data[..];
        let p = tmp.path().join("t.tar");
        let wait = StreamWait::Idle(UPLOAD_IDLE_TIMEOUT);
        let (mut f, d) = receive_tar(&mut r, &p, 16, wait).await.unwrap();
        assert_eq!(d, vopenshell_protocol::sha256(&data[..16]));
        // The file has no name; the open handle reads the hashed bytes.
        assert!(!p.exists());
        let mut got = Vec::new();
        f.read_to_end(&mut got).unwrap();
        assert_eq!(got, &data[..16]);
        assert_eq!(r, b"EXTRA");
        let mut short = &data[..10];
        let e = receive_tar(&mut short, &p, 16, wait).await.unwrap_err();
        assert!(e.to_string().contains("ended after 10 of 16"));
        // A planted symlink is not followed.
        let target = tmp.path().join("target");
        std::os::unix::fs::symlink(&target, &p).unwrap();
        let mut r = &data[..];
        let (_f, _) = receive_tar(&mut r, &p, 16, wait).await.unwrap();
        assert!(!target.exists());
    }

    #[test]
    fn per_caller_limits_fit_together() {
        let mut req = crate::testing::per_caller_request();
        req.sandbox.resources = Some(vopenshell_protocol::SandboxResources {
            cpu_millis: Some(1000),
            memory_bytes: Some(1 << 30),
        });
        req.validate().unwrap();
        check_cpu_limits(&req, 3).unwrap();
        let e = check_cpu_limits(&req, 2).unwrap_err().to_string();
        assert!(
            e.contains(
                "the 3 per-caller sandboxes of demo together have a CPU limit of 3000 millicores"
            ),
            "{e}"
        );
        // 3 GiB of limits + 1 GiB + 3 x 256 MiB.
        let need = (3u64 << 30) + (1 << 30) + 3 * (256 << 20);
        check_memory_limits(&req, need).unwrap();
        let e = check_memory_limits(&req, need - 1).unwrap_err().to_string();
        assert!(e.contains(&format!("need {need} bytes")), "{e}");
        // Shared mode keeps the old behaviour: one sandbox's limit.
        req.isolation = None;
        check_cpu_limits(&req, 1).unwrap();
        check_memory_limits(&req, 1).unwrap();
        assert_eq!(
            parse_mem_total("MemTotal:       16384 kB\nMemFree: 1 kB\n").unwrap(),
            16384 * 1024
        );
        assert!(parse_mem_total("MemFree: 1 kB\n").is_err());
    }

    #[test]
    fn cpu_limits_fit_the_machine() {
        let mut req = crate::testing::sample_request(vopenshell_protocol::AccessMode::Public);
        check_cpu_limits(&req, 2).unwrap();
        let limit = |cpu_millis, memory_bytes| {
            Some(vopenshell_protocol::SandboxResources {
                cpu_millis,
                memory_bytes,
            })
        };
        req.sandbox.resources = limit(Some(2000), None);
        check_cpu_limits(&req, 2).unwrap();
        req.sandbox.resources = limit(None, Some(1 << 30));
        check_cpu_limits(&req, 1).unwrap();
        req.sandbox.resources = limit(Some(2001), None);
        let e = check_cpu_limits(&req, 2).unwrap_err().to_string();
        assert_eq!(
            e,
            "sandbox demo: its CPU limit of 2001 millicores exceeds the 2 CPU(s) of this machine (2000 millicores); Docker would refuse it"
        );
        check_cpu_limits(&req, 3).unwrap();
    }

    #[test]
    fn tags_steps_and_unchanged_states() {
        let id = format!("sha256:{}", "ab".repeat(32));
        assert_eq!(image_tag(&id).unwrap(), "vos-agent:abababababab");
        assert!(image_tag("sha256:ab").is_err());
        assert!(image_tag(&"ab".repeat(32)).is_err());
        assert!(Step::Receive.is_before_admit() && Step::Request.is_before_admit());
        assert!(!Step::Admit.is_before_admit() && !Step::ImageLoad.is_before_admit());
        assert_eq!(Step::Close.as_str(), "close");
        // The close step's re-read names what changed since READBACK.
        let state = SandboxState {
            sandbox: "demo".into(),
            admission: vopenshell_protocol::AdmissionTuple {
                state: "accepted".into(),
                policy_version: 1,
                policy_hash: "abc".into(),
                config_revision: 2,
                provider_env_revision: 3,
            },
            effective_policy_sha256: Digest32([1; 32]),
            settings_sha256: Digest32([2; 32]),
            services_sha256: Digest32([3; 32]),
        };
        check_unchanged(&state, &state).unwrap();
        let routes = SandboxState {
            services_sha256: Digest32([4; 32]),
            ..state.clone()
        };
        let e = check_unchanged(&state, &routes).unwrap_err().to_string();
        assert_eq!(
            e,
            "sandbox demo changed since its READBACK (service routes)"
        );
        let policy = SandboxState {
            effective_policy_sha256: Digest32([5; 32]),
            ..state.clone()
        };
        let e = check_unchanged(&state, &policy).unwrap_err().to_string();
        assert!(
            e.ends_with("(admission, effective policy or settings)"),
            "{e}"
        );
        let both = SandboxState {
            services_sha256: Digest32([4; 32]),
            ..policy
        };
        let e = check_unchanged(&state, &both).unwrap_err().to_string();
        assert!(e.ends_with("and service routes)"), "{e}");
    }

    #[test]
    fn recorded_repo_digests_fit_image() {
        let digest = format!("@sha256:{}", "dd".repeat(32));
        // Six repositories, one too long, one listed twice: IMAGE records
        // the first four that fit, sorted, and its body passes the event
        // rules.
        let long = format!(
            "{}{digest}",
            "r".repeat(vopenshell_protocol::events::MAX_REPO_DIGEST_BYTES)
        );
        let mut reported: Vec<String> = ["f", "b", "e", "a", "c", "d", "b"]
            .iter()
            .map(|r| format!("{r}{digest}"))
            .collect();
        reported.push(long);
        reported.push(String::new());
        let inspect = serde_json::json!({ "RepoDigests": reported });
        let recorded = recorded_repo_digests(&inspect).unwrap();
        let want: Vec<String> = ["a", "b", "c", "d"]
            .iter()
            .map(|r| format!("{r}{digest}"))
            .collect();
        assert_eq!(recorded, want);
        let body = ImageBody {
            image_id: format!("sha256:{}", "ab".repeat(32)),
            repo_digests: recorded,
        };
        let value = serde_json::to_value(&body).unwrap();
        EventBody::from_event(vopenshell_protocol::EventKind::Image, &value).unwrap();
        // Missing or null: none. Not an array of strings: an error.
        for empty in [
            serde_json::json!({}),
            serde_json::json!({"RepoDigests": null}),
        ] {
            assert!(recorded_repo_digests(&empty).unwrap().is_empty());
        }
        for bad in [
            serde_json::json!({"RepoDigests": "a"}),
            serde_json::json!({"RepoDigests": [1]}),
        ] {
            assert!(recorded_repo_digests(&bad).is_err());
        }
    }

    #[tokio::test]
    async fn load_image_rules() {
        let tmp = TempDir::new("load");
        let id = format!("sha256:{}", "ab".repeat(32));
        let other = format!("sha256:{}", "cd".repeat(32));
        let state = tmp.path().join("sup");
        std::fs::write(&state, &other).unwrap();
        // `load` prints the configured output and records that it ran; the
        // supervisor tag ID comes from a state file (empty: no such image)
        // that the test may change during `load`. A `broken` marker makes
        // the lookup fail like an unreachable daemon.
        let docker = write_script(
            tmp.path(),
            "docker",
            &format!(
                r#"case "$1" in
  load) test "$(cat)" = "TARBYTES" || exit 9; cat "{dir}/load.out"; touch "{dir}/loaded"
    if [ -f "{dir}/hijack" ]; then echo sha256:{ee} > "{sup}"; fi
    if [ -f "{dir}/remove" ]; then : > "{sup}"; fi
    if [ -f "{dir}/break-after" ]; then touch "{dir}/broken"; fi ;;
  image)
    if [ "$3" = "--format" ]; then
      if [ -f "{dir}/broken" ]; then echo "Cannot connect to the Docker daemon" >&2; exit 1; fi
      case "$6" in
        openshell/supervisor:vos1) if [ -s "{sup}" ]; then cat "{sup}"; else echo "Error: No such image: $6" >&2; exit 1; fi ;;
        *) echo "Error: No such image: $6" >&2; exit 1 ;;
      esac
    else
      if [ -f "{dir}/healthcheck" ] && [ "$4" = "{id}" ]; then echo '[{{"Id":"{id}","Config":{{"Healthcheck":{{"Test":["CMD","/bin/true"]}}}}}}]'; exit 0; fi
      case "$4" in demo:1|{id}|vos-agent:abababababab) echo '[{{"Id":"{id}","RepoDigests":["demo@sha256:{dd}"]}}]' ;; *) echo '[{{"Id":"{other}"}}]' ;; esac
    fi ;;
  tag) exit 0 ;;
esac"#,
                dir = tmp.path().display(),
                sup = state.display(),
                ee = "ee".repeat(32),
                dd = "dd".repeat(32),
            ),
        );
        let d = DockerCli::new(docker);
        let tar_path = tmp.path().join("x.tar");
        std::fs::write(&tar_path, "TARBYTES").unwrap();
        let tar = || std::fs::File::open(&tar_path).unwrap();
        let tag = image_tag;
        std::fs::write(tmp.path().join("load.out"), "Loaded image: demo:1\n").unwrap();
        let l = load_image(&d, tar(), &["openshell/supervisor:vos1"], tag)
            .await
            .unwrap();
        assert_eq!(l.image_id, id);
        assert_eq!(l.tag, "vos-agent:abababababab");
        assert_eq!(l.repo_digests.len(), 1);
        // Two different images in one tar.
        std::fs::write(
            tmp.path().join("load.out"),
            format!("Loaded image: demo:1\nLoaded image ID: {other}\n"),
        )
        .unwrap();
        assert!(load_image(&d, tar(), &[], tag).await.is_err());
        std::fs::write(tmp.path().join("load.out"), "Loaded image: demo:1\n").unwrap();
        // An image with a health check is refused before it is tagged.
        std::fs::write(tmp.path().join("healthcheck"), "").unwrap();
        let e = load_image(&d, tar(), &[], tag).await.unwrap_err();
        assert!(e.to_string().contains("health check"), "{e}");
        std::fs::remove_file(tmp.path().join("healthcheck")).unwrap();
        // A tar that retags the supervisor image.
        std::fs::write(tmp.path().join("hijack"), "").unwrap();
        let e = load_image(&d, tar(), &["openshell/supervisor:vos1"], tag)
            .await
            .unwrap_err();
        assert!(e.to_string().contains("protected"), "{e}");
        std::fs::remove_file(tmp.path().join("hijack")).unwrap();
        let sup = || load_image(&d, tar(), &["openshell/supervisor:vos1"], tag);
        let reset = |marker: &str| {
            std::fs::write(&state, &other).unwrap();
            let _ = std::fs::remove_file(tmp.path().join(marker));
            let _ = std::fs::remove_file(tmp.path().join("broken"));
            let _ = std::fs::remove_file(tmp.path().join("loaded"));
        };
        // A tar that removes the supervisor tag.
        reset("");
        std::fs::write(tmp.path().join("remove"), "").unwrap();
        let e = sup().await.unwrap_err();
        assert!(e.to_string().contains("replaced the protected"), "{e}");
        // A lookup failure after the load is not "unchanged".
        reset("remove");
        std::fs::write(tmp.path().join("break-after"), "").unwrap();
        let e = sup().await.unwrap_err();
        assert!(e.to_string().contains("Cannot connect"), "{e}");
        // A protected image that is missing, or cannot be looked up, before
        // the load: nothing is loaded.
        reset("break-after");
        std::fs::write(&state, "").unwrap();
        let e = sup().await.unwrap_err();
        assert!(e.to_string().contains("is missing"), "{e}");
        assert!(!tmp.path().join("loaded").exists());
        reset("");
        std::fs::write(tmp.path().join("broken"), "").unwrap();
        let e = sup().await.unwrap_err();
        assert!(e.to_string().contains("Cannot connect"), "{e}");
        assert!(!tmp.path().join("loaded").exists());
    }
}
