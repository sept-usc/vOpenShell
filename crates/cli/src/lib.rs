// SPDX-License-Identifier: Apache-2.0

//! The `vopenshell` command (library part, so the binary stays a thin
//! wrapper and the commands are testable).
//!
//! Exit codes: 0 PASS/success, 1 FAIL, 2 NOT_READY, 3 usage or I/O error,
//! 4 the agent answered a call with a non-2xx status.

pub mod commands;
pub mod config;
pub mod output;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use vopenshell_client::StateDir;
use vopenshell_client::collect::{CollectOptions, min_tdx_tcb_evaluation_data_number};
use vopenshell_protocol::{
    AccessMode, GceInstance, Platform, ReleaseManifest, TcbVersion, Verdict,
};
use vopenshell_verifier::{LocalPolicy, Stage, TdxAnchor, TrustAnchors};

use crate::output::Style;

/// Exit code for an I/O or usage error.
pub const EXIT_ERROR: u8 = 3;
/// Exit code when the agent answered with a non-2xx status.
pub const EXIT_AGENT_STATUS: u8 = 4;

/// Top-level arguments.
#[derive(Debug, Parser)]
#[command(
    name = "vopenshell",
    version,
    about = "Verify and use vopenshell deployments",
    long_about = "Verify and use vopenshell deployments.\n\nExit codes: 0 PASS or success, \
                  1 FAIL, 2 NOT_READY, 3 usage or I/O error, 4 the agent answered a call \
                  with a non-2xx status."
)]
pub struct Cli {
    /// Emit JSON on stdout instead of text.
    #[arg(long, global = true)]
    pub json: bool,
    /// State directory (default `$VOPENSHELL_HOME` or `~/.vopenshell`).
    #[arg(long, global = true, value_name = "DIR")]
    pub state_dir: Option<PathBuf>,
    /// More logging on stderr (-v info, -vv debug); `RUST_LOG` overrides.
    #[arg(short, long, global = true, action = clap::ArgAction::Count)]
    pub verbose: u8,
    /// Subcommand.
    #[command(subcommand)]
    pub command: Command,
}

/// Trust inputs shared by every command that appraises (R-PUB, R-LOC).
#[derive(Debug, Clone, clap::Args)]
pub struct TrustArgs {
    /// Release manifest (JSON) with the golden PCRs and the platform
    /// reference (gcp-snp: the TCB floor; gcp-tdx: MRTD and the minimum
    /// Intel TCB evaluation data number).
    #[arg(long, value_name = "FILE")]
    pub manifest: PathBuf,
    /// Raise the manifest's SNP TCB floor: `BOOTLOADER.TEE.SNP.MICROCODE`
    /// (refused with a gcp-tdx manifest; see `--min-tdx-tcb-eval`).
    #[arg(long, value_name = "TCB")]
    pub min_tcb: Option<String>,
    /// Raise the manifest's minimum Intel TCB evaluation data number
    /// (`tcbEvaluationDataNumber` of the TCB info and QE identity): gcp-tdx
    /// only (refused with another manifest). A cached TCB info or QE
    /// identity below the minimum is downloaded again.
    #[arg(long = "min-tdx-tcb-eval", value_name = "N")]
    pub min_tdx_tcb_eval: Option<u32>,
    /// Accept mock platform evidence (tests only; it proves nothing).
    #[arg(long)]
    pub allow_mock: bool,
    /// Accept only these mock signers (base64 Ed25519 keys); with
    /// `--allow-mock`.
    #[arg(long = "mock-signer", value_name = "B64")]
    pub mock_signers: Vec<String>,
    /// Do not download collateral; use the cache only (run `collect`
    /// first, with the same `--manifest` and `--min-tdx-tcb-eval`). Cached
    /// Intel TDX collateral past its `nextUpdate` (or a TCB info or QE
    /// identity below the minimum `tcbEvaluationDataNumber`) is then used
    /// as is, and the appraisal decides.
    #[arg(long)]
    pub no_fetch: bool,
    /// The hardware anchors of a gcp-tdx appraisal whose manifest carries
    /// RTMR references (refused with any other manifest): `td+vtpm`, the
    /// default, requires the TD quote and the vTPM; `td` requires the TD
    /// quote alone, and the vTPM only corroborates (its failures still
    /// fail). In `td` the ledger is bound by the quote's REPORTDATA at
    /// evidence time, not by an extend-only register.
    #[arg(long, value_name = "ANCHOR", value_parser = ["td+vtpm", "td"])]
    pub tdx_anchor: Option<String>,
    /// RTMR0 host entries to accept besides the manifest's: a JSON array
    /// of entries in the manifest's form (`label`, `td_hob`, `acpi`,
    /// `boot_variables`, `td_attributes`, `xfam`), with labels other than
    /// the manifest's. gcp-tdx manifests with RTMR references only.
    #[arg(long, value_name = "FILE")]
    pub tdx_host_reference: Option<PathBuf>,
    /// The GCE instance the TD quote's MROWNER must name,
    /// `PROJECT_NUMBER/ZONE/INSTANCE_ID` (`platform.tdx.mrowner`). gcp-tdx
    /// manifests with RTMR references only.
    #[arg(long, value_name = "PROJECT_NUMBER/ZONE/INSTANCE_ID")]
    pub expect_gce_instance: Option<String>,
}

/// Expectations about the deployment (local inputs, R-LOC). The boot has
/// one deployment and one sandbox; each expectation is about them.
#[derive(Debug, Clone, Default, clap::Args)]
pub struct ExpectArgs {
    /// Expected access mode; if omitted, the one OWNER_KEY records is
    /// accepted and the tree says so.
    #[arg(long, value_parser = ["restricted", "public"])]
    pub access: Option<String>,
    /// Expected OpenShell policy YAML of the sandbox, compared byte for
    /// byte with its ADMIT (and the effective policy OpenShell reports).
    #[arg(long, value_name = "FILE")]
    pub expect_policy: Option<PathBuf>,
    /// Expected OpenShell policy hash of the sandbox (its READBACK
    /// `policy_hash`; an optional `sha256:` prefix is ignored).
    #[arg(long, value_name = "HASH")]
    pub expect_policy_hash: Option<String>,
    /// Expected `SHA-256(canonical(request))` of ADMIT (the owner knows
    /// what it signed; an optional `sha256:` prefix is accepted). `deploy`
    /// refuses before uploading if it is not the request it signs.
    #[arg(long, value_name = "SHA256")]
    pub expect_deploy: Option<String>,
    /// Expected image ID, `sha256:<64 hex>`: the ID of the uploaded image,
    /// which IMAGE records and the workload runs.
    #[arg(long, value_name = "sha256:HEX")]
    pub expect_image: Option<String>,
    /// The exact set of caller keys, everyone who may call in restricted
    /// mode (the owner key only if listed), comma-separated: base64 keys or
    /// files holding one (empty: none).
    #[arg(long, value_name = "KEY,KEY")]
    pub expect_callers: Option<String>,
    /// Expect per-caller isolation: each caller key routed only to its own
    /// sandbox (`isolation = "per_caller"` in the signed request).
    #[arg(long)]
    pub expect_per_caller: bool,
}

impl ExpectArgs {
    /// The expected access mode, if given.
    pub fn access(&self) -> anyhow::Result<Option<AccessMode>> {
        self.access.as_deref().map(config::parse_access).transpose()
    }

    /// True if a policy expectation (YAML or hash) is given.
    pub fn has_policy_expectation(&self) -> bool {
        self.expect_policy.is_some() || self.expect_policy_hash.is_some()
    }

    /// True if no expectation is given.
    pub fn is_empty(&self) -> bool {
        self.access.is_none()
            && !self.has_policy_expectation()
            && self.expect_deploy.is_none()
            && self.expect_image.is_none()
            && self.expect_callers.is_none()
            && !self.expect_per_caller
    }

    /// Refuses expectations that cannot hold at `stage`, rather than
    /// letting the appraisal fail on them. Before the deployment (stage
    /// pre-deploy) the ledger has no ADMIT, no sandbox and no caller, so a
    /// request digest, an image, a policy or policy hash and a non-empty
    /// caller set describe a deployment that does not exist yet.
    /// `--access` and an empty caller set apply at both stages. (The
    /// verifier evaluates every expectation at both stages, so a caller of
    /// the library that skips this check gets FAIL, never PASS.)
    pub fn check_stage(&self, stage: Stage) -> anyhow::Result<()> {
        if stage != Stage::PreDeploy {
            return Ok(());
        }
        let mut refused = Vec::new();
        if self.expect_policy.is_some() {
            refused.push("--expect-policy");
        }
        if self.expect_policy_hash.is_some() {
            refused.push("--expect-policy-hash");
        }
        if self.expect_deploy.is_some() {
            refused.push("--expect-deploy");
        }
        if self.expect_image.is_some() {
            refused.push("--expect-image");
        }
        if self
            .expect_callers
            .as_deref()
            .is_some_and(|l| split_list(l).next().is_some())
        {
            refused.push("--expect-callers (with a key)");
        }
        if self.expect_per_caller {
            refused.push("--expect-per-caller");
        }
        anyhow::ensure!(
            refused.is_empty(),
            "{} cannot hold at stage pre-deploy: before the deployment nothing is deployed \
             (no ADMIT, no sandbox, no caller); check deployment expectations at stage \
             deployed, after the deploy",
            refused.join(", ")
        );
        Ok(())
    }

    /// Adds the expectations to `policy` (reading the policy file).
    pub fn apply(&self, policy: &mut LocalPolicy) -> anyhow::Result<()> {
        if let Some(file) = &self.expect_policy {
            policy.expected_policy = Some(read_policy(file)?);
        }
        if let Some(hash) = &self.expect_policy_hash {
            anyhow::ensure!(!hash.trim().is_empty(), "--expect-policy-hash: empty hash");
            policy.expected_policy_hash = Some(hash.clone());
        }
        if let Some(v) = &self.expect_deploy {
            policy.expected_deploy = Some(parse_expect_deploy(v)?);
        }
        if let Some(v) = &self.expect_image {
            policy.expected_image = Some(
                vopenshell_protocol::deploy::parse_sha256_ref(v)
                    .map_err(|e| anyhow::anyhow!("--expect-image {v:?}: {e}"))?,
            );
        }
        if let Some(list) = &self.expect_callers {
            let mut set = BTreeSet::new();
            for key in split_list(list) {
                let k = vopenshell_client::keys::parse_public_key(key)?;
                anyhow::ensure!(set.insert(k), "--expect-callers names a key twice");
            }
            policy.expected_callers = Some(set);
        }
        if self.expect_per_caller {
            policy.expect_per_caller = true;
        }
        Ok(())
    }
}

/// Comma-separated items, trimmed; an empty string is an empty list.
fn split_list(list: &str) -> impl Iterator<Item = &str> {
    list.split(',').map(str::trim).filter(|s| !s.is_empty())
}

/// Parses `--expect-deploy SHA256` (an optional `sha256:` prefix is
/// accepted).
pub fn parse_expect_deploy(v: &str) -> anyhow::Result<vopenshell_protocol::Digest32> {
    let hash = v.strip_prefix("sha256:").unwrap_or(v);
    vopenshell_protocol::Digest32::from_hex(hash)
        .map_err(|e| anyhow::anyhow!("--expect-deploy {v:?}: {e}"))
}

/// Subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Generate an owner or caller key (Ed25519, PKCS#8 PEM, 0600) and print
    /// the base64 public key (for the instance metadata, or for `callers`).
    Keygen(commands::keygen::KeygenArgs),
    /// Fetch evidence over TLS and print the claim tree.
    Verify(commands::verify::VerifyCmd),
    /// Deploy the boot's one deployment: verify (stage pre-deploy), upload
    /// a signed request over the attested channel, wait for CLOSED, verify
    /// again (stage deployed).
    Deploy(commands::deploy::DeployArgs),
    /// Verify (stage deployed), then call one route of the sandbox's agent
    /// over the attested channel; the response streams to stdout.
    Call(commands::call::CallArgs),
    /// Verify (stage deployed), then open a WebSocket session on a route
    /// declared with `websocket`: stdin lines become text messages, text
    /// messages become stdout lines (`--binary`: raw bytes both ways).
    Session(commands::session::SessionCmd),
    /// Verify (stage deployed), then open a terminal on a sandbox its owner
    /// declared interactive (raw mode, window size on resize).
    Term(commands::session::SessionArgs),
    /// Verify (stage deployed), then serve a local HTTP proxy to one route
    /// of the sandbox's agent: every request is sent only on a connection
    /// that passed the appraisal (`--reverify-after` reuses one for a while).
    Proxy(commands::proxy::ProxyArgs),
    /// Download collateral into the local cache: AK intermediates, and the
    /// VCEK (gcp-snp) or Intel's TCB info, QE identity and CRLs (gcp-tdx).
    ///
    /// gcp-tdx: a cached TCB info or QE identity is reused until its own
    /// `nextUpdate` unless it is below the minimum Intel TCB evaluation data
    /// number of `--manifest` and `--min-tdx-tcb-eval`. A raised minimum
    /// (after a TCB recovery) needs a refreshed cache: give the appraisal's
    /// manifest and flag here too, or a later `--no-fetch` or
    /// `inspect-evidence` appraisal FAILs platform.tdx on the old copy.
    Collect(commands::collect::CollectArgs),
    /// Print a saved evidence bundle, and optionally appraise it offline.
    InspectEvidence(commands::inspect::InspectArgs),
}

/// Per-invocation context.
#[derive(Debug, Clone)]
pub struct Ctx {
    /// JSON output.
    pub json: bool,
    /// `--state-dir`, if given.
    pub state_dir: Option<PathBuf>,
    /// Text style.
    pub style: Style,
}

impl Ctx {
    /// The state directory: `--state-dir`, else `$VOPENSHELL_HOME`, else
    /// `~/.vopenshell`. Locating it creates and changes nothing (the first
    /// write creates it, 0700), and only commands that read or keep state
    /// locate it.
    pub fn state(&self) -> anyhow::Result<StateDir> {
        match &self.state_dir {
            Some(d) => Ok(StateDir::at(d)),
            None => StateDir::default_location(),
        }
    }
}

/// Exit code for a verdict.
pub fn exit_for(v: Verdict) -> ExitCode {
    match v {
        Verdict::Pass => ExitCode::SUCCESS,
        Verdict::Fail => ExitCode::from(1),
        Verdict::NotReady => ExitCode::from(2),
    }
}

/// Parses `--stage`.
pub fn parse_stage(s: &str) -> anyhow::Result<Stage> {
    match s {
        "deployed" => Ok(Stage::Deployed),
        "pre-deploy" => Ok(Stage::PreDeploy),
        _ => anyhow::bail!("stage must be deployed or pre-deploy (got {s:?})"),
    }
}

/// Refuses a TCB flag that does not apply to the manifest's platform:
/// `--min-tcb` (an AMD SEV-SNP floor) with a gcp-tdx manifest, and
/// `--min-tdx-tcb-eval` with any other.
pub fn check_tcb_flags(
    platform: Platform,
    min_tcb: bool,
    min_tdx_tcb_eval: Option<u32>,
) -> anyhow::Result<()> {
    match platform {
        Platform::GcpTdx => anyhow::ensure!(
            !min_tcb,
            "--min-tcb is an AMD SEV-SNP TCB floor and does not apply to the manifest's platform \
             gcp-tdx; use --min-tdx-tcb-eval N for Intel TDX"
        ),
        Platform::GcpSnp | Platform::Mock => anyhow::ensure!(
            min_tdx_tcb_eval.is_none(),
            "--min-tdx-tcb-eval applies to gcp-tdx manifests only, not to the manifest's platform \
             {platform}"
        ),
    }
    Ok(())
}

/// Refuses the gcp-tdx RTMR flags in `given` (`--tdx-anchor`,
/// `--tdx-host-reference`, `--expect-gce-instance`) unless `manifest` is a
/// gcp-tdx release manifest with RTMR references: with any other manifest
/// the appraisal would fail `evidence.shape` on them, never ignore them.
pub fn check_rtmr_flags(manifest: &ReleaseManifest, given: &[&str]) -> anyhow::Result<()> {
    let Some(first) = given.first() else {
        return Ok(());
    };
    if vopenshell_client::tdx::has_rtmr_references(manifest) {
        return Ok(());
    }
    let flags = if given.len() == 1 {
        format!("{first} applies")
    } else {
        format!("{} apply", given.join(", "))
    };
    match manifest.platform {
        Platform::GcpTdx => anyhow::bail!(
            "{flags} to gcp-tdx manifests with RTMR references only; this manifest has none \
             (a release before RTMR appraisal: its RTMRs are reported, not appraised)"
        ),
        Platform::GcpSnp | Platform::Mock => anyhow::bail!(
            "{flags} to gcp-tdx manifests with RTMR references only, not to the manifest's \
             platform {}",
            manifest.platform
        ),
    }
}

/// Parses `BOOTLOADER.TEE.SNP.MICROCODE`.
pub fn parse_tcb(s: &str) -> anyhow::Result<TcbVersion> {
    let parts: Vec<&str> = s.split('.').collect();
    anyhow::ensure!(
        parts.len() == 4,
        "TCB must be BOOTLOADER.TEE.SNP.MICROCODE (got {s:?})"
    );
    let n = |i: usize| -> anyhow::Result<u8> {
        parts[i]
            .parse()
            .map_err(|_| anyhow::anyhow!("TCB component {:?} is not 0-255", parts[i]))
    };
    Ok(TcbVersion {
        bootloader: n(0)?,
        tee: n(1)?,
        snp: n(2)?,
        microcode: n(3)?,
    })
}

impl TrustArgs {
    /// Built-in anchors for evidence of `platform` (the manifest's), plus
    /// pinned mock signers.
    pub fn anchors(&self, platform: Platform) -> anyhow::Result<TrustAnchors> {
        let mut a = TrustAnchors::builtin_for(platform)
            .map_err(|e| anyhow::anyhow!("built-in trust anchors failed their pin check: {e}"))?;
        for s in &self.mock_signers {
            a.mock_signer_pubkeys
                .push(vopenshell_client::keys::parse_public_key(s)?);
        }
        Ok(a)
    }

    /// The gcp-tdx RTMR flags given, by name.
    pub fn rtmr_flags(&self) -> Vec<&'static str> {
        let mut v = Vec::new();
        if self.tdx_anchor.is_some() {
            v.push("--tdx-anchor");
        }
        if self.tdx_host_reference.is_some() {
            v.push("--tdx-host-reference");
        }
        if self.expect_gce_instance.is_some() {
            v.push("--expect-gce-instance");
        }
        v
    }

    /// Local policy base (mock, the platform's TCB minimum, and on gcp-tdx
    /// with RTMR references the TDX anchor, local RTMR0 host entries and
    /// expected GCE instance) for `manifest`. A flag that does not apply
    /// to the manifest is refused before anything is fetched (the
    /// appraisal would fail on it, never ignore it): a TCB flag of another
    /// platform ([`check_tcb_flags`]), an RTMR flag without RTMR references
    /// ([`check_rtmr_flags`]).
    pub fn policy(&self, manifest: &ReleaseManifest) -> anyhow::Result<LocalPolicy> {
        check_tcb_flags(
            manifest.platform,
            self.min_tcb.is_some(),
            self.min_tdx_tcb_eval,
        )?;
        check_rtmr_flags(manifest, &self.rtmr_flags())?;
        let tdx_anchor = self
            .tdx_anchor
            .as_deref()
            .map(str::parse::<TdxAnchor>)
            .transpose()
            .map_err(|e| anyhow::anyhow!("--tdx-anchor: {e}"))?;
        let tdx_host_references = match &self.tdx_host_reference {
            None => Vec::new(),
            Some(path) => {
                let bytes = vopenshell_client::state::read_bounded(
                    path,
                    vopenshell_client::tdx::MAX_HOST_REFERENCE_BYTES,
                )
                .map_err(|e| anyhow::anyhow!("--tdx-host-reference: {e:#}"))?;
                vopenshell_client::tdx::parse_tdx_host_references(&bytes, manifest).map_err(
                    |e| anyhow::anyhow!("--tdx-host-reference {}: {e:#}", path.display()),
                )?
            }
        };
        let expected_gce_instance = self
            .expect_gce_instance
            .as_deref()
            .map(str::parse::<GceInstance>)
            .transpose()
            .map_err(|e| anyhow::anyhow!("--expect-gce-instance: {e}"))?;
        Ok(LocalPolicy {
            allow_mock: self.allow_mock,
            min_tcb: self.min_tcb.as_deref().map(parse_tcb).transpose()?,
            min_tdx_tcb_evaluation_data_number: self.min_tdx_tcb_eval,
            tdx_anchor,
            tdx_host_references,
            expected_gce_instance,
            ..LocalPolicy::default()
        })
    }

    /// Collateral options for an appraisal with `manifest` and `policy`
    /// (from [`TrustArgs::policy`]): the minimum Intel
    /// `tcbEvaluationDataNumber` is the one the appraisal requires, so a
    /// cached TCB info or QE identity below it is downloaded again.
    pub fn collect(
        &self,
        anchors: &TrustAnchors,
        manifest: &ReleaseManifest,
        policy: &LocalPolicy,
    ) -> CollectOptions {
        let mut c = CollectOptions {
            fetch: !self.no_fetch,
            min_tdx_tcb_evaluation_data_number: min_tdx_tcb_evaluation_data_number(
                manifest, policy,
            ),
            ..CollectOptions::default()
        };
        if !anchors.amd_products.is_empty() {
            c.products = anchors.amd_products.clone();
        }
        c
    }
}

/// A note for a check without a policy expectation: it then accepts any
/// policy the owner key signed for the sandbox (the effective policy is
/// still compared with that signed policy). Every caller gets it, in either
/// mode: a caller who is the owner knows what it signed, others do not.
pub fn policy_expectation_note(_access: Option<AccessMode>, expect: &ExpectArgs) -> Option<String> {
    (!expect.has_policy_expectation()).then(|| {
        "note: no --expect-policy or --expect-policy-hash: any policy the owner key signed for \
         the sandbox is accepted; give the policy you expect to check it"
            .to_string()
    })
}

/// Reads a policy YAML expectation.
pub fn read_policy(path: &Path) -> anyhow::Result<String> {
    let bytes = vopenshell_client::state::read_bounded(
        path,
        vopenshell_protocol::deploy::MAX_POLICY_YAML_BYTES as u64,
    )?;
    String::from_utf8(bytes).map_err(|_| anyhow::anyhow!("{} is not UTF-8", path.display()))
}

/// Builds verify options from the shared arguments.
pub fn verify_options(
    endpoint: &str,
    owner_pubkey: [u8; 32],
    trust: &TrustArgs,
    expect: &ExpectArgs,
    stage: Stage,
) -> anyhow::Result<vopenshell_client::VerifyOptions> {
    expect.check_stage(stage)?;
    let endpoint = vopenshell_client::Endpoint::parse(endpoint)?;
    let manifest = vopenshell_client::state::load_manifest(&trust.manifest)?;
    let anchors = trust.anchors(manifest.platform)?;
    let mut policy = trust.policy(&manifest)?;
    expect.apply(&mut policy)?;
    let access = expect.access()?;
    let collect = trust.collect(&anchors, &manifest, &policy);
    Ok(vopenshell_client::VerifyOptions {
        endpoint,
        owner_pubkey,
        access,
        stage,
        manifest,
        policy,
        anchors,
        collect,
    })
}

fn init_tracing(verbose: u8) {
    let default = match verbose {
        0 => "warn",
        1 => "info",
        _ => "debug",
    };
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(default));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_target(false)
        .try_init();
}

/// Runs a parsed command line.
pub async fn run(cli: Cli) -> anyhow::Result<ExitCode> {
    let ctx = Ctx {
        json: cli.json,
        state_dir: cli.state_dir,
        style: if cli.json {
            Style::plain()
        } else {
            Style::for_stdout()
        },
    };
    match cli.command {
        Command::Keygen(a) => commands::keygen::run(a, &ctx).await,
        Command::Verify(a) => commands::verify::run(a, &ctx).await,
        Command::Deploy(a) => commands::deploy::run(a, &ctx).await,
        Command::Call(a) => commands::call::run(a, &ctx).await,
        Command::Session(a) => commands::session::run_session(a, &ctx).await,
        Command::Term(a) => commands::session::run_term(a, &ctx).await,
        Command::Proxy(a) => commands::proxy::run(a, &ctx).await,
        Command::Collect(a) => commands::collect::run(a, &ctx).await,
        Command::InspectEvidence(a) => commands::inspect::run(a, &ctx).await,
    }
}

/// Exit code for a command-line parse result that is not a [`Cli`]: 0 for
/// `--help` and `--version` (clap prints them through the error path), else
/// [`EXIT_ERROR`]. clap's own code for usage errors would be 2, which is
/// NOT_READY here.
pub fn parse_error_exit_code(e: &clap::Error) -> u8 {
    if e.use_stderr() { EXIT_ERROR } else { 0 }
}

/// Parses `args` (the first one is the program name). On a usage error or
/// `--help`/`--version`, prints clap's message and returns the exit code to
/// use instead.
pub fn parse_args<I, T>(args: I) -> Result<Cli, u8>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    Cli::try_parse_from(args).map_err(|e| {
        let _ = e.print();
        parse_error_exit_code(&e)
    })
}

/// Parses arguments, runs the command, and maps the result to an exit code.
pub fn main_entry() -> ExitCode {
    let cli = match parse_args(std::env::args_os()) {
        Ok(c) => c,
        Err(code) => return ExitCode::from(code),
    };
    init_tracing(cli.verbose);
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(EXIT_ERROR);
        }
    };
    match runtime.block_on(run(cli)) {
        Ok(code) => code,
        Err(e) => {
            // Errors can quote the endpoint or the evidence.
            eprintln!("error: {}", output::clean(&format!("{e:#}")));
            ExitCode::from(EXIT_ERROR)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory as _;

    #[test]
    fn cli_definition_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn parses_task_command_lines() {
        let c = Cli::try_parse_from([
            "vopenshell",
            "verify",
            "--endpoint",
            "https://1.2.3.4",
            "--owner-pub",
            "AAAA",
            "--manifest",
            "release.json",
            "--access",
            "restricted",
            "--expect-policy",
            "policy.yaml",
            "--expect-policy-hash",
            "sha256:ab",
            "--expect-deploy",
            "00",
            "--expect-image",
            "sha256:00",
            "--expect-callers",
            "",
            "--stage",
            "deployed",
            "--allow-mock",
            "--json",
        ])
        .unwrap();
        assert!(c.json);
        match c.command {
            Command::Verify(a) => {
                assert_eq!(a.expect.access.as_deref(), Some("restricted"));
                assert_eq!(a.expect.expect_policy, Some(PathBuf::from("policy.yaml")));
                assert_eq!(a.expect.expect_policy_hash.as_deref(), Some("sha256:ab"));
                assert_eq!(a.expect.expect_deploy.as_deref(), Some("00"));
                assert_eq!(a.expect.expect_image.as_deref(), Some("sha256:00"));
                assert_eq!(a.expect.expect_callers.as_deref(), Some(""));
                assert_eq!(a.stage, "deployed");
            }
            _ => panic!("expected verify"),
        }
        // One policy expectation, and only the flags and stages above.
        // Unknown flags and stages are usage errors.
        let verify = |extra: &[&str]| {
            let mut v = vec![
                "vopenshell",
                "verify",
                "--endpoint",
                "h",
                "--owner-pub",
                "AAAA",
                "--manifest",
                "m.json",
            ];
            v.extend_from_slice(extra);
            Cli::try_parse_from(v)
        };
        for unknown in [
            &["--expect-policy", "a.yaml", "--expect-policy", "b.yaml"][..],
            &["--expect-sandboxes", "demo"],
            &["--require-final"],
            &["--stage", "sealed"],
        ] {
            assert!(verify(unknown).is_err(), "{unknown:?}");
        }
        let c = Cli::try_parse_from([
            "vopenshell",
            "deploy",
            "--endpoint",
            "h:443",
            "--owner-key",
            "owner.key",
            "--manifest",
            "release.json",
            "--deploy",
            "deploy.toml",
            "--secrets",
            "secrets.toml",
            "--expect-image",
            "sha256:00",
        ])
        .unwrap();
        assert!(matches!(c.command, Command::Deploy(_)));
        let deploy = |extra: &[&str]| {
            let mut v = vec!["vopenshell", "deploy", "--endpoint", "h", "--manifest", "m"];
            v.extend_from_slice(extra);
            Cli::try_parse_from(v)
        };
        assert!(deploy(&[]).is_err(), "a deploy file is required");
        // The deploy file is the whole deployment: no other request kind,
        // no image override.
        for unknown in [
            &["--finalize"][..],
            &["--deploy", "deploy.toml", "--finalize"],
            &["--deploy", "deploy.toml", "--image", "agent=agent.tar"],
        ] {
            assert!(deploy(unknown).is_err(), "{unknown:?}");
        }
        let c = Cli::try_parse_from([
            "vopenshell",
            "call",
            "--endpoint",
            "h",
            "--owner-pub",
            "AAAA",
            "--manifest",
            "m.json",
            "--owner-key",
            "owner.key",
            "POST",
            "/agent/demo/run",
            "--data",
            "{}",
        ])
        .unwrap();
        match c.command {
            Command::Call(a) => {
                assert_eq!(a.method, "POST");
                assert_eq!(a.path, "/agent/demo/run");
                assert_eq!(a.data.as_deref(), Some("{}"));
                // No --timeout: the client's default.
                assert_eq!(a.timeout, None);
                assert_eq!(
                    a.timeout.unwrap_or_default().duration(),
                    std::time::Duration::from_secs(300)
                );
            }
            _ => panic!("expected call"),
        }
        // --timeout SECS: 1 to 3600 (the endpoint's limit for one call).
        let call_with = |t: &str| {
            Cli::try_parse_from([
                "vopenshell",
                "call",
                "--endpoint",
                "h",
                "--manifest",
                "m.json",
                "--owner-key",
                "owner.key",
                "--timeout",
                t,
                "GET",
                "/agent/demo/",
            ])
        };
        for (t, secs) in [("1", 1), ("120", 120), ("300", 300), ("3600", 3600)] {
            match call_with(t).unwrap().command {
                Command::Call(a) => assert_eq!(
                    a.timeout.map(|t| t.duration()),
                    Some(std::time::Duration::from_secs(secs))
                ),
                _ => panic!("expected call"),
            }
        }
        for bad in ["0", "3601", "86400", "2.5", "1m", ""] {
            let e = call_with(bad).map(|_| ()).unwrap_err();
            assert_eq!(
                e.kind(),
                clap::error::ErrorKind::ValueValidation,
                "{bad:?}: {e}"
            );
        }
        assert!(call_with("-5").is_err());
        assert!(
            call_with("3601")
                .map(|_| ())
                .unwrap_err()
                .to_string()
                .contains("at most 3600 seconds")
        );
        // A named route.
        assert!(
            Cli::try_parse_from([
                "vopenshell",
                "call",
                "--endpoint",
                "h",
                "--manifest",
                "m.json",
                "--owner-key",
                "owner.key",
                "GET",
                "/agent/demo--api/x",
            ])
            .is_ok()
        );
        // Sessions and terminals take a target and the call's keys.
        let session = |cmd: &str, extra: &[&str]| {
            let mut v = vec![
                "vopenshell",
                cmd,
                "--endpoint",
                "h",
                "--manifest",
                "m.json",
                "--owner-key",
                "owner.key",
                "/agent/demo--term/ws",
            ];
            v.extend_from_slice(extra);
            Cli::try_parse_from(v)
        };
        match session("session", &["--binary"]).unwrap().command {
            Command::Session(a) => {
                assert!(a.binary);
                assert_eq!(a.session.target, "/agent/demo--term/ws");
            }
            _ => panic!("expected session"),
        }
        match session("session", &[]).unwrap().command {
            Command::Session(a) => assert!(!a.binary),
            _ => panic!("expected session"),
        }
        match session("term", &[]).unwrap().command {
            Command::Term(a) => assert_eq!(a.target, "/agent/demo--term/ws"),
            _ => panic!("expected term"),
        }
        assert!(session("term", &["--binary"]).is_err());
        assert!(
            Cli::try_parse_from([
                "vopenshell",
                "session",
                "--endpoint",
                "h",
                "--manifest",
                "m"
            ])
            .is_err(),
            "a target is required"
        );
        // A caller key needs the owner's public key and excludes the owner key.
        let caller = [
            "vopenshell",
            "call",
            "--endpoint",
            "h",
            "--manifest",
            "m.json",
            "--caller-key",
            "caller.key",
        ];
        assert!(
            Cli::try_parse_from(caller.iter().copied().chain([
                "--owner-pub",
                "AAAA",
                "GET",
                "/agent/demo/"
            ]))
            .is_ok()
        );
        assert!(
            Cli::try_parse_from(caller.iter().copied().chain(["GET", "/agent/demo/"])).is_err()
        );
        assert!(
            Cli::try_parse_from(caller.iter().copied().chain([
                "--owner-pub",
                "AAAA",
                "--owner-key",
                "owner.key",
                "GET",
                "/agent/demo/"
            ]))
            .is_err()
        );
        assert!(Cli::try_parse_from(["vopenshell", "keygen", "--out", "owner.key"]).is_ok());
        assert!(Cli::try_parse_from(["vopenshell", "collect", "--evidence", "e.json"]).is_ok());
        // collect takes the appraisal's manifest and TDX minimum, both
        // optional.
        match Cli::try_parse_from([
            "vopenshell",
            "collect",
            "--endpoint",
            "h",
            "--manifest",
            "release.json",
            "--min-tdx-tcb-eval",
            "21",
        ])
        .unwrap()
        .command
        {
            Command::Collect(a) => {
                assert_eq!(a.manifest, Some(PathBuf::from("release.json")));
                assert_eq!(a.min_tdx_tcb_eval, Some(21));
            }
            _ => panic!("expected collect"),
        }
        for bad in ["-1", "x", "4294967296", ""] {
            assert!(
                Cli::try_parse_from([
                    "vopenshell",
                    "collect",
                    "--evidence",
                    "e.json",
                    "--min-tdx-tcb-eval",
                    bad,
                ])
                .is_err(),
                "{bad:?}"
            );
        }
        assert!(Cli::try_parse_from(["vopenshell", "inspect-evidence", "e.json"]).is_ok());
        assert!(
            Cli::try_parse_from(["vopenshell", "verify", "--endpoint", "h", "--manifest", "m"])
                .is_err(),
            "owner key is required"
        );
        // The scenario flag is gone.
        assert!(
            Cli::try_parse_from([
                "vopenshell",
                "verify",
                "--endpoint",
                "h",
                "--owner-pub",
                "AAAA",
                "--manifest",
                "m",
                "--scenario",
                "s1",
            ])
            .is_err()
        );
    }

    #[test]
    fn every_mode_without_policy_expectation_gets_a_note() {
        let none = ExpectArgs::default();
        let public = Some(AccessMode::Public);
        for access in [public, Some(AccessMode::Restricted), None] {
            let note = policy_expectation_note(access, &none).unwrap();
            assert!(note.starts_with("note: no --expect-policy"), "{note}");
            assert!(note.contains("any policy the owner key signed for the sandbox is accepted"));
        }
        let with_yaml = ExpectArgs {
            expect_policy: Some("policy.yaml".into()),
            ..none.clone()
        };
        let with_hash = ExpectArgs {
            expect_policy_hash: Some("sha256:ab".into()),
            ..none.clone()
        };
        for expect in [&with_yaml, &with_hash] {
            for access in [public, Some(AccessMode::Restricted), None] {
                assert!(policy_expectation_note(access, expect).is_none());
            }
        }
        // Another expectation does not stand for the policy.
        let with_deploy = ExpectArgs {
            expect_deploy: Some("00".into()),
            ..none.clone()
        };
        assert!(policy_expectation_note(public, &with_deploy).is_some());
    }

    fn tmpdir() -> PathBuf {
        let mut r = [0u8; 8];
        vopenshell_client::evidence::os_random(&mut r).unwrap();
        let d = std::env::temp_dir().join(format!("vos-cli-expect-{}", hex::encode(r)));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn expectations_map_to_the_local_policy() {
        let d = tmpdir();
        let a = d.join("a.yaml");
        std::fs::write(&a, "version: 1\n").unwrap();
        let key = vopenshell_client::keys::generate(&d.join("c.key")).unwrap();
        let key_b64 = vopenshell_client::keys::public_key_b64(&key);
        let pub_file = d.join("c.key.pub");
        let digest = "ab".repeat(32);
        let args = ExpectArgs {
            access: Some("restricted".into()),
            expect_policy: Some(a.clone()),
            expect_policy_hash: Some("sha256:cd".into()),
            expect_deploy: Some(format!("sha256:{digest}")),
            expect_image: Some(format!("sha256:{}", "cd".repeat(32))),
            expect_callers: Some(format!("{key_b64},")),
            expect_per_caller: false,
        };
        assert!(!args.is_empty());
        assert_eq!(args.access().unwrap(), Some(AccessMode::Restricted));
        let mut p = LocalPolicy::default();
        args.apply(&mut p).unwrap();
        assert_eq!(p.expected_policy.as_deref(), Some("version: 1\n"));
        assert_eq!(p.expected_policy_hash.as_deref(), Some("sha256:cd"));
        assert_eq!(p.expected_deploy.unwrap().to_hex(), digest);
        assert_eq!(p.expected_image.unwrap().to_hex(), "cd".repeat(32));
        assert_eq!(p.expected_callers.as_ref().unwrap().len(), 1);
        // The digest without its prefix; a key file works as well as
        // base64; an empty list expects none.
        let mut p = LocalPolicy::default();
        ExpectArgs {
            expect_deploy: Some(digest.clone()),
            expect_callers: Some(pub_file.display().to_string()),
            ..ExpectArgs::default()
        }
        .apply(&mut p)
        .unwrap();
        assert_eq!(p.expected_deploy.unwrap().to_hex(), digest);
        assert_eq!(p.expected_callers.unwrap().len(), 1);
        let mut p = LocalPolicy::default();
        ExpectArgs {
            expect_callers: Some(String::new()),
            ..ExpectArgs::default()
        }
        .apply(&mut p)
        .unwrap();
        assert_eq!(p.expected_callers, Some(BTreeSet::new()));
        assert!(ExpectArgs::default().is_empty());

        // Malformed expectations are refused.
        let bad = |args: ExpectArgs| args.apply(&mut LocalPolicy::default()).is_err();
        let base = ExpectArgs::default();
        assert!(bad(ExpectArgs {
            expect_policy_hash: Some(" ".into()),
            ..base.clone()
        }));
        assert!(bad(ExpectArgs {
            expect_policy: Some("/nonexistent/p.yaml".into()),
            ..base.clone()
        }));
        for d in [
            "zz".to_string(),
            "1=00".to_string(),
            format!("1={digest}"),
            "ab".repeat(31),
        ] {
            assert!(
                bad(ExpectArgs {
                    expect_deploy: Some(d.clone()),
                    ..base.clone()
                }),
                "{d}"
            );
        }
        // An image ID needs its `sha256:` prefix and 64 lowercase hex.
        for i in [
            "cd".repeat(32),
            format!("sha256:{}", "CD".repeat(32)),
            format!("sha256:{}", "cd".repeat(31)),
            "sha512:00".to_string(),
        ] {
            assert!(
                bad(ExpectArgs {
                    expect_image: Some(i.clone()),
                    ..base.clone()
                }),
                "{i}"
            );
        }
        assert!(bad(ExpectArgs {
            expect_callers: Some("AAAA".into()),
            ..base.clone()
        }));
        assert!(bad(ExpectArgs {
            expect_callers: Some(format!("{key_b64},{key_b64}")),
            ..base.clone()
        }));
        assert!(
            ExpectArgs {
                access: Some("s1".into()),
                ..base
            }
            .access()
            .is_err()
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Usage errors exit 3 (2 is NOT_READY); `--help` and `--version`
    /// exit 0.
    #[test]
    fn usage_errors_exit_3() {
        let code = |args: &[&str]| {
            Cli::try_parse_from(args)
                .map(|_| 0)
                .unwrap_or_else(|e| parse_error_exit_code(&e))
        };
        assert_eq!(
            code(&["vopenshell", "verify", "--endpoint", "h"]),
            EXIT_ERROR
        );
        assert_eq!(code(&["vopenshell", "no-such-command"]), EXIT_ERROR);
        assert_eq!(code(&["vopenshell", "keygen", "--bogus"]), EXIT_ERROR);
        assert_eq!(code(&["vopenshell"]), EXIT_ERROR);
        assert_eq!(code(&["vopenshell", "--help"]), 0);
        assert_eq!(code(&["vopenshell", "verify", "--help"]), 0);
        assert_eq!(code(&["vopenshell", "--version"]), 0);
        assert_eq!(code(&["vopenshell", "keygen", "--out", "k"]), 0);
    }

    /// Trust arguments with the TCB flags given and nothing else.
    fn tcb_trust(min_tcb: Option<&str>, eval: Option<u32>) -> TrustArgs {
        TrustArgs {
            manifest: PathBuf::from("release.json"),
            min_tcb: min_tcb.map(String::from),
            min_tdx_tcb_eval: eval,
            allow_mock: false,
            mock_signers: vec![],
            no_fetch: false,
            tdx_anchor: None,
            tdx_host_reference: None,
            expect_gce_instance: None,
        }
    }

    /// A release manifest of `platform`; gcp-tdx with the minimum Intel
    /// TCB evaluation data number `min`, and with RTMR references if
    /// `rtmr`.
    fn test_manifest(platform: Platform, min: Option<u32>, rtmr: bool) -> ReleaseManifest {
        let d = |l: &str| vopenshell_protocol::sha384(l.as_bytes());
        ReleaseManifest {
            version: 1,
            platform,
            release_id: String::new(),
            image_name: String::new(),
            openshell_commit: String::new(),
            golden_pcrs: Default::default(),
            recorded_pcrs: Default::default(),
            artifacts: Default::default(),
            tcb_floor: None,
            tdx: min.map(|n| vopenshell_protocol::TdxReference {
                mrtd: vopenshell_protocol::Digest48([0; 48]),
                min_tcb_evaluation_data_number: n,
                firmware_sha384: rtmr.then(|| d("fw")),
                rtmr1: rtmr.then(|| d("rtmr1")),
                rtmr2: rtmr.then(|| d("rtmr2")),
                rtmr0: rtmr.then(|| vopenshell_protocol::Rtmr0Reference {
                    cfv: d("cfv"),
                    secure_boot: [0, 1, 2, 3, 4].map(|i| d(&format!("sb{i}"))),
                    db_authority: d("auth"),
                    hosts: vec![vopenshell_protocol::TdxHostReference {
                        label: "c3-standard-4".into(),
                        td_hob: d("hob"),
                        acpi: vec![[d("a0"), d("a1"), d("a2")]],
                        boot_variables: vec![d("boot")],
                        td_attributes: 0x1000_0000.into(),
                        xfam: 0x6_02e7.into(),
                    }],
                }),
            }),
        }
    }

    /// A TCB flag of another platform is refused, naming the flag, before
    /// anything is fetched; each maps to the local policy.
    #[test]
    fn tcb_flags_follow_the_manifest_platform() {
        let trust = tcb_trust;
        let m = |p: Platform| test_manifest(p, (p == Platform::GcpTdx).then_some(0), false);
        let e = trust(Some("3.0.8.115"), None)
            .policy(&m(Platform::GcpTdx))
            .unwrap_err()
            .to_string();
        assert!(
            e.starts_with("--min-tcb is an AMD SEV-SNP TCB floor") && e.contains("gcp-tdx"),
            "{e}"
        );
        for p in [Platform::GcpSnp, Platform::Mock] {
            let e = trust(None, Some(20)).policy(&m(p)).unwrap_err().to_string();
            assert!(
                e.starts_with("--min-tdx-tcb-eval applies to gcp-tdx manifests only")
                    && e.contains(&p.to_string()),
                "{e}"
            );
        }
        let p = trust(None, Some(20)).policy(&m(Platform::GcpTdx)).unwrap();
        assert_eq!(p.min_tdx_tcb_evaluation_data_number, Some(20));
        assert_eq!(p.min_tcb, None);
        let p = trust(Some("3.0.8.115"), None)
            .policy(&m(Platform::GcpSnp))
            .unwrap();
        assert_eq!(p.min_tcb.unwrap().microcode, 115);
        assert_eq!(p.min_tdx_tcb_evaluation_data_number, None);
        for p in [Platform::GcpSnp, Platform::GcpTdx, Platform::Mock] {
            let none = trust(None, None).policy(&m(p)).unwrap();
            assert!(none.min_tcb.is_none() && none.min_tdx_tcb_evaluation_data_number.is_none());
        }
        // The flag parses as a u32.
        let parse = |v: &str| {
            Cli::try_parse_from([
                "vopenshell",
                "verify",
                "--endpoint",
                "h",
                "--owner-pub",
                "AAAA",
                "--manifest",
                "m.json",
                "--min-tdx-tcb-eval",
                v,
            ])
        };
        match parse("20").unwrap().command {
            Command::Verify(a) => assert_eq!(a.trust.min_tdx_tcb_eval, Some(20)),
            _ => panic!("expected verify"),
        }
        for bad in ["-1", "x", "4294967296", ""] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }

    /// The collect options carry the minimum Intel tcbEvaluationDataNumber
    /// the appraisal requires (the larger of the manifest's and
    /// `--min-tdx-tcb-eval`), so a cached TCB info or QE identity below it
    /// is downloaded again; `--no-fetch` still disables downloads.
    #[test]
    fn collect_options_carry_the_tdx_minimum() {
        let trust = |eval: Option<u32>, no_fetch: bool| TrustArgs {
            no_fetch,
            ..tcb_trust(None, eval)
        };
        let manifest = |platform: Platform, min: Option<u32>| test_manifest(platform, min, false);
        for (manifest_min, flag, no_fetch, want) in [
            (20, None, false, 20),
            (20, Some(22), false, 22),
            (21, Some(20), true, 21),
        ] {
            let t = trust(flag, no_fetch);
            let m = manifest(Platform::GcpTdx, Some(manifest_min));
            let anchors = t.anchors(m.platform).unwrap();
            let c = t.collect(&anchors, &m, &t.policy(&m).unwrap());
            assert_eq!(c.min_tdx_tcb_evaluation_data_number, want);
            assert_eq!(c.fetch, !no_fetch);
        }
        for p in [Platform::GcpSnp, Platform::Mock] {
            let t = trust(None, false);
            let m = manifest(p, None);
            let c = t.collect(&t.anchors(p).unwrap(), &m, &t.policy(&m).unwrap());
            assert_eq!(c.min_tdx_tcb_evaluation_data_number, 0);
        }
    }

    /// `--tdx-anchor`, `--tdx-host-reference` and `--expect-gce-instance`
    /// apply to gcp-tdx manifests with RTMR references only: with any other
    /// manifest each is refused, naming the flags and why, before anything
    /// is fetched. With one, each maps to the local policy, and a bad value
    /// is refused naming its flag.
    #[test]
    fn rtmr_flags_need_rtmr_references() {
        let d = tmpdir();
        let hosts = d.join("hosts.json");
        let entry = |label: &str| {
            serde_json::json!({
                "label": label,
                "td_hob": "11".repeat(48),
                "acpi": [["22".repeat(48), "33".repeat(48), "44".repeat(48)]],
                "boot_variables": ["55".repeat(48)],
                "td_attributes": "0000000010000000",
                "xfam": "00000000000602e7",
            })
        };
        std::fs::write(&hosts, serde_json::to_vec(&[entry("c3-local")]).unwrap()).unwrap();
        let all = TrustArgs {
            tdx_anchor: Some("td".into()),
            tdx_host_reference: Some(hosts.clone()),
            expect_gce_instance: Some("472298266701/us-central1-a/5112158352635638038".into()),
            ..tcb_trust(None, None)
        };
        let rtmr = test_manifest(Platform::GcpTdx, Some(0), true);
        let p = all.policy(&rtmr).unwrap();
        assert_eq!(p.tdx_anchor, Some(TdxAnchor::Td));
        assert_eq!(p.tdx_host_references.len(), 1);
        assert_eq!(p.tdx_host_references[0].label, "c3-local");
        assert_eq!(
            p.expected_gce_instance
                .as_ref()
                .map(ToString::to_string)
                .as_deref(),
            Some("472298266701/us-central1-a/5112158352635638038")
        );
        let default = tcb_trust(None, None).policy(&rtmr).unwrap();
        assert!(
            default.tdx_anchor.is_none()
                && default.tdx_host_references.is_empty()
                && default.expected_gce_instance.is_none()
        );
        let p = TrustArgs {
            tdx_anchor: Some("td+vtpm".into()),
            ..tcb_trust(None, None)
        }
        .policy(&rtmr)
        .unwrap();
        assert_eq!(p.tdx_anchor, Some(TdxAnchor::TdAndVtpm));

        // Without RTMR references: refused, each flag named.
        let legacy = test_manifest(Platform::GcpTdx, Some(0), false);
        let e = all.policy(&legacy).unwrap_err().to_string();
        assert_eq!(
            e,
            "--tdx-anchor, --tdx-host-reference, --expect-gce-instance apply to gcp-tdx manifests \
             with RTMR references only; this manifest has none (a release before RTMR appraisal: \
             its RTMRs are reported, not appraised)"
        );
        for p in [Platform::GcpSnp, Platform::Mock] {
            for (flag, args) in [
                (
                    "--tdx-anchor",
                    TrustArgs {
                        tdx_anchor: Some("td+vtpm".into()),
                        ..tcb_trust(None, None)
                    },
                ),
                (
                    "--tdx-host-reference",
                    TrustArgs {
                        tdx_host_reference: Some(hosts.clone()),
                        ..tcb_trust(None, None)
                    },
                ),
                (
                    "--expect-gce-instance",
                    TrustArgs {
                        expect_gce_instance: Some("1/z/2".into()),
                        ..tcb_trust(None, None)
                    },
                ),
            ] {
                let e = args
                    .policy(&test_manifest(p, None, false))
                    .unwrap_err()
                    .to_string();
                assert_eq!(
                    e,
                    format!(
                        "{flag} applies to gcp-tdx manifests with RTMR references only, not to \
                         the manifest's platform {p}"
                    )
                );
            }
        }

        // Bad values, each naming its flag.
        let bad = |args: TrustArgs, want: &str| {
            let e = format!("{:#}", args.policy(&rtmr).unwrap_err());
            assert!(e.contains(want), "{want}: {e}");
        };
        for (instance, why) in [
            ("0/us-central1-a/1", "the project number is zero"),
            ("1/US-central1/1", "zone"),
            ("1/us-central1-a", "PROJECT_NUMBER/ZONE/INSTANCE_ID"),
        ] {
            bad(
                TrustArgs {
                    expect_gce_instance: Some(instance.into()),
                    ..tcb_trust(None, None)
                },
                why,
            );
            bad(
                TrustArgs {
                    expect_gce_instance: Some(instance.into()),
                    ..tcb_trust(None, None)
                },
                "--expect-gce-instance: ",
            );
        }
        let with_hosts = |body: &[u8]| {
            std::fs::write(&hosts, body).unwrap();
            TrustArgs {
                tdx_host_reference: Some(hosts.clone()),
                ..tcb_trust(None, None)
            }
        };
        // A label of the manifest's, no entry, another shape, a missing
        // file.
        bad(
            with_hosts(&serde_json::to_vec(&[entry("c3-standard-4")]).unwrap()),
            "listed twice",
        );
        bad(with_hosts(b"[]"), "the array names no host entry");
        bad(
            with_hosts(&serde_json::to_vec(&entry("c3-local")).unwrap()),
            "not a JSON array of TDX host entries",
        );
        let mut observed = entry("c3-local");
        observed["observed"] = serde_json::json!(["run"]);
        bad(
            with_hosts(&serde_json::to_vec(&[observed]).unwrap()),
            "`observed` member dropped",
        );
        bad(
            TrustArgs {
                tdx_host_reference: Some(d.join("missing.json")),
                ..tcb_trust(None, None)
            },
            "--tdx-host-reference: cannot read",
        );
        // The size bound: a file of exactly MAX_HOST_REFERENCE_BYTES is
        // read; one byte more is refused before it is parsed.
        let max = usize::try_from(vopenshell_client::tdx::MAX_HOST_REFERENCE_BYTES).unwrap();
        assert_eq!(max, 1024 * 1024);
        let mut body = serde_json::to_vec(&[entry("c3-local")]).unwrap();
        body.resize(max, b' ');
        let p = with_hosts(&body).policy(&rtmr).unwrap();
        assert_eq!(p.tdx_host_references.len(), 1);
        body.push(b' ');
        assert_eq!(
            format!("{:#}", with_hosts(&body).policy(&rtmr).unwrap_err()),
            format!(
                "--tdx-host-reference: {} is larger than 1048576 bytes",
                hosts.display()
            )
        );
        // clap takes only the two anchor names.
        let parse = |v: &str| {
            Cli::try_parse_from([
                "vopenshell",
                "verify",
                "--endpoint",
                "h",
                "--owner-pub",
                "AAAA",
                "--manifest",
                "m.json",
                "--tdx-anchor",
                v,
            ])
        };
        assert!(parse("td").is_ok() && parse("td+vtpm").is_ok());
        for v in ["vtpm", "TD", "td+tpm", ""] {
            assert!(parse(v).is_err(), "{v:?}");
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn tcb_and_stage_parsing() {
        assert_eq!(
            parse_tcb("3.0.8.115").unwrap(),
            TcbVersion {
                bootloader: 3,
                tee: 0,
                snp: 8,
                microcode: 115
            }
        );
        assert!(parse_tcb("3.0.8").is_err());
        assert!(parse_tcb("3.0.8.300").is_err());
        assert_eq!(parse_stage("pre-deploy").unwrap(), Stage::PreDeploy);
        assert_eq!(parse_stage("deployed").unwrap(), Stage::Deployed);
        for bad in ["predeploy", "sealed", "final", "closed"] {
            assert!(parse_stage(bad).is_err(), "{bad}");
        }
        assert_eq!(exit_for(Verdict::NotReady), ExitCode::from(2));
    }

    /// Regression: stage pre-deploy took expectations about a deployment
    /// and the appraisal ignored them (PASS). They are refused with the
    /// flag named; `--access` and an empty caller set still apply, and
    /// stage deployed takes every expectation.
    #[test]
    fn predeploy_refuses_deployment_expectations() {
        let key = format!("{}=", "A".repeat(43));
        let base = ExpectArgs::default();
        assert!(base.is_empty());
        let refused: Vec<(&str, ExpectArgs)> = vec![
            (
                "--expect-policy",
                ExpectArgs {
                    expect_policy: Some("policy.yaml".into()),
                    ..base.clone()
                },
            ),
            (
                "--expect-policy-hash",
                ExpectArgs {
                    expect_policy_hash: Some("ab".into()),
                    ..base.clone()
                },
            ),
            (
                "--expect-deploy",
                ExpectArgs {
                    expect_deploy: Some("ab".repeat(32)),
                    ..base.clone()
                },
            ),
            (
                "--expect-image",
                ExpectArgs {
                    expect_image: Some(format!("sha256:{}", "ab".repeat(32))),
                    ..base.clone()
                },
            ),
            (
                "--expect-callers",
                ExpectArgs {
                    expect_callers: Some(key.clone()),
                    ..base.clone()
                },
            ),
        ];
        for (flag, args) in &refused {
            assert!(!args.is_empty(), "{flag}");
            let e = args.check_stage(Stage::PreDeploy).unwrap_err().to_string();
            assert!(
                e.starts_with(flag) && e.contains("cannot hold at stage pre-deploy"),
                "{flag}: {e}"
            );
            args.check_stage(Stage::Deployed).unwrap();
        }
        // Several are named together.
        let e = ExpectArgs {
            expect_deploy: Some("ab".repeat(32)),
            expect_image: Some(format!("sha256:{}", "ab".repeat(32))),
            ..base.clone()
        }
        .check_stage(Stage::PreDeploy)
        .unwrap_err()
        .to_string();
        assert!(
            e.contains("--expect-deploy") && e.contains("--expect-image"),
            "{e}"
        );
        // Plain, --access and an empty caller set hold before deploy.
        for args in [
            base.clone(),
            ExpectArgs {
                access: Some("restricted".into()),
                expect_callers: Some(" , ".into()),
                ..base.clone()
            },
        ] {
            args.check_stage(Stage::PreDeploy).unwrap();
        }
    }
}
