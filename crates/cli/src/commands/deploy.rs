// SPDX-License-Identifier: Apache-2.0

//! `vopenshell deploy`: the boot's one deployment.

use std::path::PathBuf;
use std::process::ExitCode;

use vopenshell_client::deploy::{DeployOutcome, run_deploy};
use vopenshell_client::verify::stage_name;
use vopenshell_protocol::{ImageSource, Verdict};
use vopenshell_verifier::Stage;

use crate::config::{DeployConfig, SecretsFile};
use crate::output::{clean, print_json, render_session, render_tree, session_json};
use crate::{Ctx, ExpectArgs, TrustArgs, exit_for, verify_options};

/// Arguments.
#[derive(Debug, Clone, clap::Args)]
pub struct DeployArgs {
    /// Endpoint: `https://HOST[:PORT]` or `HOST[:PORT]` (default port 443).
    #[arg(long, value_name = "URL")]
    pub endpoint: String,
    /// Owner private key (default `<state dir>/owner.key`). Its public key
    /// is the expected OWNER_KEY.
    #[arg(long, value_name = "FILE")]
    pub owner_key: Option<PathBuf>,
    /// Trust inputs.
    #[command(flatten)]
    pub trust: TrustArgs,
    /// What to deploy (deploy.toml, format 5).
    #[arg(long = "deploy", value_name = "FILE")]
    pub deploy_file: PathBuf,
    /// Provider credentials (secrets.toml).
    #[arg(long, value_name = "FILE")]
    pub secrets: Option<PathBuf>,
    /// Expectations about the boot after the deployment.
    #[command(flatten)]
    pub expect: ExpectArgs,
}

/// Verifies at stage pre-deploy, builds and signs the request bound to the
/// verified boot ID, uploads on the attested channel, waits for CLOSED,
/// then re-verifies at stage deployed and prints the tree.
pub async fn run(args: DeployArgs, ctx: &Ctx) -> anyhow::Result<ExitCode> {
    let state = ctx.state()?;
    let key_path = args
        .owner_key
        .clone()
        .unwrap_or_else(|| state.owner_key_path());
    let key = vopenshell_client::keys::load_signing_key(&key_path)?;
    let config = DeployConfig::load(&args.deploy_file)?;
    let secrets = match &args.secrets {
        Some(p) => {
            let (s, warning) = SecretsFile::load(p)?;
            if let Some(w) = warning {
                eprintln!("warning: {w}");
            }
            Some(s)
        }
        None => None,
    };
    let plan = config.to_plan(secrets.as_ref(), &key.verifying_key().to_bytes())?;
    drop(secrets);
    if let Some(want) = args.expect.access()? {
        anyhow::ensure!(
            want == plan.access,
            "--access {want} differs from the deploy file's access {}",
            plan.access
        );
    }
    let opts = verify_options(
        &args.endpoint,
        key.verifying_key().to_bytes(),
        &args.trust,
        &args.expect,
        Stage::Deployed,
    )?;
    // Progress lines quote the endpoint's answers: escape them.
    let mut progress = |msg: &str| eprintln!("deploy: {}", clean(msg));
    let outcome = run_deploy(&plan, &key, &opts, &state, &mut progress).await?;
    print_outcome(outcome, ctx)
}

/// Prints a deploy outcome; exit code from the verdict.
fn print_outcome(outcome: DeployOutcome, ctx: &Ctx) -> anyhow::Result<ExitCode> {
    match outcome {
        DeployOutcome::NotDeployed { session, reason } => {
            let stage = stage_name(session.stage);
            if ctx.json {
                print_json(&serde_json::json!({
                    "deployed": false,
                    "reason": reason,
                    "before": session_json(&session),
                }))?;
            } else {
                print!("{}", render_tree(&session.tree, Some(stage), &ctx.style));
                print!("{}", render_session(&session, &ctx.style));
                eprintln!("deploy: nothing was uploaded: {}", clean(&reason));
            }
            Ok(match session.tree.verdict {
                Verdict::Pass => ExitCode::from(1),
                v => exit_for(v),
            })
        }
        DeployOutcome::Completed(done) => {
            let req = &done.signed.request;
            let request_sha256 = req.digest()?;
            let image = match &req.image {
                ImageSource::Upload {
                    tar_sha256,
                    tar_size,
                } => format!("uploaded tar sha256 {tar_sha256}, {tar_size} bytes"),
            };
            if ctx.json {
                print_json(&serde_json::json!({
                    "deployed": true,
                    "sandbox": req.sandbox.name,
                    "image": req.image,
                    "request_sha256": request_sha256,
                    "boot_id": req.boot_id,
                    "response": done.response,
                    "upload_error": done.upload_error,
                    "status": done.status,
                    "record": done.record_path,
                    "before_stage": stage_name(Stage::PreDeploy),
                    "before_verdict": done.pre_tree.verdict,
                    "final": session_json(&done.final_session),
                }))?;
            } else {
                print!(
                    "{}",
                    render_tree(
                        &done.final_session.tree,
                        Some(stage_name(Stage::Deployed)),
                        &ctx.style
                    )
                );
                print!("{}", render_session(&done.final_session, &ctx.style));
                println!("Sandbox:    {}", clean(&req.sandbox.name));
                println!("Image:      {}", clean(&image));
                println!("Request:    sha256 {request_sha256}");
                if let Some(p) = &done.record_path {
                    println!("Record:     {}", p.display());
                }
                if let Some(e) = &done.upload_error {
                    println!("Upload:     {}", clean(e));
                }
            }
            Ok(exit_for(done.final_session.tree.verdict))
        }
    }
}
