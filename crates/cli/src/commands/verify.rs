// SPDX-License-Identifier: Apache-2.0

//! `vopenshell verify`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use crate::output::{print_json, render_session, render_tree, session_json};
use crate::{Ctx, ExpectArgs, TrustArgs, exit_for, parse_stage, verify_options};

/// Arguments.
#[derive(Debug, Clone, clap::Args)]
pub struct VerifyCmd {
    /// Endpoint: `https://HOST[:PORT]` or `HOST[:PORT]` (default port 443).
    #[arg(long, value_name = "URL")]
    pub endpoint: String,
    /// Expected owner public key (R-OWN): base64 of the raw 32 bytes, or a
    /// file holding it. Never taken from the machine.
    #[arg(long, value_name = "KEY")]
    pub owner_pub: String,
    /// Trust inputs.
    #[command(flatten)]
    pub trust: TrustArgs,
    /// Expectations.
    #[command(flatten)]
    pub expect: ExpectArgs,
    /// Required stage: `deployed` (default: the deployment CLOSED) or
    /// `pre-deploy` (before the deployment, which refuses expectations
    /// about one: `--expect-policy`, `--expect-policy-hash`,
    /// `--expect-deploy`, `--expect-image` and a non-empty
    /// `--expect-callers`).
    #[arg(long, default_value = "deployed", value_parser = ["deployed", "pre-deploy"])]
    pub stage: String,
    /// Save the evidence bundle (JSON) to this file.
    #[arg(long, value_name = "FILE")]
    pub save_evidence: Option<PathBuf>,
}

/// Verifies and prints the claim tree; exit code from the verdict.
pub async fn run(args: VerifyCmd, ctx: &Ctx) -> anyhow::Result<ExitCode> {
    let state = ctx.state()?;
    let owner = vopenshell_client::keys::parse_public_key(&args.owner_pub)?;
    let stage = parse_stage(&args.stage)?;
    let opts = verify_options(&args.endpoint, owner, &args.trust, &args.expect, stage)?;
    let session = vopenshell_client::verify_endpoint(&opts, &state).await?;
    print_result(&args, &session, stage, ctx)
}

/// Writes the `--save-evidence` file. A failure names the file.
fn save_evidence(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    std::fs::write(path, bytes).map_err(|e| anyhow::anyhow!("cannot write {}: {e}", path.display()))
}

/// Saves the evidence if asked, prints the tree; exit code from the
/// verdict.
fn print_result(
    args: &VerifyCmd,
    session: &vopenshell_client::VerifiedSession,
    stage: vopenshell_verifier::Stage,
    ctx: &Ctx,
) -> anyhow::Result<ExitCode> {
    if let Some(p) = &args.save_evidence {
        save_evidence(p, &serde_json::to_vec_pretty(&session.evidence)?)?;
        if !ctx.json {
            eprintln!(
                "evidence saved to {} (nonce {}, TLS key sha256 {})",
                p.display(),
                vopenshell_protocol::bytes::b64_encode(&session.nonce),
                session.conn.peer_spki_sha256
            );
        }
    }
    let note = (stage == vopenshell_verifier::Stage::Deployed)
        .then(|| crate::policy_expectation_note(session.access, &args.expect))
        .flatten();
    if ctx.json {
        let mut out = session_json(session);
        out["warnings"] = serde_json::json!(note.into_iter().collect::<Vec<_>>());
        print_json(&out)?;
    } else {
        print!(
            "{}",
            render_tree(
                &session.tree,
                Some(vopenshell_client::verify::stage_name(stage)),
                &ctx.style
            )
        );
        print!("{}", render_session(session, &ctx.style));
        if let Some(note) = note {
            eprintln!("\n{note}");
        }
    }
    Ok(exit_for(session.tree.verdict))
}
