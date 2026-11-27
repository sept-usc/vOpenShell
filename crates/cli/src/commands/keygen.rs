// SPDX-License-Identifier: Apache-2.0

//! `vopenshell keygen`.

use std::path::PathBuf;
use std::process::ExitCode;

use crate::Ctx;
use crate::output::print_json;

/// Arguments.
#[derive(Debug, Clone, clap::Args)]
pub struct KeygenArgs {
    /// Private key output path (default `<state dir>/owner.key`). The base64
    /// public key is also written to `<path>.pub`. Existing files are never
    /// overwritten.
    #[arg(long, value_name = "FILE")]
    pub out: Option<PathBuf>,
}

/// Generates a key and prints the public key (base64): an owner's goes into
/// the instance metadata key `vopenshell-owner-key`, a caller's into the
/// owner's `callers` list in deploy.toml.
pub async fn run(args: KeygenArgs, ctx: &Ctx) -> anyhow::Result<ExitCode> {
    let path = match args.out {
        Some(p) => p,
        None => {
            let state = ctx.state()?;
            state.ensure()?;
            state.owner_key_path()
        }
    };
    let public = vopenshell_client::keys::generate(&path)?;
    let b64 = vopenshell_client::keys::public_key_b64(&public);
    let pub_path = vopenshell_client::keys::public_key_path(&path);
    if ctx.json {
        print_json(&serde_json::json!({
            "private_key_path": path,
            "public_key_path": pub_path,
            "public_key_b64": b64,
        }))?;
    } else {
        eprintln!(
            "private key: {} (mode 0600; keep it secret)",
            path.display()
        );
        eprintln!("public key:  {}", pub_path.display());
        eprintln!(
            "owner key: set the public key as instance metadata vopenshell-owner-key; \
             caller key: give it to the owner for `callers` in deploy.toml"
        );
        println!("{b64}");
    }
    Ok(ExitCode::SUCCESS)
}
