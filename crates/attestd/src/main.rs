// SPDX-License-Identifier: Apache-2.0

//! `vopenshell-attestd`: owns the boot ledger (PCR 8) and assembles
//! evidence. Runs as root under systemd before the guest services (the
//! appliance unit is `Type=exec`; its `ExecStartPost=` waits for the
//! socket). Exits non-zero on any start-up failure or fatal ledger error.

use clap::Parser;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = vopenshell_attestd::config::Args::parse();
    vopenshell_attestd::init_tracing();
    let config = vopenshell_attestd::config::Config::from_args(args)?;
    let result = vopenshell_attestd::run(config).await;
    if let Err(e) = &result {
        tracing::error!(error = %format!("{e:#}"), "vopenshell-attestd stopped");
    }
    result
}
