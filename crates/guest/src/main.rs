// SPDX-License-Identifier: Apache-2.0

//! `vopenshell-guest`: the in-CVM endpoint and controller.

use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "vopenshell-guest",
    version,
    about = "vopenshell in-CVM services"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

// One instance per process; boxing would only obscure the clap derive.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Subcommand)]
enum Command {
    /// Attested HTTPS endpoint on :443 (evidence, deploy, status, agent proxy).
    Endpoint(vopenshell_guest::endpoint::EndpointArgs),
    /// Deployment controller (PKI, gateway, the boot's one deployment).
    Controller(vopenshell_guest::controller::ControllerArgs),
    /// Print the base gateway.toml the controller writes for these
    /// arguments (build time: its SHA-256 goes into the release manifest).
    GatewayToml(vopenshell_guest::controller::ControllerArgs),
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    vopenshell_guest::init_tracing();
    match cli.command {
        Command::Endpoint(args) => vopenshell_guest::endpoint::run(args.into_config()?).await,
        Command::Controller(args) => {
            // Before any key exists in this process.
            vopenshell_guest::controller::harden_process()?;
            vopenshell_guest::controller::run(args.into_config()?).await
        }
        Command::GatewayToml(args) => {
            print!(
                "{}",
                vopenshell_guest::controller::render_gateway_toml(&args)?
            );
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_definition_is_valid() {
        use clap::CommandFactory as _;
        Cli::command().debug_assert();
        let cli = Cli::try_parse_from([
            "vopenshell-guest",
            "controller",
            "--gateway-launch",
            "spawn",
            "--endpoint-user",
            "0",
        ])
        .unwrap();
        let Command::Controller(args) = cli.command else {
            panic!("expected controller");
        };
        assert_eq!(args.into_config().unwrap().endpoint_uid, 0);
        // The appliance's gateway.toml is a pure function of the defaults.
        let cli = Cli::try_parse_from(["vopenshell-guest", "gateway-toml"]).unwrap();
        let Command::GatewayToml(args) = cli.command else {
            panic!("expected gateway-toml");
        };
        let a = vopenshell_guest::controller::render_gateway_toml(&args).unwrap();
        let b = vopenshell_guest::controller::render_gateway_toml(&args).unwrap();
        assert_eq!(a, b);
        assert!(a.contains("cert_path = \"/run/vopenshell/pki/server/tls.crt\""));
        assert!(a.ends_with('\n'));
        // Arguments that do not shape the gateway leave it unchanged.
        let cli = Cli::try_parse_from([
            "vopenshell-guest",
            "gateway-toml",
            "--sandbox-ready-timeout-secs",
            "5",
            "--gateway-launch",
            "spawn",
        ])
        .unwrap();
        let Command::GatewayToml(args) = cli.command else {
            panic!("expected gateway-toml");
        };
        assert_eq!(
            vopenshell_guest::controller::render_gateway_toml(&args).unwrap(),
            a
        );
        // Mock-only options are gone from the endpoint.
        assert!(
            Cli::try_parse_from(["vopenshell-guest", "endpoint", "--static-units", ",,"]).is_err()
        );
        let cli =
            Cli::try_parse_from(["vopenshell-guest", "endpoint", "--listen", "127.0.0.1:8443"])
                .unwrap();
        let Command::Endpoint(args) = cli.command else {
            panic!("expected endpoint");
        };
        assert!(args.into_config().is_ok());
    }
}
