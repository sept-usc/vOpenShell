// SPDX-License-Identifier: Apache-2.0

//! Thin wrapper around the upstream `openshell` CLI.
//!
//! Every invocation runs with an empty environment plus a private home
//! (`HOME`, `XDG_*` under [`OpenShellCli::home`], tmpfs), and with explicit
//! `--gateway vopenshell --gateway-endpoint https://127.0.0.1:17670`, so
//! the CLI reads its mTLS material from
//! `<home>/config/openshell/gateways/vopenshell/mtls/{ca.crt,tls.crt,tls.key}`
//! (upstream `openshell-cli/src/tls.rs`) and never from a shared location.
//! That directory holds the only CLI copy of the provisioning key; the
//! controller shreds it after GATEWAY_READY, re-materializes it from memory
//! at ADMIT and destroys it in the close step before CLOSED.
//!
//! Secrets are passed through the child's environment (`--credential NAME`
//! reads `NAME`; upstream `provider create`), never on the command line.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, anyhow, bail};
use serde_json::Value;
use vopenshell_protocol::SandboxResources;

use crate::process::{Cmd, CmdOutput};

/// Gateway name used in the private CLI configuration.
pub const GATEWAY_NAME: &str = "vopenshell";

/// CLI wrapper.
#[derive(Debug, Clone)]
pub struct OpenShellCli {
    /// `openshell` binary.
    pub bin: PathBuf,
    /// Private home (tmpfs) holding the CLI configuration and mTLS copies.
    pub home: PathBuf,
    /// `https://<gateway addr>`.
    pub endpoint: String,
}

/// Outcome of an admin RPC probe (`sandbox list`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliProbe {
    /// The command succeeded.
    Accepted,
    /// The gateway answered with the gRPC status `Unauthenticated`.
    RefusedByGateway(String),
    /// The command failed for another reason (TLS, connection, local,
    /// another status).
    Failed(String),
}

/// How the CLI prints a gRPC `Unauthenticated` status: tonic's
/// `Status` display `code: '<description>', message: ...`, with the
/// description of `Code::Unauthenticated`.
pub const UNAUTHENTICATED_STATUS: &str =
    "code: 'the request does not have valid authentication credentials'";

/// Classifies a probe result. Only the structured gRPC status
/// `Unauthenticated` counts as a refusal by the gateway: a local failure
/// (for example `Permission denied (os error 13)` from the CLI's own file
/// handling) or any other status is [`CliProbe::Failed`].
pub fn classify_probe(out: &CmdOutput) -> CliProbe {
    if out.success {
        return CliProbe::Accepted;
    }
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    )
    .to_ascii_lowercase();
    if text.contains(UNAUTHENTICATED_STATUS) {
        CliProbe::RefusedByGateway(out.stderr_excerpt())
    } else {
        CliProbe::Failed(out.stderr_excerpt())
    }
}

/// Arguments for `sandbox create`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxCreate {
    /// Sandbox name.
    pub name: String,
    /// Image reference: the immutable image ID (`sha256:<hex>`) of the
    /// imported image, so no tag can redirect the sandbox to another image.
    pub image: String,
    /// Policy YAML file (tmpfs).
    pub policy_file: PathBuf,
    /// Provider names.
    pub providers: Vec<String>,
    /// The port of the sandbox's default route (`--expose`), if it has one;
    /// named routes are exposed after the create ([`OpenShellCli::service_expose`]).
    pub expose_port: Option<u16>,
    /// Non-secret environment.
    pub env: BTreeMap<String, String>,
    /// Command.
    pub command: Vec<String>,
    /// The owner-signed resource limits (`--cpu <n>m`, `--memory <bytes>`),
    /// which upstream's Docker driver applies as `NanoCpus` and `Memory`.
    pub resources: Option<SandboxResources>,
}

impl SandboxCreate {
    /// The CLI arguments after the global flags.
    pub fn args(&self) -> anyhow::Result<Vec<String>> {
        let policy = self
            .policy_file
            .to_str()
            .ok_or_else(|| anyhow!("policy path is not UTF-8"))?;
        let mut a: Vec<String> = [
            "sandbox",
            "create",
            "--name",
            &self.name,
            "--from",
            &self.image,
            "--policy",
            policy,
        ]
        .iter()
        .map(|s| (*s).to_string())
        .collect();
        if let Some(port) = self.expose_port {
            a.push("--expose".into());
            a.push(port.to_string());
        }
        if let Some(r) = &self.resources {
            if let Some(cpu) = r.cli_cpu() {
                a.push("--cpu".into());
                a.push(cpu);
            }
            if let Some(memory) = r.cli_memory() {
                a.push("--memory".into());
                a.push(memory);
            }
        }
        a.extend(
            ["--detach", "--no-auto-providers", "--no-tty", "-o", "json"]
                .iter()
                .map(|s| (*s).to_string()),
        );
        for p in &self.providers {
            a.push("--provider".into());
            a.push(p.clone());
        }
        for (k, v) in &self.env {
            a.push("--env".into());
            a.push(format!("{k}={v}"));
        }
        a.push("--".into());
        a.extend(self.command.iter().cloned());
        Ok(a)
    }
}

/// The mTLS directory of `gateway` under a CLI home.
pub fn mtls_dir(home: &Path, gateway: &str) -> PathBuf {
    home.join("config/openshell/gateways")
        .join(gateway)
        .join("mtls")
}

fn parse_json(out: &CmdOutput, what: &str) -> anyhow::Result<Value> {
    serde_json::from_slice(&out.stdout).with_context(|| format!("{what}: output is not JSON"))
}

impl OpenShellCli {
    /// A wrapper using `home` and the gateway at `gateway`.
    pub fn new(bin: impl Into<PathBuf>, home: impl Into<PathBuf>, gateway: SocketAddr) -> Self {
        Self {
            bin: bin.into(),
            home: home.into(),
            endpoint: format!("https://{gateway}"),
        }
    }

    /// Writes `ca.crt`, `tls.crt` and `tls.key` for `gateway` under `home`
    /// (directories 0700, files 0600).
    pub fn install_identity(
        home: &Path,
        gateway: &str,
        ca_pem: &str,
        cert_pem: &str,
        key_pem: &str,
    ) -> anyhow::Result<PathBuf> {
        crate::create_private_dir(home)?;
        let dir = mtls_dir(home, gateway);
        crate::create_private_dir(&dir)?;
        crate::write_private_file(&dir.join("ca.crt"), ca_pem.as_bytes())?;
        crate::write_private_file(&dir.join("tls.crt"), cert_pem.as_bytes())?;
        crate::write_private_file(&dir.join("tls.key"), key_pem.as_bytes())?;
        Ok(dir)
    }

    /// The provisioning mTLS directory.
    pub fn mtls_dir(&self) -> PathBuf {
        mtls_dir(&self.home, GATEWAY_NAME)
    }

    /// A command in `home` addressing `gateway`.
    pub fn command_in(&self, home: &Path, gateway: &str, insecure: bool) -> Cmd {
        let mut c = Cmd::new(&self.bin)
            .clear_env()
            .env("HOME", home)
            .env("XDG_CONFIG_HOME", home.join("config"))
            .env("XDG_STATE_HOME", home.join("state"))
            .env("XDG_DATA_HOME", home.join("data"))
            .env("XDG_CACHE_HOME", home.join("cache"))
            .env("OPENSHELL_SYSTEM_GATEWAY_DIR", home.join("system"))
            .env(
                "PATH",
                "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            )
            .env("NO_COLOR", "1")
            .cwd(home)
            .timeout(Duration::from_secs(120))
            .args(["--gateway", gateway, "--gateway-endpoint", &self.endpoint])
            .args(["--color", "never"]);
        if insecure {
            c = c.arg("--gateway-insecure");
        }
        c
    }

    fn cmd(&self) -> Cmd {
        self.command_in(&self.home, GATEWAY_NAME, false)
    }

    /// `sandbox list --names` with the provisioning identity.
    pub async fn sandbox_list(&self) -> anyhow::Result<Vec<String>> {
        let out = self
            .cmd()
            .args(["sandbox", "list", "--names"])
            .run_checked(true)
            .await?;
        Ok(out
            .stdout_str()?
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect())
    }

    /// Retries [`Self::sandbox_list`] until it succeeds.
    pub async fn wait_api(&self, timeout: Duration) -> anyhow::Result<()> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            match self.sandbox_list().await {
                Ok(_) => return Ok(()),
                Err(e) if tokio::time::Instant::now() >= deadline => {
                    return Err(e.context("gateway API did not accept the provisioning identity"));
                }
                Err(e) => tracing::debug!(error = %e, "gateway API not ready"),
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    /// `settings set --global --key K --value V --yes`.
    pub async fn set_global_setting(&self, key: &str, value: &str) -> anyhow::Result<()> {
        self.cmd()
            .args([
                "settings", "set", "--global", "--key", key, "--value", value, "--yes",
            ])
            .run_checked(true)
            .await?;
        Ok(())
    }

    /// `settings get --global --json`.
    pub async fn global_settings(&self) -> anyhow::Result<Value> {
        let out = self
            .cmd()
            .args(["settings", "get", "--global", "--json"])
            .run_checked(true)
            .await?;
        parse_json(&out, "settings get --global")
    }

    /// `settings get NAME --json`.
    pub async fn sandbox_settings(&self, name: &str) -> anyhow::Result<Value> {
        let out = self
            .cmd()
            .args(["settings", "get", name, "--json"])
            .run_checked(true)
            .await?;
        parse_json(&out, "settings get")
    }

    /// `provider profile import --from DIR --global`: provider types are
    /// usable only after their profile is imported (upstream has no
    /// built-in profiles).
    pub async fn import_provider_profiles(&self, dir: &Path) -> anyhow::Result<()> {
        self.cmd()
            .args(["provider", "profile", "import", "--global", "--from"])
            .arg(dir)
            .run_checked(true)
            .await
            .with_context(|| format!("import provider profiles from {}", dir.display()))?;
        Ok(())
    }

    /// `provider create --name N --type T --credential K...`, with each
    /// credential value in the child's environment only. A failure carries
    /// no child output (it could echo a credential).
    pub async fn provider_create(
        &self,
        name: &str,
        provider_type: &str,
        credentials: &BTreeMap<String, String>,
    ) -> anyhow::Result<()> {
        let mut cmd = self.cmd().args([
            "provider",
            "create",
            "--name",
            name,
            "--type",
            provider_type,
        ]);
        for (k, v) in credentials {
            crate::deploy_check::check_credential_name(k)?;
            cmd = cmd.arg("--credential").arg(k).env(k, v);
        }
        cmd.run_checked(false)
            .await
            .with_context(|| format!("provider create {name}"))?;
        Ok(())
    }

    /// `sandbox create ... --detach` (the CLI waits for Ready itself).
    pub async fn sandbox_create(&self, spec: &SandboxCreate) -> anyhow::Result<()> {
        self.cmd()
            .env("OPENSHELL_PROVISION_TIMEOUT", "600")
            .timeout(Duration::from_secs(900))
            .args(spec.args()?)
            .run_checked(true)
            .await
            .with_context(|| format!("sandbox create {}", spec.name))?;
        Ok(())
    }

    /// `service expose SANDBOX PORT SERVICE`: the named route `service` of
    /// `sandbox` to `port`, with upstream's default authorization mode
    /// (`strip`, which READBACK requires).
    pub async fn service_expose(
        &self,
        sandbox: &str,
        port: u16,
        service: &str,
    ) -> anyhow::Result<()> {
        self.cmd()
            .args(["service", "expose", sandbox, &port.to_string(), service])
            .run_checked(true)
            .await
            .with_context(|| format!("service expose {sandbox} {service}"))?;
        Ok(())
    }

    /// `service list SANDBOX -o json`: every route of `sandbox`, as
    /// upstream's paginated envelope (`services`, `next_page_token`).
    pub async fn service_list(&self, sandbox: &str) -> anyhow::Result<Value> {
        let out = self
            .cmd()
            .args(["service", "list", sandbox, "-o", "json"])
            .run_checked(true)
            .await?;
        parse_json(&out, "service list")
    }

    /// `sandbox get NAME -o json`.
    pub async fn sandbox_get(&self, name: &str) -> anyhow::Result<Value> {
        let out = self
            .cmd()
            .args(["sandbox", "get", name, "-o", "json"])
            .run_checked(true)
            .await?;
        parse_json(&out, "sandbox get")
    }

    /// `policy get NAME -o json --full`.
    pub async fn policy_get(&self, name: &str) -> anyhow::Result<Value> {
        let out = self
            .cmd()
            .args(["policy", "get", name, "-o", "json", "--full"])
            .run_checked(true)
            .await?;
        parse_json(&out, "policy get")
    }

    /// Runs `sandbox list` in another home/gateway configuration (the close
    /// step's probes) and classifies the result.
    pub async fn probe(
        &self,
        home: &Path,
        gateway: &str,
        insecure: bool,
    ) -> anyhow::Result<CliProbe> {
        if !home.is_dir() {
            bail!("probe home {} does not exist", home.display());
        }
        let out = self
            .command_in(home, gateway, insecure)
            .timeout(Duration::from_secs(60))
            .args(["sandbox", "list", "--names"])
            .output()
            .await?;
        Ok(classify_probe(&out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn out(success: bool, stderr: &str) -> CmdOutput {
        CmdOutput {
            success,
            code: Some(if success { 0 } else { 1 }),
            stdout: vec![],
            stderr: stderr.as_bytes().to_vec(),
        }
    }

    #[test]
    fn probe_classification() {
        assert_eq!(classify_probe(&out(true, "")), CliProbe::Accepted);
        assert!(matches!(
            classify_probe(&out(
                false,
                "Error: code: 'The request does not have valid authentication credentials', message: \"missing authorization header\""
            )),
            CliProbe::RefusedByGateway(_)
        ));
        assert!(matches!(
            classify_probe(&out(
                false,
                "Error: transport error: received fatal alert: BadCertificate"
            )),
            CliProbe::Failed(_)
        ));
        // Local failures and other statuses are not a refusal by the
        // gateway.
        for text in [
            "Error: failed to read TLS CA: Permission denied (os error 13)",
            "Error: code: 'The caller does not have permission to execute the specified operation', message: \"x\"",
            "Error: unauthenticated",
            "Error: missing authorization header",
        ] {
            assert!(
                matches!(classify_probe(&out(false, text)), CliProbe::Failed(_)),
                "{text}"
            );
        }
    }

    #[test]
    fn create_args() {
        let mut env = BTreeMap::new();
        env.insert("A".to_string(), "1".to_string());
        let spec = SandboxCreate {
            name: "demo".into(),
            image: format!("sha256:{}", "a".repeat(64)),
            policy_file: "/run/vopenshell/controller/policy-demo.yaml".into(),
            providers: vec!["gh".into()],
            expose_port: Some(8080),
            env,
            command: vec!["python3".into(), "-m".into(), "http.server".into()],
            resources: None,
        };
        let a = spec.args().unwrap();
        let joined = a.join(" ");
        assert!(joined.starts_with(&format!("sandbox create --name demo --from sha256:{} --policy /run/vopenshell/controller/policy-demo.yaml --expose 8080 --detach --no-auto-providers --no-tty -o json", "a".repeat(64))));
        assert!(joined.ends_with("--provider gh --env A=1 -- python3 -m http.server"));
        // Without a default route: no `--expose`.
        let spec = SandboxCreate {
            expose_port: None,
            ..spec
        };
        let joined = spec.args().unwrap().join(" ");
        assert!(joined.contains("--policy /run/vopenshell/controller/policy-demo.yaml --detach --no-auto-providers --no-tty -o json --provider gh"));
        assert!(!joined.contains("--expose"));
        assert!(!joined.contains("--cpu") && !joined.contains("--memory"));
        // Resource limits: millicores and plain bytes, before `--detach`,
        // only the ones declared.
        let limited = SandboxCreate {
            resources: Some(SandboxResources {
                cpu_millis: Some(1500),
                memory_bytes: Some(512 << 20),
            }),
            ..spec.clone()
        };
        let joined = limited.args().unwrap().join(" ");
        assert!(
            joined.contains("--policy /run/vopenshell/controller/policy-demo.yaml --cpu 1500m --memory 536870912 --detach"),
            "{joined}"
        );
        let cpu_only = SandboxCreate {
            resources: Some(SandboxResources {
                cpu_millis: Some(250),
                memory_bytes: None,
            }),
            ..spec
        };
        let joined = cpu_only.args().unwrap().join(" ");
        assert!(joined.contains("--cpu 250m --detach"), "{joined}");
        assert!(!joined.contains("--memory"), "{joined}");
    }

    #[tokio::test]
    async fn environment_and_identity_layout() {
        let tmp = crate::testing::TempDir::new("oscli");
        let home = tmp.path().join("home");
        let dir = OpenShellCli::install_identity(&home, GATEWAY_NAME, "CA", "CERT", "KEY").unwrap();
        assert_eq!(dir, home.join("config/openshell/gateways/vopenshell/mtls"));
        assert_eq!(std::fs::read_to_string(dir.join("tls.key")).unwrap(), "KEY");
        let bin = crate::testing::write_script(
            tmp.path(),
            "openshell",
            "echo \"$XDG_CONFIG_HOME|$GITHUB_TOKEN|$USER|$*\"",
        );
        let cli = OpenShellCli::new(bin, &home, "127.0.0.1:17670".parse().unwrap());
        // The parent's environment (for example USER) does not leak in.
        let out = cli
            .cmd()
            .env("GITHUB_TOKEN", "t0k")
            .args(["x"])
            .output()
            .await
            .unwrap();
        let s = out.stdout_str().unwrap();
        assert!(s.starts_with(&format!("{}/config|t0k||--gateway vopenshell --gateway-endpoint https://127.0.0.1:17670 --color never x", home.display())), "{s}");
    }
}
