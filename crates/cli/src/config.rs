// SPDX-License-Identifier: Apache-2.0

//! `deploy.toml` (the boot's one deployment) and `secrets.toml` (provider
//! credentials). Secrets never go in `deploy.toml`: there a
//! provider may only name environment variables (`env:VAR`).
//!
//! `deploy.toml` (format 5) shows both policy layers: vOpenShell's own
//! policy (`[policy]`, signed into ADMIT) and, nested in it, the OpenShell
//! sandbox policy (`[policy.openshell]`, signed verbatim and enforced by
//! OpenShell's supervisor).
//!
//! ```toml
//! format = 5
//!
//! [agent]                       # the one sandbox of this boot
//! name = "demo"                 # served at /agent/demo/
//! command = ["python3", "-m", "http.server", "8080", "--bind", "127.0.0.1"]
//! env = { LOG_LEVEL = "info" }  # optional, non-secret
//! cpu = "1.5"                   # optional CPU limit: cores ("2", "0.5") or millicores ("500m")
//! memory = "2Gi"                # optional memory limit: bytes, or Ki/Mi/Gi/Ti, K/M/G/T
//!
//! [agent.image]
//! tar = "demo-agent.tar"        # `docker save` output, uploaded
//!
//! [policy]                      # outer layer: vOpenShell policy
//! access = "restricted"         # restricted | public; fixed at boot
//! callers = ["owner", "alice.pub", "<base64 key>"]   # restricted only: everyone who may call
//!                               # (.pub files, base64, or "owner": the key that signs this deployment)
//! interactive = false           # optional: callers get a terminal (declared, not enforced)
//!
//! [[policy.routes]]             # 1 to 8 routes, the only ones the endpoint forwards
//! name = ""                     # "" = /agent/demo/; "term" = /agent/demo--term/
//! port = 8080
//! websocket = false             # optional, default false
//! max_request_bytes = 4194304   # optional, default 4 MiB (at most 1 GiB)
//! max_sessions = 0              # optional, default 4 with websocket, else 0
//!
//! [[policy.providers]]          # optional, all attached to the sandbox
//! name = "gh"
//! type = "github"
//! credentials = { GITHUB_TOKEN = "env:GITHUB_TOKEN" }   # optional
//!
//! [policy.openshell]            # inner layer: OpenShell sandbox policy
//! file = "policy.yaml"
//! ```
//!
//! `cpu` and `memory` take the quantities `openshell sandbox create` takes,
//! converted here to exact integers that the owner signs
//! ([`vopenshell_protocol::SandboxResources`]): millicores (a core count has
//! at most three decimals) and bytes (whole numbers only). Leaving both out
//! sets no limit, as before.
//!
//! The client signs a version 5 deploy request with the routes sorted by
//! name. Deploy files of the earlier formats (format 4 and the ones without
//! `format`) are refused with a hint.
//!
//! ```toml
//! # secrets.toml (keep it 0600; values may also be `env:VAR`)
//! [providers.gh]
//! GITHUB_TOKEN = "ghp_..."
//! ```
//!
//! Relative paths (the image tar, the policy, caller key files) are
//! resolved against the directory of `deploy.toml`.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use vopenshell_client::deploy::{DeployPlan, ImageSource};
use vopenshell_protocol::deploy::{
    DEFAULT_ROUTE_REQUEST_BYTES, DEFAULT_ROUTE_SESSIONS, MAX_POLICY_YAML_BYTES,
};
use vopenshell_protocol::{AccessMode, ProviderRef, SandboxResources, SandboxSpec, ServiceSpec};

/// Maximum size of a TOML file.
const MAX_TOML_BYTES: u64 = 1024 * 1024;

/// The deploy.toml format this client reads.
pub const DEPLOY_FORMAT: u32 = 5;

/// Top-level keys of the earlier deploy.toml formats (1 to 3), refused
/// with [`MIGRATION_HINT`].
const EARLIER_FORMAT_KEYS: [&str; 10] = [
    "scenario",
    "sandbox",
    "image_tar",
    "access",
    "disclosure",
    "final_seal",
    "callers",
    "images",
    "sandboxes",
    "middlewares",
];

/// How a deploy file of an earlier format becomes format 5.
const MIGRATION_HINT: &str = "format 5 starts with `format = 5` and describes the boot's only \
     sandbox: [agent] (name, command, env) with [agent.image] (`tar`), and [policy] (access, callers, interactive) with [[policy.routes]], \
     [[policy.providers]] and [policy.openshell] file = the OpenShell policy YAML. Access is `restricted` (callers = \
     everyone who may call; the owner key calls only if listed) or `public`: format 4's `private` is `restricted` with \
     callers = [\"owner\"], and `allowlist` is `restricted` with the owner's .pub added if the owner should call";

fn default_max_request_bytes() -> u64 {
    DEFAULT_ROUTE_REQUEST_BYTES
}

/// Parsed deploy.toml.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeployConfig {
    /// [`DEPLOY_FORMAT`].
    pub format: u32,
    /// `[agent]`: the sandbox.
    pub agent: AgentConfig,
    /// `[policy]`: vOpenShell's policy, with the OpenShell policy nested.
    pub policy: PolicyConfig,
    /// Directory relative paths are resolved against.
    #[serde(skip)]
    pub base_dir: PathBuf,
}

/// `[agent]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    /// Sandbox name.
    pub name: String,
    /// Command.
    pub command: Vec<String>,
    /// Non-secret environment.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// CPU limit: cores (`"2"`, `"0.5"`) or millicores (`"500m"`).
    #[serde(default)]
    pub cpu: Option<String>,
    /// Memory limit: bytes, or a quantity with Ki, Mi, Gi, Ti, K, M, G or T.
    #[serde(default)]
    pub memory: Option<String>,
    /// `[agent.image]`.
    pub image: ImageConfig,
}

impl AgentConfig {
    /// The signed resource limits, if `cpu` or `memory` is set. The
    /// request's own rules check their bounds.
    pub fn resources(&self) -> anyhow::Result<Option<SandboxResources>> {
        if self.cpu.is_none() && self.memory.is_none() {
            return Ok(None);
        }
        let cpu_millis = self
            .cpu
            .as_deref()
            .map(parse_cpu_millis)
            .transpose()
            .map_err(|e| anyhow::anyhow!("sandbox {}: cpu: {e}", self.name))?;
        let memory_bytes = self
            .memory
            .as_deref()
            .map(parse_memory_bytes)
            .transpose()
            .map_err(|e| anyhow::anyhow!("sandbox {}: memory: {e}", self.name))?;
        Ok(Some(SandboxResources {
            cpu_millis,
            memory_bytes,
        }))
    }
}

/// A CPU quantity in millicores: `"<n>m"`, or a core count with at most
/// three decimals (`"2"`, `"0.5"`, `"1.25"`). Exact integer arithmetic; no
/// signs, exponents or spaces.
pub fn parse_cpu_millis(text: &str) -> anyhow::Result<u32> {
    let bad = || {
        anyhow::anyhow!(
            "{text:?} is not a CPU quantity: use cores such as \"2\" or \"0.5\" (at most three decimals) or millicores such as \"500m\""
        )
    };
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let millis: u64 = if let Some(m) = text.strip_suffix('m') {
        if !digits(m) {
            return Err(bad());
        }
        m.parse().map_err(|_| bad())?
    } else {
        let (whole, frac) = text.split_once('.').unwrap_or((text, ""));
        if !digits(whole) || (text.contains('.') && !digits(frac)) {
            return Err(bad());
        }
        if frac.len() > 3 {
            anyhow::bail!("{text:?} is finer than a millicore (at most three decimals)");
        }
        let whole: u64 = whole.parse().map_err(|_| bad())?;
        let frac: u64 = format!("{frac:0<3}").parse().map_err(|_| bad())?;
        whole
            .checked_mul(1000)
            .and_then(|w| w.checked_add(frac))
            .ok_or_else(bad)?
    };
    u32::try_from(millis).map_err(|_| anyhow::anyhow!("{text:?} is too large"))
}

/// A memory quantity in bytes: a whole number, optionally followed by a
/// binary (`Ki`, `Mi`, `Gi`, `Ti`) or decimal (`K`, `M`, `G`, `T`) unit.
pub fn parse_memory_bytes(text: &str) -> anyhow::Result<u64> {
    let end = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    let (number, unit) = text.split_at(end);
    let multiplier: u64 = match unit {
        "" => 1,
        "Ki" => 1 << 10,
        "Mi" => 1 << 20,
        "Gi" => 1 << 30,
        "Ti" => 1 << 40,
        "K" => 1_000,
        "M" => 1_000_000,
        "G" => 1_000_000_000,
        "T" => 1_000_000_000_000,
        _ => {
            anyhow::bail!(
                "{text:?} is not a memory quantity: use bytes, or a whole number with Ki, Mi, Gi, Ti, K, M, G or T (for example \"512Mi\")"
            )
        }
    };
    if number.is_empty() {
        anyhow::bail!("{text:?} has no number");
    }
    number
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(multiplier))
        .ok_or_else(|| anyhow::anyhow!("{text:?} is too large"))
}

/// `[agent.image]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImageConfig {
    /// Tar path (`docker save` output), relative to the file.
    pub tar: PathBuf,
}

impl ImageConfig {
    /// The image source: the tar.
    pub fn source(&self) -> anyhow::Result<ImageSource> {
        Ok(ImageSource::Tar {
            path: self.tar.clone(),
        })
    }
}

/// `[policy]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    /// `restricted` or `public`.
    pub access: String,
    /// Caller keys (restricted mode, at least one): everyone who may call,
    /// the owner only if listed. Base64 of the raw 32 bytes, a path to a
    /// `.pub` file holding that, or [`OWNER_CALLER`] for the key that signs
    /// the deployment.
    #[serde(default)]
    pub callers: Vec<String>,
    /// `isolation = "per_caller"`: one sandbox per caller key (restricted
    /// mode, at most 8 callers, CPU and memory limits required); caller
    /// `i` in `callers` order gets sandbox `<name>-<i>`. Absent: one
    /// sandbox every caller reaches.
    #[serde(default)]
    pub isolation: Option<String>,
    /// The owner's declaration that callers get a terminal (default false).
    #[serde(default)]
    pub interactive: bool,
    /// `[[policy.routes]]`.
    #[serde(default)]
    pub routes: Vec<RouteConfig>,
    /// `[[policy.providers]]`.
    #[serde(default)]
    pub providers: Vec<ProviderConfig>,
    /// `[policy.openshell]`.
    pub openshell: OpenShellConfig,
}

/// `[[policy.routes]]`: one route of the sandbox.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteConfig {
    /// Route name: `""` for the default route, else a sandbox-style name.
    pub name: String,
    /// Sandbox port the route forwards to.
    pub port: u16,
    /// WebSocket upgrades are accepted (default false).
    #[serde(default)]
    pub websocket: bool,
    /// Largest request body (default 4 MiB).
    #[serde(default = "default_max_request_bytes")]
    pub max_request_bytes: u64,
    /// Most sessions at once (default 4 with `websocket`, else 0).
    #[serde(default)]
    pub max_sessions: Option<u32>,
}

/// `[[policy.providers]]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderConfig {
    /// Provider name.
    pub name: String,
    /// OpenShell provider type.
    #[serde(rename = "type")]
    pub provider_type: String,
    /// Credential variable -> `env:VAR` source.
    #[serde(default)]
    pub credentials: BTreeMap<String, String>,
}

/// `[policy.openshell]`: the nested OpenShell sandbox policy.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenShellConfig {
    /// Policy YAML path, relative to the file.
    pub file: PathBuf,
}

impl PolicyConfig {
    /// The routes, sorted by name, with the defaults filled in. Refuses a
    /// name given twice and no route; the request's own rules check the
    /// rest.
    pub fn routes(&self) -> anyhow::Result<Vec<ServiceSpec>> {
        let mut routes: Vec<ServiceSpec> = Vec::with_capacity(self.routes.len());
        for r in &self.routes {
            anyhow::ensure!(
                routes.iter().all(|have| have.name != r.name),
                "route {:?} is declared twice",
                r.name
            );
            routes.push(ServiceSpec {
                name: r.name.clone(),
                port: r.port,
                websocket: r.websocket,
                max_request_bytes: r.max_request_bytes,
                max_sessions: r.max_sessions.unwrap_or(if r.websocket {
                    DEFAULT_ROUTE_SESSIONS
                } else {
                    0
                }),
            });
        }
        anyhow::ensure!(
            !routes.is_empty(),
            "the agent has no route: add [[policy.routes]] (name = \"\" for /agent/<name>/)"
        );
        routes.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(routes)
    }
}

/// Parsed secrets.toml. Values are wiped on drop.
#[derive(Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct SecretsFile {
    /// Provider -> variable -> value (or `env:VAR`).
    #[serde(default)]
    pub providers: BTreeMap<String, BTreeMap<String, String>>,
}

impl Drop for SecretsFile {
    fn drop(&mut self) {
        vopenshell_client::deploy::zeroize_credentials(&mut self.providers);
    }
}

impl std::fmt::Debug for SecretsFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: BTreeMap<&str, Vec<&str>> = self
            .providers
            .iter()
            .map(|(p, kv)| (p.as_str(), kv.keys().map(String::as_str).collect()))
            .collect();
        f.debug_struct("SecretsFile")
            .field("providers", &names)
            .finish()
    }
}

fn read_text(path: &Path, limit: u64) -> anyhow::Result<String> {
    let bytes = vopenshell_client::state::read_bounded(path, limit)?;
    String::from_utf8(bytes).map_err(|_| anyhow::anyhow!("{} is not UTF-8", path.display()))
}

/// The `callers` entry that stands for the owner key, the key that signs
/// the deployment. The signed request holds the key itself.
pub const OWNER_CALLER: &str = "owner";

/// Parses `restricted`/`public` (exact, lowercase). The earlier modes get a
/// hint.
pub fn parse_access(s: &str) -> anyhow::Result<AccessMode> {
    AccessMode::from_wire(s).ok_or_else(|| match s {
        "private" | "allowlist" => anyhow::anyhow!(
            "access {s:?} is from format 4: use \"restricted\" and list everyone who may call in \
             callers (the owner's key too, if the owner calls)"
        ),
        _ => anyhow::anyhow!("access must be restricted or public (got {s:?})"),
    })
}

/// Parses a caller key: base64 of the raw 32 bytes, or a path (relative
/// to `base`) to a file holding that. The key must be valid, not of small
/// order and canonically encoded.
pub fn parse_caller(value: &str, base: &Path) -> anyhow::Result<[u8; 32]> {
    let v = value.trim();
    let as_key = vopenshell_protocol::bytes::b64_decode(v)
        .ok()
        .filter(|b| b.len() == 32);
    if as_key.is_some() {
        return vopenshell_client::keys::parse_public_key(v);
    }
    let path = Path::new(v);
    let path = if path.is_relative() {
        base.join(path)
    } else {
        path.to_path_buf()
    };
    anyhow::ensure!(
        path.is_file(),
        "caller {v:?} is neither base64 of a 32-byte key nor a key file"
    );
    vopenshell_client::keys::parse_public_key(&path.to_string_lossy())
        .map_err(|e| anyhow::anyhow!("caller {}: {e:#}", path.display()))
}

/// Resolves `env:VAR` (must be set and non-empty) or returns the literal.
fn resolve_value(v: &str, what: &str) -> anyhow::Result<String> {
    match v.strip_prefix("env:") {
        Some(var) => {
            let val = std::env::var(var)
                .map_err(|_| anyhow::anyhow!("{what}: environment variable {var} is not set"))?;
            anyhow::ensure!(
                !val.is_empty(),
                "{what}: environment variable {var} is empty"
            );
            Ok(val)
        }
        None => Ok(v.to_string()),
    }
}

impl DeployConfig {
    /// Loads and resolves relative paths against the file's directory.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = read_text(path, MAX_TOML_BYTES)?;
        Self::parse(&text, path.parent().unwrap_or(Path::new(".")))
            .map_err(|e| anyhow::anyhow!("invalid {}: {e:#}", path.display()))
    }

    /// Parses deploy.toml text; relative paths are resolved against `base`.
    /// A TOML error quotes nothing from the file, only its position.
    pub fn parse(text: &str, base: &Path) -> anyhow::Result<Self> {
        let table = toml::from_str::<toml::Table>(text)
            .map_err(|e| toml_error(text, &e, "not valid TOML"))?;
        match table.get("format") {
            Some(toml::Value::Integer(n)) if *n == i64::from(DEPLOY_FORMAT) => {}
            Some(toml::Value::Integer(n)) => anyhow::bail!(
                "format {n} is not supported: this client reads format {DEPLOY_FORMAT}; \
                 {MIGRATION_HINT}"
            ),
            Some(_) => anyhow::bail!(
                "`format` is not a number: this client reads format {DEPLOY_FORMAT}; \
                 {MIGRATION_HINT}"
            ),
            None => match EARLIER_FORMAT_KEYS.iter().find(|k| table.contains_key(**k)) {
                Some(k) => anyhow::bail!(
                    "`{k}` is from an earlier deploy.toml format (1 to 3); {MIGRATION_HINT}"
                ),
                None => anyhow::bail!("no `format = {DEPLOY_FORMAT}`: {MIGRATION_HINT}"),
            },
        }
        let mut cfg: DeployConfig = toml::from_str(text)
            .map_err(|e| toml_error(text, &e, "a value has the wrong type or form"))?;
        cfg.base_dir = base.to_path_buf();
        if cfg.agent.image.tar.is_relative() {
            cfg.agent.image.tar = base.join(&cfg.agent.image.tar);
        }
        cfg.agent.image.source()?;
        let policy = &mut cfg.policy.openshell.file;
        if policy.is_relative() {
            *policy = base.join(&*policy);
        }
        for p in &cfg.policy.providers {
            for (k, v) in &p.credentials {
                anyhow::ensure!(
                    v.starts_with("env:"),
                    "provider {} credential {k}: deploy.toml may only reference environment \
                     variables (env:VAR); put literal secrets in secrets.toml",
                    p.name
                );
            }
        }
        Ok(cfg)
    }

    /// Builds the deploy plan: reads the OpenShell policy (at most
    /// `MAX_POLICY_YAML_BYTES`), resolves the caller keys, and resolves
    /// credentials from `deploy.toml` references and the secrets file (the
    /// file wins, and a reference it overrides is not resolved; it may only
    /// name this file's providers). The client checks the plan further before
    /// using the boot ([`DeployPlan::check_local`]).
    /// `owner` is the public key that will sign the request, which the
    /// `callers` entry [`OWNER_CALLER`] names.
    pub fn to_plan(
        &self,
        secrets: Option<&SecretsFile>,
        owner: &[u8; 32],
    ) -> anyhow::Result<DeployPlan> {
        let access = parse_access(&self.policy.access)?;
        let callers = self
            .policy
            .callers
            .iter()
            .map(|c| {
                if c.trim() == OWNER_CALLER {
                    Ok(*owner)
                } else {
                    parse_caller(c, &self.base_dir)
                }
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        let sandbox = SandboxSpec {
            name: self.agent.name.clone(),
            policy_yaml: read_text(&self.policy.openshell.file, MAX_POLICY_YAML_BYTES as u64)?,
            command: self.agent.command.clone(),
            env: self.agent.env.clone(),
            services: self.policy.routes()?,
            interactive: self.policy.interactive,
            resources: self.agent.resources()?,
        };
        let mut credentials: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        // The secrets file wins per credential, so a `deploy.toml` reference
        // it overrides is not resolved (its variable need not be set).
        let overridden = |prov: &str, key: &str| {
            secrets.is_some_and(|s| s.providers.get(prov).is_some_and(|kv| kv.contains_key(key)))
        };
        for p in &self.policy.providers {
            for (k, v) in &p.credentials {
                if overridden(&p.name, k) {
                    continue;
                }
                let val = resolve_value(v, &format!("provider {} {k}", p.name))?;
                credentials
                    .entry(p.name.clone())
                    .or_default()
                    .insert(k.clone(), val);
            }
        }
        if let Some(s) = secrets {
            for (prov, kv) in &s.providers {
                anyhow::ensure!(
                    self.policy.providers.iter().any(|p| &p.name == prov),
                    "secrets file has credentials for provider {prov}, which deploy.toml does not declare"
                );
                for (k, v) in kv {
                    let val = resolve_value(v, &format!("provider {prov} {k}"))?;
                    credentials
                        .entry(prov.clone())
                        .or_default()
                        .insert(k.clone(), val);
                }
            }
        }
        let isolation = match self.policy.isolation.as_deref() {
            None => None,
            Some("per_caller") => Some(vopenshell_protocol::Isolation::PerCaller),
            Some(other) => anyhow::bail!(
                "policy.isolation {other:?} is not supported: use \"per_caller\" or leave it out"
            ),
        };
        Ok(DeployPlan {
            access,
            callers,
            isolation,
            image: self.agent.image.source()?,
            providers: self
                .policy
                .providers
                .iter()
                .map(|p| ProviderRef {
                    name: p.name.clone(),
                    provider_type: p.provider_type.clone(),
                })
                .collect(),
            sandbox,
            credentials,
        })
    }
}

impl SecretsFile {
    /// Loads a secrets file. Returns a warning if it is readable by group
    /// or others.
    pub fn load(path: &Path) -> anyhow::Result<(Self, Option<String>)> {
        let meta = std::fs::metadata(path)
            .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", path.display()))?;
        let mode = meta.permissions().mode() & 0o777;
        let warning = (mode & 0o077 != 0).then(|| {
            format!(
                "{} has mode {mode:o}; secrets files should be 0600",
                path.display()
            )
        });
        let text = read_text(path, MAX_TOML_BYTES)?;
        let parsed: SecretsFile = toml::from_str(&text).map_err(|e| {
            let e = toml_error(&text, &e, "not valid TOML or not a secrets file");
            anyhow::anyhow!("invalid secrets file {}: {e}", path.display())
        })?;
        Ok((parsed, warning))
    }
}

/// A TOML error of `text` that quotes nothing from the file: toml's own
/// message shows the source line, and serde's type errors quote the value,
/// so either could print a secret written into the file by mistake. It
/// keeps the position (line and column) and, for an error about a key (an
/// unknown, missing or duplicate field or key: it names keys only), the
/// message; any other error is `fallback`.
fn toml_error(text: &str, e: &toml::de::Error, fallback: &str) -> anyhow::Error {
    const KEY_ERRORS: [&str; 4] = [
        "unknown field",
        "missing field",
        "duplicate field",
        "duplicate key",
    ];
    let message = e.message();
    let what = if KEY_ERRORS.iter().any(|k| message.starts_with(k)) {
        message
    } else {
        fallback
    };
    let Some(before) = e.span().and_then(|span| text.get(..span.start)) else {
        return anyhow::anyhow!("{what}");
    };
    let line = before.matches('\n').count() + 1;
    let column = before.rsplit('\n').next().unwrap_or("").chars().count() + 1;
    anyhow::anyhow!("{what} (line {line}, column {column})")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The owner key a test's plan names for `"owner"`.
    /// (The protocol vectors' caller key, a valid Ed25519 key.)
    fn test_owner() -> [u8; 32] {
        vopenshell_client::keys::parse_public_key("gTl3Dqh9F19Wo1Rmw0x+zMuNipG07jeiXfYPW4/Js5Q=")
            .unwrap()
    }

    fn tmpdir() -> PathBuf {
        let mut r = [0u8; 8];
        vopenshell_client::evidence::os_random(&mut r).unwrap();
        let d = std::env::temp_dir().join(format!("vos-cli-cfg-{}", hex::encode(r)));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Generates a key under `dir` and returns its base64 public key (the
    /// `.pub` file is written next to it).
    fn caller_b64(dir: &Path, name: &str) -> String {
        let public = vopenshell_client::keys::generate(&dir.join(format!("{name}.key"))).unwrap();
        vopenshell_client::keys::public_key_b64(&public)
    }

    /// A minimal format 5 file whose `[agent.image]` is `image`.
    fn minimal(image: &str) -> String {
        format!(
            "format = 5\n[agent]\nname = \"demo\"\ncommand = [\"x\"]\n[agent.image]\n{image}\n\
             [policy]\naccess = \"public\"\n[[policy.routes]]\nname = \"\"\nport = 1\n\
             [policy.openshell]\nfile = \"policy.yaml\"\n"
        )
    }

    fn secrets(providers: &[(&str, &str, &str)]) -> SecretsFile {
        let mut s = SecretsFile::default();
        for (p, k, v) in providers {
            s.providers
                .entry(p.to_string())
                .or_default()
                .insert(k.to_string(), v.to_string());
        }
        s
    }

    #[test]
    fn deploy_toml_to_plan() {
        let d = tmpdir();
        std::fs::write(d.join("policy.yaml"), "version: 1\n").unwrap();
        let alice = caller_b64(&d, "alice");
        let bob = caller_b64(&d, "bob");
        std::fs::write(
            d.join("deploy.toml"),
            format!(
                r#"
format = 5

[agent]
name = "alpha"
command = ["python3", "-m", "http.server", "8080"]
env = {{ LOG_LEVEL = "info" }}
cpu = "1.5"
memory = "512Mi"

[agent.image]
tar = "agent.tar"

[policy]
access = "restricted"
callers = ["alice.key.pub", "{bob}", "owner"]
interactive = true

[[policy.routes]]
name = ""
port = 8080

[[policy.providers]]
name = "gh"
type = "github"
credentials = {{ GITHUB_TOKEN = "env:VOS_TEST_GH_TOKEN_UNSET" }}

[policy.openshell]
file = "policy.yaml"
"#
            ),
        )
        .unwrap();
        let cfg = DeployConfig::load(&d.join("deploy.toml")).unwrap();
        assert_eq!(cfg.agent.image.tar, d.join("agent.tar"));
        assert_eq!(cfg.policy.openshell.file, d.join("policy.yaml"));
        // The referenced environment variable is not set.
        assert!(cfg.to_plan(None, &test_owner()).is_err());
        // A secrets file that overrides the credential does not need it.
        let literal = secrets(&[("gh", "GITHUB_TOKEN", "literal")]);
        let plan = cfg.to_plan(Some(&literal), &test_owner()).unwrap();
        assert_eq!(plan.credentials["gh"]["GITHUB_TOKEN"], "literal");
        // One that overrides another credential still needs it.
        let other_key = secrets(&[("gh", "OTHER_TOKEN", "literal")]);
        let e = cfg.to_plan(Some(&other_key), &test_owner()).unwrap_err();
        assert!(
            format!("{e:#}").contains("VOS_TEST_GH_TOKEN_UNSET"),
            "{e:#}"
        );

        assert_eq!(plan.access, AccessMode::Restricted);
        assert_eq!(plan.callers.len(), 3);
        assert_eq!(
            plan.callers[2],
            test_owner(),
            "\"owner\" is the signing key"
        );
        assert_eq!(
            vopenshell_protocol::bytes::b64_encode(&plan.callers[0]),
            alice
        );
        assert_eq!(
            vopenshell_protocol::bytes::b64_encode(&plan.callers[1]),
            bob
        );
        assert_eq!(
            plan.image,
            ImageSource::Tar {
                path: d.join("agent.tar")
            }
        );
        assert_eq!(plan.sandbox.name, "alpha");
        assert_eq!(plan.sandbox.policy_yaml, "version: 1\n");
        assert_eq!(plan.sandbox.services, [ServiceSpec::default_route(8080)]);
        assert!(plan.sandbox.interactive);
        // `cpu` and `memory` become the signed integer limits.
        assert_eq!(
            plan.sandbox.resources,
            Some(SandboxResources {
                cpu_millis: Some(1500),
                memory_bytes: Some(512 << 20),
            })
        );
        assert_eq!(plan.sandbox.env["LOG_LEVEL"], "info");
        assert_eq!(plan.providers[0].provider_type, "github");

        // Undeclared providers in the secrets file are refused, and its
        // values do not show in Debug.
        let bad = secrets(&[("other", "X", "literal")]);
        assert!(cfg.to_plan(Some(&bad), &test_owner()).is_err());
        assert!(!format!("{literal:?}").contains("literal"));

        // A caller that is neither a key nor a file, or a bad key file.
        let mut cfg3 = cfg.clone();
        cfg3.policy.callers = vec!["missing.pub".into()];
        assert!(cfg3.to_plan(Some(&literal), &test_owner()).is_err());
        std::fs::write(
            d.join("weak.pub"),
            vopenshell_protocol::bytes::b64_encode(&[0; 32]),
        )
        .unwrap();
        cfg3.policy.callers = vec!["weak.pub".into()];
        assert!(cfg3.to_plan(Some(&literal), &test_owner()).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// CPU quantities: cores with at most three decimals, or millicores.
    #[test]
    fn cpu_quantities() {
        for (text, millis) in [
            ("2", 2000),
            ("0.5", 500),
            ("1.25", 1250),
            ("0.001", 1),
            ("500m", 500),
            ("10m", 10),
            // Parsed; the request's own rules refuse it as below the minimum.
            ("0", 0),
        ] {
            assert_eq!(parse_cpu_millis(text).unwrap(), millis, "{text}");
        }
        for (text, why) in [
            ("", "is not a CPU quantity"),
            ("1.2345", "finer than a millicore"),
            ("-1", "is not a CPU quantity"),
            ("+1", "is not a CPU quantity"),
            ("1e3", "is not a CPU quantity"),
            (" 1", "is not a CPU quantity"),
            ("1 ", "is not a CPU quantity"),
            ("m", "is not a CPU quantity"),
            ("1.5m", "is not a CPU quantity"),
            (".5", "is not a CPU quantity"),
            ("1.", "is not a CPU quantity"),
            ("two", "is not a CPU quantity"),
            ("5000000", "is too large"),
            ("99999999999999999999", "is not a CPU quantity"),
        ] {
            let e = parse_cpu_millis(text).unwrap_err().to_string();
            assert!(e.contains(why), "{text:?}: {e}");
        }
    }

    /// Memory quantities: whole numbers with an optional binary or decimal
    /// unit.
    #[test]
    fn memory_quantities() {
        for (text, bytes) in [
            ("1048576", 1_048_576u64),
            ("512Mi", 512 << 20),
            ("2Gi", 2 << 30),
            ("1Ti", 1 << 40),
            ("64Ki", 64 << 10),
            ("8G", 8_000_000_000),
            ("500M", 500_000_000),
            ("1K", 1_000),
            ("1T", 1_000_000_000_000),
        ] {
            assert_eq!(parse_memory_bytes(text).unwrap(), bytes, "{text}");
        }
        for (text, why) in [
            ("", "has no number"),
            ("Mi", "has no number"),
            ("1.5Gi", "is not a memory quantity"),
            ("512mb", "is not a memory quantity"),
            ("512MB", "is not a memory quantity"),
            ("512mi", "is not a memory quantity"),
            ("-1", "is not a memory quantity"),
            ("1 Gi", "is not a memory quantity"),
            ("99999999999999999999", "is too large"),
            ("20000000Ti", "is too large"),
        ] {
            let e = parse_memory_bytes(text).unwrap_err().to_string();
            assert!(e.contains(why), "{text:?}: {e}");
        }
    }

    /// `cpu` and `memory` in `[agent]`: either alone, and errors that name
    /// the sandbox and the key.
    #[test]
    fn agent_resource_keys() {
        let file = |keys: &str| {
            format!(
                "format = 5\n[agent]\nname = \"demo\"\ncommand = [\"x\"]\n{keys}[agent.image]\ntar = \"a.tar\"\n\
                 [policy]\naccess = \"public\"\n[policy.openshell]\nfile = \"/dev/null\"\n"
            )
        };
        let resources = |keys: &str| {
            DeployConfig::parse(&file(keys), Path::new("/base"))
                .unwrap()
                .agent
                .resources()
        };
        assert_eq!(resources("").unwrap(), None);
        assert_eq!(
            resources("cpu = \"250m\"\n").unwrap(),
            Some(SandboxResources {
                cpu_millis: Some(250),
                memory_bytes: None,
            })
        );
        assert_eq!(
            resources("memory = \"1Gi\"\n").unwrap(),
            Some(SandboxResources {
                cpu_millis: None,
                memory_bytes: Some(1 << 30),
            })
        );
        let e = resources("cpu = \"1.2345\"\n").unwrap_err().to_string();
        assert!(e.starts_with("sandbox demo: cpu: "), "{e}");
        let e = resources("memory = \"1.5Gi\"\n").unwrap_err().to_string();
        assert!(e.starts_with("sandbox demo: memory: "), "{e}");
        // A number instead of a quantity string is refused when parsed.
        assert!(DeployConfig::parse(&file("memory = 1024\n"), Path::new("/base")).is_err());
    }

    /// `[[policy.routes]]` with their defaults, sorted by name.
    #[test]
    fn routes() {
        let file = |routes: &str| {
            format!(
                "format = 5\n[agent]\nname = \"demo\"\ncommand = [\"x\"]\n[agent.image]\ntar = \"a.tar\"\n\
                 [policy]\naccess = \"public\"\n[policy.openshell]\nfile = \"/dev/null\"\n{routes}"
            )
        };
        let cfg = DeployConfig::parse(
            &file(
                "[[policy.routes]]\nname = \"term\"\nport = 7681\nwebsocket = true\nmax_sessions = 1\n\
                 [[policy.routes]]\nname = \"\"\nport = 8080\n\
                 [[policy.routes]]\nname = \"api\"\nport = 8080\nmax_request_bytes = 1024\n\
                 [[policy.routes]]\nname = \"ws\"\nport = 9000\nwebsocket = true\n",
            ),
            Path::new("/base"),
        )
        .unwrap();
        assert!(!cfg.policy.interactive);
        assert_eq!(
            cfg.policy.routes().unwrap(),
            [
                ServiceSpec::default_route(8080),
                ServiceSpec {
                    name: "api".into(),
                    port: 8080,
                    websocket: false,
                    max_request_bytes: 1024,
                    max_sessions: 0,
                },
                ServiceSpec {
                    name: "term".into(),
                    port: 7681,
                    websocket: true,
                    max_request_bytes: DEFAULT_ROUTE_REQUEST_BYTES,
                    max_sessions: 1,
                },
                ServiceSpec {
                    name: "ws".into(),
                    port: 9000,
                    websocket: true,
                    max_request_bytes: DEFAULT_ROUTE_REQUEST_BYTES,
                    max_sessions: DEFAULT_ROUTE_SESSIONS,
                },
            ]
        );
        // Refused: a name twice, no route, an unknown route key.
        for (routes, why) in [
            (
                "[[policy.routes]]\nname = \"a\"\nport = 1\n[[policy.routes]]\nname = \"a\"\nport = 2\n",
                "route \"a\" is declared twice",
            ),
            ("", "the agent has no route: add [[policy.routes]]"),
        ] {
            let cfg = DeployConfig::parse(&file(routes), Path::new("/base")).unwrap();
            let e = cfg.policy.routes().unwrap_err().to_string();
            assert!(e.contains(why), "{why}: {e}");
            assert!(cfg.to_plan(None, &test_owner()).is_err());
        }
        assert!(
            DeployConfig::parse(
                &file("[[policy.routes]]\nname = \"\"\nport = 1\nauth = \"strip\"\n"),
                Path::new("/base"),
            )
            .is_err()
        );
    }

    /// Deploy files of the earlier formats are refused with a hint at
    /// format 5, as is an unknown format number and format 4.
    #[test]
    fn earlier_formats_are_refused() {
        for (text, why) in [
            (
                "scenario = \"s1\"\nimage_tar = \"a.tar\"\n[sandbox]\nname = \"demo\"\n",
                "`scenario` is from an earlier deploy.toml format",
            ),
            (
                "access = \"private\"\nfinal_seal = true\n[[images]]\nname = \"a\"\ntar = \"a.tar\"\n",
                "`access` is from an earlier deploy.toml format",
            ),
            (
                "[[sandboxes]]\nname = \"demo\"\nimage = \"a\"\npolicy = \"p.yaml\"\ncommand = []\n",
                "`sandboxes` is from an earlier deploy.toml format",
            ),
            (
                "format = 3\n[agent]\nname = \"demo\"\n",
                "format 3 is not supported: this client reads format 5",
            ),
            ("[agent]\nname = \"demo\"\n", "no `format = 5`"),
            (
                "format = 4\n[agent]\nname = \"demo\"\n",
                "format 4 is not supported: this client reads format 5",
            ),
        ] {
            let e = format!(
                "{:#}",
                DeployConfig::parse(text, Path::new(".")).unwrap_err()
            );
            assert!(e.contains(why), "{why}: {e}");
            assert!(e.contains("format 5 starts with `format = 5`"), "{e}");
        }
    }

    #[test]
    fn bad_deploy_toml_is_refused() {
        let d = tmpdir();
        let literal = minimal("tar = \"a.tar\"").replace(
            "[policy.openshell]",
            "[[policy.providers]]\nname = \"gh\"\ntype = \"github\"\n\
             credentials = { GITHUB_TOKEN = \"ghp_literal\" }\n[policy.openshell]",
        );
        std::fs::write(d.join("deploy.toml"), literal).unwrap();
        let e = DeployConfig::load(&d.join("deploy.toml")).unwrap_err();
        assert!(format!("{e:#}").contains("secrets.toml"), "{e:#}");
        // Unknown keys anywhere, a missing table.
        for text in [
            format!("{}unknown = 1\n", minimal("tar = \"a.tar\"")),
            minimal("tar = \"a.tar\"").replace("[agent]\n", "[agent]\nimage_name = \"x\"\n"),
            minimal("tar = \"a.tar\"").replace("[policy]\n", "[policy]\ndisclosure = \"plain\"\n"),
            minimal("tar = \"a.tar\"").replace("[policy.openshell]\nfile = \"policy.yaml\"\n", ""),
        ] {
            assert!(
                DeployConfig::parse(&text, Path::new(".")).is_err(),
                "{text}"
            );
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// A deploy.toml error never quotes the file: a literal credential on a
    /// line that is not valid TOML, or in a value of the wrong type, does
    /// not reach the message, which names the line and column instead;
    /// an error about a key keeps its message, which names keys only.
    #[test]
    fn deploy_toml_errors_quote_no_value() {
        const SECRET: &str = "ghp_SECRETVALUE";
        let with_provider = |provider: &str| {
            minimal("tar = \"a.tar\"").replace(
                "[policy.openshell]",
                &format!("[[policy.providers]]\n{provider}\n[policy.openshell]"),
            )
        };
        let line_of = |text: &str| {
            text.lines()
                .position(|l| l.contains(SECRET))
                .map(|i| format!("(line {}, column ", i + 1))
                .unwrap()
        };
        for (text, why) in [
            (
                with_provider(&format!(
                    "name = \"gh\"\ntype = \"github\"\ncredentials = {{ GITHUB_TOKEN = {SECRET} }}"
                )),
                "not valid TOML",
            ),
            (
                with_provider(&format!(
                    "name = \"gh\"\ntype = \"github\"\ncredentials = \"{SECRET}\""
                )),
                "a value has the wrong type or form",
            ),
            (
                with_provider(&format!(
                    "name = \"gh\"\ntype = \"github\"\ncredentials = {{ GITHUB_TOKEN = \"{SECRET}\", X = 1 }}"
                )),
                "a value has the wrong type or form",
            ),
            (
                with_provider(&format!("name = \"gh\"\ntype = [\"{SECRET}\"]")),
                "a value has the wrong type or form",
            ),
        ] {
            let e = format!(
                "{:#}",
                DeployConfig::parse(&text, Path::new(".")).unwrap_err()
            );
            assert!(!e.contains("SECRETVALUE"), "{e}");
            assert!(e.starts_with(why) && e.contains(&line_of(&text)), "{e}");
        }
        let e = format!(
            "{:#}",
            DeployConfig::parse(
                &with_provider("name = \"gh\"\ntype = \"github\"\ntoken = \"x\""),
                Path::new(".")
            )
            .unwrap_err()
        );
        assert!(e.starts_with("unknown field `token`"), "{e}");
        assert!(e.contains("(line "), "{e}");
    }

    /// Image tars an example may name: the outputs of
    /// scripts/build-demo-agent.sh, scripts/build-pi-agent.sh,
    /// scripts/build-opencode-agent.sh and scripts/build-pi-terminal.sh.
    const EXAMPLE_TARS: [&str; 4] = [
        "../../out/images/demo-agent-vos1.tar",
        "../../out/images/pi-agent-vos1.tar",
        "../../out/images/opencode-agent-vos1.tar",
        "../../out/images/pi-terminal-vos1.tar",
    ];

    /// The examples' deploy files and the access mode each README relies
    /// on.
    const EXAMPLES: [(&str, AccessMode); 7] = [
        ("private-agent/deploy.toml", AccessMode::Restricted),
        ("public-service/deploy.toml", AccessMode::Public),
        ("allowlist-team/deploy.toml", AccessMode::Restricted),
        ("pi-agent/deploy.toml", AccessMode::Restricted),
        ("pi-agent/deploy-tasks.toml", AccessMode::Restricted),
        ("pi-terminal/deploy.toml", AccessMode::Restricted),
        ("opencode-agent/deploy.toml", AccessMode::Restricted),
    ];

    /// Every example deploy file parses as format 5, becomes a plan and
    /// passes the client's local checks: the request rules, the policy
    /// checks and the Landlock path rules over the policy text. Throwaway
    /// keys stand in for the caller `.pub` files the examples expect next
    /// to them, and a dummy value for each credential an example reads
    /// from the environment (`env:VAR`), given as a secrets file. An example
    /// may use another example's policy by relative path
    /// (`../pi-agent/policy.yaml`).
    #[test]
    fn examples_are_valid_deployments() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples");
        // A copy of the examples' files, so that the caller key files can
        // be created and relative paths between examples still resolve.
        let copy = tmpdir();
        for entry in std::fs::read_dir(&root).unwrap() {
            let dir = entry.unwrap().path();
            if !dir.is_dir() {
                continue;
            }
            let to = copy.join(dir.file_name().unwrap());
            std::fs::create_dir(&to).unwrap();
            for f in std::fs::read_dir(&dir).unwrap() {
                let f = f.unwrap().path();
                if f.is_file() {
                    std::fs::copy(&f, to.join(f.file_name().unwrap())).unwrap();
                }
            }
        }
        for (file, access) in EXAMPLES {
            let path = copy.join(file);
            let d = path.parent().unwrap();
            let table: toml::Table =
                toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            if let Some(tar) = table["agent"]["image"].get("tar") {
                let tar = tar.as_str().unwrap();
                assert!(
                    EXAMPLE_TARS.contains(&tar),
                    "{file}: {tar} is not a build output"
                );
            }
            let mut cfg = DeployConfig::load(&path).unwrap_or_else(|e| panic!("{file}: {e:#}"));
            // The examples name credentials only as `env:VAR`; this test
            // sets no environment variable.
            let mut secrets = SecretsFile::default();
            for p in &mut cfg.policy.providers {
                for (k, v) in std::mem::take(&mut p.credentials) {
                    assert!(v.starts_with("env:"), "{file}: {k}");
                    secrets
                        .providers
                        .entry(p.name.clone())
                        .or_default()
                        .insert(k, "vos-test-dummy".to_string());
                }
            }
            for c in &cfg.policy.callers {
                if c == OWNER_CALLER {
                    continue;
                }
                if parse_caller(c, d).is_err() {
                    assert!(
                        c.ends_with(".pub") && !d.join(c).exists(),
                        "{file}: caller {c}"
                    );
                    let public =
                        vopenshell_client::keys::generate(&d.join(format!("{c}.key"))).unwrap();
                    std::fs::write(d.join(c), vopenshell_client::keys::public_key_b64(&public))
                        .unwrap();
                }
            }
            let plan = cfg
                .to_plan(Some(&secrets), &test_owner())
                .unwrap_or_else(|e| panic!("{file}: {e:#}"));
            plan.check_local()
                .unwrap_or_else(|e| panic!("{file}: {e:#}"));
            assert_eq!(plan.access, access, "{file}: access mode");
        }
        std::fs::remove_dir_all(&copy).unwrap();
    }

    #[test]
    fn secrets_file_parse_and_mode_warning() {
        let d = tmpdir();
        let p = d.join("secrets.toml");
        std::fs::write(
            &p,
            "[providers.gh]\nGITHUB_TOKEN = \"x\"\nOTHER = \"supersecret\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        let (s, warn) = SecretsFile::load(&p).unwrap();
        assert!(warn.is_some());
        assert_eq!(s.providers["gh"]["GITHUB_TOKEN"], "x");
        assert!(!format!("{s:?}").contains("supersecret"));
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(SecretsFile::load(&p).unwrap().1.is_none());
        std::fs::write(&p, "GITHUB_TOKEN = \"supersecret\" oops").unwrap();
        let e = SecretsFile::load(&p).unwrap_err();
        assert!(!format!("{e:#}").contains("supersecret"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn enums() {
        assert_eq!(parse_access("restricted").unwrap(), AccessMode::Restricted);
        for old in ["private", "allowlist"] {
            let e = parse_access(old).unwrap_err().to_string();
            assert!(e.contains("is from format 4"), "{e}");
        }
        assert_eq!(parse_access("public").unwrap(), AccessMode::Public);
        for bad in ["s1", "s2", "Private", "allow-list", ""] {
            assert!(parse_access(bad).is_err(), "{bad}");
        }
    }
}
