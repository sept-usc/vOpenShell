// SPDX-License-Identifier: Apache-2.0

//! The deploy request (format v5), the owner signature, the secrets and the
//! image sources.
//!
//! A boot admits exactly one owner-signed [`DeployRequest`]: one image,
//! uploaded, and one sandbox that runs
//! it with every provider of the request attached. Normative formats:
//! - the request is canonical JSON of [`DeployRequest`] with `version`
//!   [`DEPLOY_REQUEST_VERSION`] (5). Every field is required on the wire;
//!   lists and maps may be empty but never absent. So
//!   `canonical(parse(x)) == x` for every accepted request, with one
//!   exception to "every field": [`SandboxSpec::resources`] is optional and
//!   omitted when absent (so a request without limits re-encodes byte for
//!   byte as before it existed; an explicit `null` is refused);
//! - `deploy_digest = SHA-256(canonical(request))`;
//! - the owner signs `"vopenshell.deploy.v5\0" || deploy_digest` with
//!   Ed25519 ([`deploy_signing_message`]); verifiers use `verify_strict`;
//! - header `x-vos-deploy` = base64(canonical([`SignedDeployRequest`]));
//! - header `x-vos-secrets` = base64(canonical([`DeploySecrets`])). Secrets
//!   are never logged and never put in the ledger;
//! - the HTTP body of the deploy is the image tar for
//!   [`ImageSource::Upload`], exactly `tar_size` bytes.
//!
//! The constants of this module are vOpenShell's own policy (the outer
//! layer, fixed by the release): one sandbox and one image per boot, the
//! image size ([`MAX_IMAGE_BYTES`]), at most [`MAX_CALLERS`] callers (in
//! restricted mode only), at most [`MAX_PROVIDERS`] provider,
//! [`MAX_SERVICES_PER_SANDBOX`] routes with their body and session limits,
//! and the command, environment and policy sizes. The nested OpenShell
//! sandbox policy ([`SandboxSpec::policy_yaml`]) is signed verbatim and
//! checked by `vopenshell-policy-check`.
//!
//! [`DeployRequest::validate`] checks every rule that needs only the request
//! itself. The rules that need the ledger (this boot, the OWNER_KEY access
//! mode and signature, deploy open) are in
//! [`crate::tracker::LedgerTracker`]; both run in
//! [`crate::admit::admit_check`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::bytes::{Base64Bytes, BootId, Digest32, b64_decode, b64_encode};
use crate::canonical::{from_canonical_slice, to_canonical_vec};
use crate::common::{AccessMode, DEPLOY_REQUEST_VERSION};
use crate::encoding::{domain, sha256};
use crate::error::{ProtocolError, Result};
use crate::keys::parse_public_key;

/// Maximum number of caller keys (restricted mode only).
pub const MAX_CALLERS: usize = 32;
/// Maximum number of callers, and so of sandboxes, of a per-caller
/// deployment ([`Isolation::PerCaller`]).
pub const MAX_PER_CALLER_SANDBOXES: usize = 8;
/// Maximum number of providers, attached to the sandbox: one, so that no
/// two providers can share an environment key, a token grant or a policy
/// rule key.
pub const MAX_PROVIDERS: usize = 1;
/// Maximum number of environment entries of the sandbox.
pub const MAX_ENV_ENTRIES: usize = 64;
/// Maximum size of one environment entry, key plus value, in bytes.
pub const MAX_ENV_ENTRY_BYTES: usize = 8 * 1024;
/// Maximum number of command arguments of the sandbox.
pub const MAX_COMMAND_ARGS: usize = 64;
/// Maximum size of one command argument, in bytes.
pub const MAX_COMMAND_ARG_BYTES: usize = 8 * 1024;
/// Maximum size of the sandbox's policy YAML.
pub const MAX_POLICY_YAML_BYTES: usize = 256 * 1024;
/// Maximum size of `canonical(request)`. Keeps ADMIT within its cap
/// ([`crate::ledger::MAX_ADMIT_BODY_BYTES`]) and the `x-vos-deploy` header
/// within the endpoint's header buffer.
pub const MAX_REQUEST_CANONICAL_BYTES: usize = 768 * 1024;
/// Maximum size of `canonical(secrets)`.
pub const MAX_SECRETS_CANONICAL_BYTES: usize = 256 * 1024;
/// Maximum size of the image, an upload's `tar_size`. `/var/lib/docker` is a 4 GiB tmpfs on the
/// appliance: an image that does not fit once loaded fails after ADMIT, a
/// FAULT.
pub const MAX_IMAGE_BYTES: u64 = 1024 * 1024 * 1024;
/// Maximum length of a sandbox name: upstream OpenShell's routable-name
/// limit (`MAX_ROUTABLE_NAME_LEN` in `openshell-server/src/grpc/mod.rs` at
/// the pinned commit). A longer name passes ADMIT and then fails at sandbox
/// creation, so it is refused here.
pub const MAX_SANDBOX_NAME_LEN: usize = 19;
/// Maximum length of a provider name (a DNS label).
pub const MAX_OBJECT_NAME_LEN: usize = 63;
/// Maximum length of a provider type.
pub const MAX_PROVIDER_TYPE_BYTES: usize = 64;
/// Maximum number of service routes of the sandbox.
pub const MAX_SERVICES_PER_SANDBOX: usize = 8;
/// Largest `max_request_bytes` of a service route: 1 GiB.
pub const MAX_ROUTE_REQUEST_BYTES: u64 = 1024 * 1024 * 1024;
/// `max_request_bytes` of a route when deploy.toml does not set it: 4 MiB,
/// the largest body the endpoint buffers before forwarding.
pub const DEFAULT_ROUTE_REQUEST_BYTES: u64 = 4 * 1024 * 1024;
/// Largest `max_sessions` of a service route.
pub const MAX_ROUTE_SESSIONS: u32 = 12;
/// `max_sessions` of a WebSocket route when deploy.toml does not set it.
pub const DEFAULT_ROUTE_SESSIONS: u32 = 4;
/// Smallest CPU limit of a sandbox, in millicores (0.01 CPUs). Docker's own
/// message names 0.01 CPUs as the lower end of its range, and the owner
/// asking for less is almost certainly a mistake (Docker 29.8.2 accepts
/// less, so this is stricter than Docker).
pub const MIN_SANDBOX_CPU_MILLIS: u32 = 10;
/// Largest CPU limit a request may declare, in millicores (1024 CPUs). The
/// controller also refuses, before ADMIT, a limit above the CPUs it can
/// use, which Docker refuses too.
pub const MAX_SANDBOX_CPU_MILLIS: u32 = 1_024_000;
/// Smallest memory limit of a sandbox: Docker refuses less than 6 MiB
/// (moby `linuxMinMemory`; checked against Docker 29.8.2).
pub const MIN_SANDBOX_MEMORY_BYTES: u64 = 6 * 1024 * 1024;
/// Largest memory limit a request may declare: 1 TiB, far above any
/// machine type of the appliance. It also keeps the value exact where
/// upstream's Docker driver parses the quantity as an `f64`.
pub const MAX_SANDBOX_MEMORY_BYTES: u64 = 1 << 40;

/// A credential provider (name and OpenShell type), attached to the
/// sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderRef {
    /// Provider name: a DNS label ([`validate_object_name`]), unique in the
    /// request.
    pub name: String,
    /// OpenShell provider type, for example `github`.
    #[serde(rename = "type")]
    pub provider_type: String,
}

/// Where the image comes from.
///
/// Wire form (externally tagged):
/// `{"upload":{"tar_sha256":"..","tar_size":N}}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ImageSource {
    /// A `docker save` tar uploaded as the deploy body.
    Upload {
        /// SHA-256 of the tar.
        tar_sha256: Digest32,
        /// Exact tar size in bytes, 1..=[`MAX_IMAGE_BYTES`].
        tar_size: u64,
    },
}

impl ImageSource {
    /// The size of the deploy body: `tar_size`.
    pub fn upload_len(&self) -> u64 {
        match self {
            ImageSource::Upload { tar_size, .. } => *tar_size,
        }
    }

    fn validate(&self) -> Result<()> {
        match self {
            ImageSource::Upload { tar_size, .. } => {
                if *tar_size == 0 || *tar_size > MAX_IMAGE_BYTES {
                    return Err(invalid(
                        "image",
                        format!("tar_size must be 1..={MAX_IMAGE_BYTES}, not {tar_size}"),
                    ));
                }
                Ok(())
            }
        }
    }
}

/// The sandbox to create.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxSpec {
    /// Sandbox name: lowercase letters, digits and single `-`, at most
    /// [`MAX_SANDBOX_NAME_LEN`] (19) characters, no leading or trailing
    /// `-`. The agent is reached at `/agent/<name>/`, and a named route at
    /// `/agent/<name>--<service>/`.
    pub name: String,
    /// OpenShell policy YAML, verbatim (the nested policy layer).
    pub policy_yaml: String,
    /// Command run in the sandbox (replaces the image entrypoint).
    pub command: Vec<String>,
    /// Non-secret environment variables.
    pub env: BTreeMap<String, String>,
    /// The sandbox's service routes, 1..=[`MAX_SERVICES_PER_SANDBOX`], with
    /// strictly increasing names (so the default route `""`, if declared,
    /// comes first). The endpoint routes nothing else to the sandbox.
    pub services: Vec<ServiceSpec>,
    /// The owner's signed declaration that callers of the sandbox get a
    /// terminal (direct command execution inside the sandbox, within its
    /// policy, not mediated by a model). The image defines what it serves,
    /// so nothing enforces this; it is shown as a declaration.
    pub interactive: bool,
    /// Optional: the owner-signed CPU and memory limits of the sandbox's
    /// workload container. The controller passes them to
    /// `openshell sandbox create --cpu --memory`, which upstream's Docker
    /// driver applies as the container's `NanoCpus` and `Memory`; READBACK
    /// records what Docker reports. Omitted when absent, so a request
    /// without limits re-encodes byte for byte as before this field
    /// existed; an explicit `null` is refused (it does not re-encode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<SandboxResources>,
}

/// The owner-signed resource limits of one sandbox.
///
/// Each limit is optional, but a `resources` object names at least one
/// ([`DeployRequest::validate`]). Integers only: canonical JSON records no
/// floats, and integers pass to upstream unchanged (`<n>m` millicores,
/// plain bytes), so nothing is rounded on the way to Docker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxResources {
    /// CPU limit in millicores (1000 = one CPU),
    /// [`MIN_SANDBOX_CPU_MILLIS`]..=[`MAX_SANDBOX_CPU_MILLIS`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_millis: Option<u32>,
    /// Memory limit in bytes,
    /// [`MIN_SANDBOX_MEMORY_BYTES`]..=[`MAX_SANDBOX_MEMORY_BYTES`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_bytes: Option<u64>,
}

impl SandboxResources {
    /// The `HostConfig.NanoCpus` Docker reports for this limit: millicores
    /// times 10^6, as upstream's Docker driver converts `<n>m`; 0 (no
    /// limit) when no CPU limit is declared.
    pub fn nano_cpus(&self) -> i64 {
        self.cpu_millis
            .map_or(0, |m| i64::from(m).saturating_mul(1_000_000))
    }

    /// The `HostConfig.Memory` Docker reports for this limit, in bytes; 0
    /// (no limit) when no memory limit is declared.
    pub fn memory(&self) -> i64 {
        self.memory_bytes
            .map_or(0, |b| i64::try_from(b).unwrap_or(i64::MAX))
    }

    /// The value of `openshell sandbox create --cpu`: `<n>m`, which
    /// upstream's Docker driver converts to `NanoCpus` with integer
    /// arithmetic.
    pub fn cli_cpu(&self) -> Option<String> {
        self.cpu_millis.map(|m| format!("{m}m"))
    }

    /// The value of `openshell sandbox create --memory`: plain bytes.
    pub fn cli_memory(&self) -> Option<String> {
        self.memory_bytes.map(|b| b.to_string())
    }

    /// A short description for logs and claim details, for example
    /// `CPU 1500 millicores, memory 536870912 bytes (512 MiB)`.
    pub fn describe(&self) -> String {
        let cpu = self.cpu_millis.map_or_else(
            || "CPU not limited".to_string(),
            |m| format!("CPU {m} millicores"),
        );
        let memory = self.memory_bytes.map_or_else(
            || "memory not limited".to_string(),
            |b| format!("memory {b} bytes ({})", format_binary_bytes(b)),
        );
        format!("{cpu}, {memory}")
    }
}

/// `n` bytes in the largest binary unit (KiB to TiB) that divides it
/// exactly, else in bytes.
pub fn format_binary_bytes(n: u64) -> String {
    for (unit, size) in [
        ("TiB", 1u64 << 40),
        ("GiB", 1 << 30),
        ("MiB", 1 << 20),
        ("KiB", 1 << 10),
    ] {
        if n >= size && n.is_multiple_of(size) {
            return format!("{} {unit}", n / size);
        }
    }
    format!("{n} bytes")
}

/// One service route of the sandbox. Every field is required on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceSpec {
    /// Route name: `""` for the default route `/agent/<sandbox>/`;
    /// otherwise a name of the sandbox-name form ([`is_sandbox_name`]: at
    /// most 19 of `[a-z0-9-]`, no leading, trailing or doubled `-`), reached
    /// at `/agent/<sandbox>--<name>/`. Upstream's service names follow the
    /// same rule.
    pub name: String,
    /// The sandbox port the route forwards to, 1-65535. Several routes may
    /// name the same port.
    pub port: u16,
    /// WebSocket upgrades are accepted on this route.
    pub websocket: bool,
    /// Largest request body the endpoint forwards on this route,
    /// 1..=[`MAX_ROUTE_REQUEST_BYTES`] (deploy.toml default
    /// [`DEFAULT_ROUTE_REQUEST_BYTES`]).
    pub max_request_bytes: u64,
    /// Most WebSocket sessions open on this route at once,
    /// 0..=[`MAX_ROUTE_SESSIONS`] (deploy.toml default
    /// [`DEFAULT_ROUTE_SESSIONS`] with `websocket`); 0 when `websocket` is
    /// false.
    pub max_sessions: u32,
}

impl ServiceSpec {
    /// The default route to `port`: plain HTTP, request bodies up to
    /// [`DEFAULT_ROUTE_REQUEST_BYTES`].
    pub fn default_route(port: u16) -> Self {
        Self {
            name: String::new(),
            port,
            websocket: false,
            max_request_bytes: DEFAULT_ROUTE_REQUEST_BYTES,
            max_sessions: 0,
        }
    }

    /// True for the default route (`/agent/<sandbox>/`).
    pub fn is_default(&self) -> bool {
        self.name.is_empty()
    }
}

impl SandboxSpec {
    /// The route named `name` (`""` = the default route), if declared.
    pub fn route(&self, name: &str) -> Option<&ServiceSpec> {
        self.services.iter().find(|r| r.name == name)
    }
}

/// The owner's deploy request. Contains no secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeployRequest {
    /// Format version: [`DEPLOY_REQUEST_VERSION`] (5).
    pub version: u32,
    /// Boot ID from the verified evidence; binds the request to one boot.
    pub boot_id: BootId,
    /// Access mode; must equal the OWNER_KEY access mode.
    pub access: AccessMode,
    /// Raw 32-byte Ed25519 caller keys: in restricted mode 1..=[`MAX_CALLERS`],
    /// everyone who may call (the owner key only if listed here); empty in
    /// public mode. They become effective once CLOSED is recorded.
    pub callers: Vec<Base64Bytes>,
    /// The image.
    pub image: ImageSource,
    /// Providers, at most [`MAX_PROVIDERS`], all attached to the sandbox.
    /// Their credentials travel in [`DeploySecrets`].
    pub providers: Vec<ProviderRef>,
    /// The sandbox: the only one, or with [`Isolation::PerCaller`] the
    /// template of every caller's sandbox.
    pub sandbox: SandboxSpec,
    /// Optional: how callers are isolated. Absent: one sandbox that every
    /// caller reaches (and a request without the field re-encodes byte for
    /// byte as before it existed; an explicit `null` is refused).
    /// [`Isolation::PerCaller`]: one sandbox per caller key
    /// ([`DeployRequest::sandbox_names`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isolation: Option<Isolation>,
}

/// How the callers of a deployment are isolated from each other
/// ([`DeployRequest::isolation`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Isolation {
    /// One sandbox per caller key, all from [`DeployRequest::sandbox`]:
    /// caller `i` (1-based, in request order) gets sandbox `<name>-<i>`
    /// and is the only key routed to it. Restricted mode only, at most
    /// [`MAX_PER_CALLER_SANDBOXES`] callers. The unit is a key, not a
    /// person.
    PerCaller,
}

fn invalid(what: &'static str, reason: impl Into<String>) -> ProtocolError {
    ProtocolError::Invalid {
        what,
        reason: reason.into(),
    }
}

/// Checks a sandbox name (see [`SandboxSpec::name`]).
pub fn validate_sandbox_name(name: &str) -> Result<()> {
    if !is_sandbox_name(name) {
        return Err(invalid(
            "sandbox name",
            format!(
                "{name:?}: use 1-{MAX_SANDBOX_NAME_LEN} of [a-z0-9-], no leading, trailing or doubled '-'"
            ),
        ));
    }
    Ok(())
}

/// Longest sandbox name of a per-caller request: room for `-<n>` with
/// n <= [`MAX_PER_CALLER_SANDBOXES`] (one digit).
pub const MAX_PER_CALLER_TEMPLATE_NAME_LEN: usize = MAX_SANDBOX_NAME_LEN - 2;
const _: () = assert!(MAX_PER_CALLER_SANDBOXES <= 9);

/// The name of caller `i`'s sandbox (1-based) in a per-caller deployment
/// whose template is named `template`.
pub fn per_caller_sandbox_name(template: &str, i: usize) -> String {
    format!("{template}-{i}")
}

/// True for a valid sandbox name (see [`SandboxSpec::name`]). Byte-exact:
/// nothing is decoded first.
pub fn is_sandbox_name(name: &str) -> bool {
    let ok_chars = name
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    !name.is_empty()
        && name.len() <= MAX_SANDBOX_NAME_LEN
        && ok_chars
        && !name.starts_with('-')
        && !name.ends_with('-')
        && !name.contains("--")
}

/// True for a valid provider name: `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`
/// (a DNS label).
pub fn is_object_name(name: &str) -> bool {
    let b = name.as_bytes();
    let alnum = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    !b.is_empty()
        && b.len() <= MAX_OBJECT_NAME_LEN
        && alnum(&b[0])
        && alnum(&b[b.len() - 1])
        && b.iter().all(|c| alnum(c) || *c == b'-')
}

/// Checks a provider name ([`is_object_name`]).
pub fn validate_object_name(what: &'static str, name: &str) -> Result<()> {
    if !is_object_name(name) {
        return Err(invalid(
            what,
            format!(
                "{name:?}: use 1-{MAX_OBJECT_NAME_LEN} of [a-z0-9-], starting and ending with a letter or digit"
            ),
        ));
    }
    Ok(())
}

/// True for a portable environment variable name: `[A-Za-z_][A-Za-z0-9_]*`.
pub fn is_env_name(key: &str) -> bool {
    let mut bytes = key.bytes();
    match bytes.next() {
        Some(b) if b.is_ascii_alphabetic() || b == b'_' => {}
        _ => return false,
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Reserved key prefix of the network rule a provider adds to the effective
/// policy (upstream `PROVIDER_RULE_NAME_PREFIX`).
pub const PROVIDER_RULE_PREFIX: &str = "_provider_";

/// The effective-policy key upstream OpenShell gives the network rule of
/// provider `name` (`provider_rule_name` in
/// `crates/openshell-policy/src/compose.rs` at the pinned commit): ASCII
/// letters, digits and `_` lowercased, every other character `_`, leading
/// and trailing `_` trimmed, `unnamed` if nothing is left, prefixed with
/// [`PROVIDER_RULE_PREFIX`]. Upstream adds a numeric suffix only when two
/// providers of one sandbox get the same key; a deployment has at most one
/// provider, so its rule has exactly this key.
pub fn provider_rule_key(name: &str) -> String {
    let sanitized: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    let sanitized = sanitized.trim_matches('_');
    if sanitized.is_empty() {
        format!("{PROVIDER_RULE_PREFIX}unnamed")
    } else {
        format!("{PROVIDER_RULE_PREFIX}{sanitized}")
    }
}

fn check_command(args: &[String]) -> Result<()> {
    if args.is_empty() || args[0].is_empty() {
        return Err(invalid("command", "empty"));
    }
    if args.len() > MAX_COMMAND_ARGS {
        return Err(invalid(
            "command",
            format!("{} arguments, limit is {MAX_COMMAND_ARGS}", args.len()),
        ));
    }
    for a in args {
        if a.len() > MAX_COMMAND_ARG_BYTES {
            return Err(invalid(
                "command",
                format!("an argument is longer than {MAX_COMMAND_ARG_BYTES} bytes"),
            ));
        }
        if a.contains('\0') {
            return Err(invalid("command", "NUL byte"));
        }
    }
    Ok(())
}

fn check_env(env: &BTreeMap<String, String>) -> Result<()> {
    if env.len() > MAX_ENV_ENTRIES {
        return Err(invalid(
            "env",
            format!("{} entries, limit is {MAX_ENV_ENTRIES}", env.len()),
        ));
    }
    for (k, v) in env {
        if !is_env_name(k) {
            return Err(invalid("env", format!("bad variable name {k:?}")));
        }
        if k.len() + v.len() > MAX_ENV_ENTRY_BYTES {
            return Err(invalid(
                "env",
                format!("{k} is longer than {MAX_ENV_ENTRY_BYTES} bytes"),
            ));
        }
        if v.contains('\0') {
            return Err(invalid("env", format!("NUL byte in {k}")));
        }
    }
    Ok(())
}

fn check_policy_yaml(yaml: &str) -> Result<()> {
    if yaml.trim().is_empty() {
        return Err(invalid("policy_yaml", "empty"));
    }
    if yaml.len() > MAX_POLICY_YAML_BYTES {
        return Err(ProtocolError::SizeLimit {
            what: "policy_yaml",
            actual: yaml.len(),
            limit: MAX_POLICY_YAML_BYTES,
        });
    }
    // Canonical JSON writes other C0 characters as six-byte escapes, which
    // would break the size budget; YAML does not need them.
    if yaml
        .chars()
        .any(|c| (c as u32) < 0x20 && c != '\n' && c != '\t')
    {
        return Err(invalid(
            "policy_yaml",
            "control character other than newline or tab",
        ));
    }
    Ok(())
}

/// The resource limits of a sandbox ([`SandboxSpec::resources`]): when
/// present, at least one limit, each within its bounds.
fn check_resources(s: &SandboxSpec) -> Result<()> {
    let Some(r) = &s.resources else {
        return Ok(());
    };
    if r.cpu_millis.is_none() && r.memory_bytes.is_none() {
        return Err(invalid(
            "resources",
            format!(
                "of {} name no limit; set cpu_millis, memory_bytes or both, or leave resources out",
                s.name
            ),
        ));
    }
    if let Some(m) = r.cpu_millis
        && !(MIN_SANDBOX_CPU_MILLIS..=MAX_SANDBOX_CPU_MILLIS).contains(&m)
    {
        return Err(invalid(
            "resources",
            format!(
                "cpu_millis of {} is {m}, it must be {MIN_SANDBOX_CPU_MILLIS}..={MAX_SANDBOX_CPU_MILLIS}",
                s.name
            ),
        ));
    }
    if let Some(b) = r.memory_bytes
        && !(MIN_SANDBOX_MEMORY_BYTES..=MAX_SANDBOX_MEMORY_BYTES).contains(&b)
    {
        return Err(invalid(
            "resources",
            format!(
                "memory_bytes of {} is {b}, it must be {MIN_SANDBOX_MEMORY_BYTES}..={MAX_SANDBOX_MEMORY_BYTES}",
                s.name
            ),
        ));
    }
    Ok(())
}

/// The route rules of [`SandboxSpec::services`] and [`ServiceSpec`].
fn check_routes(s: &SandboxSpec) -> Result<()> {
    let services = &s.services;
    if services.is_empty() || services.len() > MAX_SERVICES_PER_SANDBOX {
        return Err(invalid(
            "services",
            format!(
                "sandbox {} declares {} services, it must declare 1-{MAX_SERVICES_PER_SANDBOX}",
                s.name,
                services.len()
            ),
        ));
    }
    for r in services {
        if !r.name.is_empty() && !is_sandbox_name(&r.name) {
            return Err(invalid(
                "service name",
                format!(
                    "{:?} of sandbox {}: use \"\" for the default route, or 1-{MAX_SANDBOX_NAME_LEN} of [a-z0-9-], no leading, trailing or doubled '-'",
                    r.name, s.name
                ),
            ));
        }
        let shown = if r.name.is_empty() { "\"\"" } else { &r.name };
        if r.port == 0 {
            return Err(invalid(
                "services",
                format!("port of service {shown} of {} must be 1-65535", s.name),
            ));
        }
        if r.max_request_bytes == 0 || r.max_request_bytes > MAX_ROUTE_REQUEST_BYTES {
            return Err(invalid(
                "services",
                format!(
                    "max_request_bytes of service {shown} of {} must be 1..={MAX_ROUTE_REQUEST_BYTES}",
                    s.name
                ),
            ));
        }
        if r.max_sessions > MAX_ROUTE_SESSIONS {
            return Err(invalid(
                "services",
                format!(
                    "max_sessions of service {shown} of {} must be 0..={MAX_ROUTE_SESSIONS}",
                    s.name
                ),
            ));
        }
        if !r.websocket && r.max_sessions != 0 {
            return Err(invalid(
                "services",
                format!(
                    "service {shown} of {} takes no WebSocket sessions, so max_sessions must be 0",
                    s.name
                ),
            ));
        }
    }
    if services.windows(2).any(|w| w[0].name >= w[1].name) {
        return Err(invalid(
            "services",
            format!(
                "the service names of {} must be distinct and sorted (\"\" first)",
                s.name
            ),
        ));
    }
    Ok(())
}

impl DeployRequest {
    /// The provider named `name`.
    pub fn provider(&self, name: &str) -> Option<&ProviderRef> {
        self.providers.iter().find(|p| p.name == name)
    }

    /// Structural validation of everything the request alone determines.
    /// The client, endpoint, controller, attestd (through
    /// [`crate::events::EventBody::from_event`]) and the verifier all call
    /// it; the rules that need the ledger are in
    /// [`crate::tracker::LedgerTracker`].
    pub fn validate(&self) -> Result<()> {
        if self.version != DEPLOY_REQUEST_VERSION {
            return Err(invalid(
                "deploy request",
                format!(
                    "unsupported version {} (expected {DEPLOY_REQUEST_VERSION})",
                    self.version
                ),
            ));
        }
        self.validate_callers()?;
        self.image.validate()?;
        self.validate_providers()?;
        self.validate_sandbox()?;
        self.validate_isolation()?;
        let size = self.canonical_bytes()?.len();
        if size > MAX_REQUEST_CANONICAL_BYTES {
            return Err(ProtocolError::SizeLimit {
                what: "canonical deploy request",
                actual: size,
                limit: MAX_REQUEST_CANONICAL_BYTES,
            });
        }
        Ok(())
    }

    fn validate_callers(&self) -> Result<()> {
        if !self.access.allows_callers() {
            if self.callers.is_empty() {
                return Ok(());
            }
            return Err(invalid(
                "callers",
                format!("access mode {} takes no callers", self.access),
            ));
        }
        if self.callers.is_empty() {
            return Err(invalid(
                "callers",
                "restricted mode needs at least one caller (list the owner key for an owner-only deployment)",
            ));
        }
        if self.callers.len() > MAX_CALLERS {
            return Err(invalid(
                "callers",
                format!("{} keys, limit is {MAX_CALLERS}", self.callers.len()),
            ));
        }
        let mut seen = BTreeSet::new();
        for c in &self.callers {
            parse_public_key("caller key", c.as_slice())?;
            if !seen.insert(c.as_slice()) {
                return Err(invalid("callers", "duplicate caller key"));
            }
        }
        Ok(())
    }

    fn validate_providers(&self) -> Result<()> {
        if self.providers.len() > MAX_PROVIDERS {
            return Err(invalid(
                "providers",
                format!(
                    "{} providers, limit is {MAX_PROVIDERS}",
                    self.providers.len()
                ),
            ));
        }
        for p in &self.providers {
            validate_object_name("provider name", &p.name)?;
            let t = &p.provider_type;
            if t.is_empty()
                || t.len() > MAX_PROVIDER_TYPE_BYTES
                || !t
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            {
                return Err(invalid(
                    "providers",
                    format!(
                        "type of {} must be 1-{MAX_PROVIDER_TYPE_BYTES} of [A-Za-z0-9._-]",
                        p.name
                    ),
                ));
            }
        }
        Ok(())
    }

    fn validate_sandbox(&self) -> Result<()> {
        let s = &self.sandbox;
        validate_sandbox_name(&s.name)?;
        check_policy_yaml(&s.policy_yaml)?;
        check_command(&s.command)?;
        check_env(&s.env)?;
        check_resources(s)?;
        check_routes(s)
    }

    fn validate_isolation(&self) -> Result<()> {
        let Some(Isolation::PerCaller) = self.isolation else {
            return Ok(());
        };
        if self.access != AccessMode::Restricted {
            return Err(invalid(
                "isolation",
                "per_caller needs restricted access (the callers' keys pick their sandboxes)",
            ));
        }
        let n = self.callers.len();
        if n > MAX_PER_CALLER_SANDBOXES {
            return Err(invalid(
                "isolation",
                format!("per_caller with {n} callers, limit is {MAX_PER_CALLER_SANDBOXES}"),
            ));
        }
        let s = &self.sandbox;
        if s.name.len() > MAX_PER_CALLER_TEMPLATE_NAME_LEN {
            return Err(invalid(
                "isolation",
                format!(
                    "per_caller sandbox name {:?} is longer than {MAX_PER_CALLER_TEMPLATE_NAME_LEN} bytes (room for -<n>)",
                    s.name
                ),
            ));
        }
        match s.resources {
            Some(SandboxResources {
                cpu_millis: Some(_),
                memory_bytes: Some(_),
            }) => {}
            _ => {
                return Err(invalid(
                    "isolation",
                    format!(
                        "per_caller needs both cpu_millis and memory_bytes for {} (the machine must fit every sandbox)",
                        s.name
                    ),
                ));
            }
        }
        let need = crate::tracker::readback_bound_for(self);
        let cap = crate::ledger::MAX_READBACK_BODY_BYTES as u64;
        if need > cap {
            return Err(invalid(
                "isolation",
                format!(
                    "the read-back of {n} sandboxes can need {need} bytes, over the {cap}-byte READBACK cap; use fewer callers or a smaller policy"
                ),
            ));
        }
        Ok(())
    }

    /// True for [`Isolation::PerCaller`].
    pub fn is_per_caller(&self) -> bool {
        self.isolation == Some(Isolation::PerCaller)
    }

    /// The names of the sandboxes the request creates, in order: the
    /// sandbox's name, or with [`Isolation::PerCaller`] `<name>-<i>` for
    /// caller `i` = 1..=N (in request order).
    pub fn sandbox_names(&self) -> Vec<String> {
        if self.is_per_caller() {
            (1..=self.callers.len())
                .map(|i| per_caller_sandbox_name(&self.sandbox.name, i))
                .collect()
        } else {
            vec![self.sandbox.name.clone()]
        }
    }

    /// With [`Isolation::PerCaller`], the name of the sandbox of caller
    /// `key`; `None` for a key the request does not list, and always
    /// `None` without per-caller isolation.
    pub fn sandbox_of(&self, key: &[u8]) -> Option<String> {
        if !self.is_per_caller() {
            return None;
        }
        self.callers
            .iter()
            .position(|c| c.as_slice() == key)
            .map(|i| per_caller_sandbox_name(&self.sandbox.name, i + 1))
    }

    /// Canonical JSON bytes.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        to_canonical_vec(self)
    }

    /// `SHA-256(canonical(request))`.
    pub fn digest(&self) -> Result<Digest32> {
        Ok(sha256(&self.canonical_bytes()?))
    }
}

/// `SHA-256(canonical(request))`.
pub fn deploy_digest(request: &DeployRequest) -> Result<Digest32> {
    request.digest()
}

/// The bytes the owner signs: `"vopenshell.deploy.v5\0" || deploy_digest`.
pub fn deploy_signing_message(request: &DeployRequest) -> Result<Vec<u8>> {
    let digest = request.digest()?;
    let mut msg = Vec::with_capacity(domain::DEPLOY.len() + 32);
    msg.extend_from_slice(domain::DEPLOY);
    msg.extend_from_slice(&digest.0);
    Ok(msg)
}

/// A deploy request with the owner's Ed25519 signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedDeployRequest {
    /// The request.
    pub request: DeployRequest,
    /// 64-byte Ed25519 signature over [`deploy_signing_message`].
    pub signature_b64: Base64Bytes,
}

impl SignedDeployRequest {
    /// Encodes the `x-vos-deploy` header value.
    pub fn to_header(&self) -> Result<String> {
        Ok(b64_encode(&to_canonical_vec(self)?))
    }

    /// Decodes an `x-vos-deploy` header value. The JSON must be canonical.
    /// Does not verify the signature or validate the request.
    pub fn from_header(value: &str) -> Result<Self> {
        let bytes = b64_decode(value)?;
        let parsed: Self = from_canonical_slice(&bytes)?;
        if parsed.signature_b64.len() != 64 {
            return Err(ProtocolError::Length {
                what: "deploy signature",
                expected: 64,
                actual: parsed.signature_b64.len(),
            });
        }
        Ok(parsed)
    }
}

/// Secrets sent alongside a deploy request. Never logged; `Debug` shows
/// only provider and credential names.
///
/// `provider_credentials` is required on the wire.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct DeploySecrets {
    /// Provider name -> credential variable -> value, only for providers of
    /// the request.
    pub provider_credentials: BTreeMap<String, BTreeMap<String, String>>,
}

impl fmt::Debug for DeploySecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: BTreeMap<&str, Vec<&str>> = self
            .provider_credentials
            .iter()
            .map(|(p, kv)| (p.as_str(), kv.keys().map(String::as_str).collect()))
            .collect();
        f.debug_struct("DeploySecrets")
            .field("provider_credentials", &names)
            .finish()
    }
}

impl DeploySecrets {
    /// Encodes the `x-vos-secrets` header value.
    pub fn to_header(&self) -> Result<String> {
        Ok(b64_encode(&to_canonical_vec(self)?))
    }

    /// Decodes an `x-vos-secrets` header value. The JSON must be canonical:
    /// exactly the canonical JSON of the secrets it decodes to.
    ///
    /// No copy of the secrets is left behind: the decoded JSON is held in a
    /// buffer zeroized when dropped (on every path), the secrets are parsed
    /// from it directly, and the canonical check compares the input with
    /// the encoding as it is written ([`DeploySecrets::canonical_len`]
    /// measures it the same way), without building it. Secrets that fail
    /// the check are zeroized. What remains is serde_json's own buffer for
    /// a string with escapes and the parts of a value whose parse failed.
    pub fn from_header(value: &str) -> Result<Self> {
        let json = b64_decode_zeroizing(value)?;
        let mut parsed: Self = serde_json::from_slice(&json)?;
        let mut rest = Compare(&json);
        if parsed.write_canonical(&mut rest).is_err() || !rest.0.is_empty() {
            parsed.zeroize();
            return Err(ProtocolError::NotTypedCanonical("DeploySecrets"));
        }
        Ok(parsed)
    }

    /// The length of the canonical JSON of the secrets, counted as it is
    /// written, without building it (so without a copy of the secrets).
    pub fn canonical_len(&self) -> Result<usize> {
        let mut count = Count(0);
        self.write_canonical(&mut count)
            .map_err(|e| invalid("secrets", e.to_string()))?;
        Ok(count.0)
    }

    /// Writes the canonical JSON of the secrets, byte for byte what
    /// [`to_canonical_vec`] makes of them, to `w` piece by piece: names and
    /// values go straight from the maps to `w` (escaped as serde_json
    /// escapes them).
    fn write_canonical<W: io::Write>(&self, w: &mut W) -> io::Result<()> {
        // Every field, so that a new one cannot be left out here.
        let Self {
            provider_credentials,
        } = self;
        let text = |w: &mut W, s: &str| serde_json::to_writer(&mut *w, s).map_err(io::Error::from);
        // Members in key order; a `BTreeMap` iterates its keys in byte
        // order, which is the canonical order.
        w.write_all(b"{\"provider_credentials\":{")?;
        for (i, (provider, creds)) in provider_credentials.iter().enumerate() {
            if i > 0 {
                w.write_all(b",")?;
            }
            text(w, provider)?;
            w.write_all(b":{")?;
            for (j, (name, value)) in creds.iter().enumerate() {
                if j > 0 {
                    w.write_all(b",")?;
                }
                text(w, name)?;
                w.write_all(b":")?;
                text(w, value)?;
            }
            w.write_all(b"}")?;
        }
        w.write_all(b"}")?;
        w.write_all(b"}")
    }

    /// Checks the secrets against `request`:
    /// - canonical size at most [`MAX_SECRETS_CANONICAL_BYTES`];
    /// - credentials only for providers of the request, with portable
    ///   variable names and non-empty values without NUL.
    pub fn validate_for(&self, request: &DeployRequest) -> Result<()> {
        // Counted, not built: building it would copy every secret.
        let size = self.canonical_len()?;
        if size > MAX_SECRETS_CANONICAL_BYTES {
            return Err(ProtocolError::SizeLimit {
                what: "canonical deploy secrets",
                actual: size,
                limit: MAX_SECRETS_CANONICAL_BYTES,
            });
        }
        for (name, creds) in &self.provider_credentials {
            if request.provider(name).is_none() {
                return Err(invalid(
                    "secrets",
                    format!("credentials for {name}, which is not a provider of the request"),
                ));
            }
            for (k, v) in creds {
                if !is_env_name(k) {
                    return Err(invalid(
                        "secrets",
                        format!("provider {name}: bad credential name {k:?}"),
                    ));
                }
                if v.is_empty() || v.contains('\0') {
                    return Err(invalid(
                        "secrets",
                        format!("provider {name}: credential {k} is empty or contains NUL"),
                    ));
                }
            }
        }
        Ok(())
    }
}

impl Zeroize for DeploySecrets {
    /// Overwrites every provider name, credential name and value with
    /// zeros, and empties the secrets.
    fn zeroize(&mut self) {
        self.clear_values_in_place();
        // A key cannot be changed in place; moved out, its text is
        // overwritten where it is stored.
        for (mut provider, creds) in std::mem::take(&mut self.provider_credentials) {
            provider.zeroize();
            for (mut name, _) in creds {
                name.zeroize();
            }
        }
    }
}

impl DeploySecrets {
    /// Overwrites every value where the secrets store it, before anything
    /// is moved or dropped.
    fn clear_values_in_place(&mut self) {
        for creds in self.provider_credentials.values_mut() {
            for value in creds.values_mut() {
                value.zeroize();
            }
        }
    }
}

/// Decodes standard padded base64 (as strictly as [`b64_decode`]) into a
/// buffer that is zeroized when dropped, also when decoding fails half way.
fn b64_decode_zeroizing(s: &str) -> Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::new());
    // One allocation, made before anything is decoded into it.
    STANDARD
        .decode_vec(s, &mut out)
        .map_err(|e| ProtocolError::Base64(e.to_string()))?;
    Ok(out)
}

/// Counts the bytes written to it.
struct Count(usize);

impl io::Write for Count {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.0 = self.0.saturating_add(b.len());
        Ok(b.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Compares the bytes written to it with the rest of the bytes it holds,
/// consuming them; fails at the first difference.
struct Compare<'a>(&'a [u8]);

impl io::Write for Compare<'_> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        match self.0.strip_prefix(b) {
            Some(rest) => {
                self.0 = rest;
                Ok(b.len())
            }
            None => Err(io::Error::other("not the canonical encoding")),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Parses a Docker image ID or digest of the form `sha256:<64 lowercase hex>`.
pub fn parse_sha256_ref(s: &str) -> Result<Digest32> {
    let hex = s
        .strip_prefix("sha256:")
        .ok_or_else(|| invalid("image id", "expected the sha256: prefix"))?;
    Digest32::from_hex(hex)
}

/// Formats a digest as `sha256:<hex>`.
pub fn format_sha256_ref(d: &Digest32) -> String {
    format!("sha256:{}", d.to_hex())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::keys::tests::public_key;

    /// A sandbox with the default route to 8080 and a WebSocket route
    /// `term` to 7681 with one session, interactive.
    pub(crate) fn sample_sandbox(name: &str) -> SandboxSpec {
        SandboxSpec {
            name: name.into(),
            policy_yaml: "version: 1\n".into(),
            command: vec![
                "python3".into(),
                "-m".into(),
                "http.server".into(),
                "8080".into(),
            ],
            env: BTreeMap::from([("LOG_LEVEL".to_string(), "info".to_string())]),
            services: vec![
                ServiceSpec::default_route(8080),
                ServiceSpec {
                    name: "term".into(),
                    port: 7681,
                    websocket: true,
                    max_request_bytes: DEFAULT_ROUTE_REQUEST_BYTES,
                    max_sessions: 1,
                },
            ],
            interactive: true,
            resources: None,
        }
    }

    /// A valid request: an uploaded image, provider `gh`, sandbox `demo`.
    pub(crate) fn sample_request() -> DeployRequest {
        DeployRequest {
            version: DEPLOY_REQUEST_VERSION,
            boot_id: BootId([0x11; 16]),
            access: AccessMode::Public,
            callers: vec![],
            image: ImageSource::Upload {
                tar_sha256: Digest32([0x77; 32]),
                tar_size: 1024,
            },
            providers: vec![ProviderRef {
                name: "gh".into(),
                provider_type: "github".into(),
            }],
            sandbox: sample_sandbox("demo"),
            isolation: None,
        }
    }

    fn refused(r: &DeployRequest, want: &str) {
        let e = r.validate().unwrap_err().to_string();
        assert!(e.contains(want), "want {want:?} in {e:?}");
    }

    #[test]
    fn canonical_request_text_and_roundtrip() {
        let req = sample_request();
        req.validate().unwrap();
        let s = String::from_utf8(req.canonical_bytes().unwrap()).unwrap();
        let expected = concat!(
            r#"{"access":"public","boot_id":"11111111111111111111111111111111","callers":[],"#,
            r#""image":{"upload":{"tar_sha256":"7777777777777777777777777777777777777777777777777777777777777777","tar_size":1024}},"#,
            r#""providers":[{"name":"gh","type":"github"}],"#,
            r#""sandbox":{"command":["python3","-m","http.server","8080"],"env":{"LOG_LEVEL":"info"},"#,
            r#""interactive":true,"name":"demo","policy_yaml":"version: 1\n","services":["#,
            r#"{"max_request_bytes":4194304,"max_sessions":0,"name":"","port":8080,"websocket":false},"#,
            r#"{"max_request_bytes":4194304,"max_sessions":1,"name":"term","port":7681,"websocket":true}]},"#,
            r#""version":5}"#
        );
        assert_eq!(s, expected);
        let msg = deploy_signing_message(&req).unwrap();
        assert_eq!(&msg[..21], b"vopenshell.deploy.v5\0");
        assert_eq!(&msg[21..], &sha256(expected.as_bytes()).0);
        // canonical(parse(x)) == x.
        let back: DeployRequest = from_canonical_slice(expected.as_bytes()).unwrap();
        assert_eq!(back, req);
        assert_eq!(back.canonical_bytes().unwrap(), expected.as_bytes());
    }

    #[test]
    fn every_field_is_required() {
        let check = |v: serde_json::Value, parse: &dyn Fn(serde_json::Value) -> bool| {
            for key in v.as_object().unwrap().keys() {
                let mut w = v.clone();
                w.as_object_mut().unwrap().remove(key);
                assert!(!parse(w), "missing {key} accepted");
            }
            let mut w = v.clone();
            w["x"] = serde_json::json!(1);
            assert!(!parse(w), "an unknown field is accepted");
        };
        check(serde_json::to_value(sample_request()).unwrap(), &|w| {
            serde_json::from_value::<DeployRequest>(w).is_ok()
        });
        check(
            serde_json::to_value(sample_sandbox("demo")).unwrap(),
            &|w| serde_json::from_value::<SandboxSpec>(w).is_ok(),
        );
        check(
            serde_json::to_value(ServiceSpec::default_route(8080)).unwrap(),
            &|w| serde_json::from_value::<ServiceSpec>(w).is_ok(),
        );
        // An image source with both variants, or neither, or a missing or
        // unknown field.
        for bad in [
            serde_json::json!({}),
            serde_json::json!({"upload": {"tar_sha256": "77".repeat(32)}}),
            serde_json::json!({"upload": {"tar_sha256": "77".repeat(32), "tar_size": 1, "x": 1}}),
            serde_json::json!({"plain": {"tar_sha256": "77".repeat(32), "tar_size": 1}}),
            serde_json::json!({"tar_sha256": "77".repeat(32), "tar_size": 1}),
        ] {
            assert!(
                serde_json::from_value::<ImageSource>(bad.clone()).is_err(),
                "{bad}"
            );
        }
    }

    /// Requests of earlier formats fail closed: an unknown field at parse,
    /// another version at validation.
    #[test]
    fn earlier_formats_are_refused() {
        let mut v = serde_json::to_value(sample_request()).unwrap();
        for key in [
            "round",
            "final_seal",
            "disclosure",
            "images",
            "middlewares",
            "sandboxes",
        ] {
            let mut w = v.clone();
            w[key] = serde_json::json!([]);
            assert!(serde_json::from_value::<DeployRequest>(w).is_err(), "{key}");
        }
        v["sandbox"]["providers"] = serde_json::json!([]);
        assert!(serde_json::from_value::<DeployRequest>(v).is_err());
        for version in [1, 2, 3, 4, 6] {
            let mut r = sample_request();
            r.version = version;
            refused(&r, &format!("unsupported version {version} (expected 5)"));
        }
    }

    #[test]
    fn route_rules() {
        let with = |services: Vec<ServiceSpec>| {
            let mut r = sample_request();
            r.sandbox.services = services;
            r
        };
        let named = |name: &str, port: u16| ServiceSpec {
            name: name.into(),
            ..ServiceSpec::default_route(port)
        };
        // Accepted: only named routes, a port used twice, 8 routes, the
        // limits themselves.
        with(vec![named("api", 8080)]).validate().unwrap();
        with(vec![named("a", 8080), named("b", 8080)])
            .validate()
            .unwrap();
        let eight: Vec<ServiceSpec> = (0..MAX_SERVICES_PER_SANDBOX)
            .map(|i| named(&format!("s{i}"), 8000 + i as u16))
            .collect();
        with(eight.clone()).validate().unwrap();
        with(vec![ServiceSpec {
            websocket: true,
            max_request_bytes: MAX_ROUTE_REQUEST_BYTES,
            max_sessions: MAX_ROUTE_SESSIONS,
            ..named("x", 1)
        }])
        .validate()
        .unwrap();
        with(vec![ServiceSpec {
            websocket: true,
            max_sessions: 0,
            ..named("x", 65535)
        }])
        .validate()
        .unwrap();
        // Count.
        refused(&with(vec![]), "declares 0 services, it must declare 1-8");
        let mut nine = eight;
        nine.push(named("z", 1));
        refused(&with(nine), "declares 9 services");
        // Names: sandbox-name form, distinct and sorted.
        for bad in [
            "a--b",
            "Term",
            "-t",
            "t-",
            "t.x",
            "t x",
            "abcdefghijklmnopqrst",
        ] {
            refused(&with(vec![named(bad, 1)]), "use \"\" for the default route");
        }
        refused(
            &with(vec![named("b", 1), named("a", 1)]),
            "must be distinct and sorted",
        );
        refused(
            &with(vec![named("a", 1), named("a", 2)]),
            "must be distinct and sorted",
        );
        refused(
            &with(vec![named("a", 1), ServiceSpec::default_route(2)]),
            "must be distinct and sorted",
        );
        refused(
            &with(vec![
                ServiceSpec::default_route(1),
                ServiceSpec::default_route(2),
            ]),
            "must be distinct and sorted",
        );
        // Ports and limits.
        refused(
            &with(vec![ServiceSpec::default_route(0)]),
            "port of service \"\" of demo must be 1-65535",
        );
        for bytes in [0, MAX_ROUTE_REQUEST_BYTES + 1] {
            refused(
                &with(vec![ServiceSpec {
                    max_request_bytes: bytes,
                    ..named("api", 1)
                }]),
                "max_request_bytes of service api of demo must be 1..=1073741824",
            );
        }
        refused(
            &with(vec![ServiceSpec {
                websocket: true,
                max_sessions: MAX_ROUTE_SESSIONS + 1,
                ..named("ws", 1)
            }]),
            "max_sessions of service ws of demo must be 0..=12",
        );
        refused(
            &with(vec![ServiceSpec {
                max_sessions: 1,
                ..named("api", 1)
            }]),
            "takes no WebSocket sessions, so max_sessions must be 0",
        );
        // Lookup.
        let s = sample_sandbox("demo");
        assert_eq!(s.route(""), Some(&ServiceSpec::default_route(8080)));
        assert_eq!(s.route("term").unwrap().port, 7681);
        assert!(s.route("term").unwrap().websocket && !s.route("").unwrap().websocket);
        assert!(s.route("").unwrap().is_default());
        assert_eq!(s.route("x"), None);
    }

    #[test]
    fn caller_rules() {
        let key = |l: u8| Base64Bytes(public_key(l).to_vec());
        // Public mode takes no callers.
        let mut r = sample_request();
        r.access = AccessMode::Public;
        r.callers = vec![key(1)];
        refused(&r, "takes no callers");
        // Restricted mode needs at least one; the owner's key may be one.
        let mut r = sample_request();
        r.access = AccessMode::Restricted;
        refused(&r, "restricted mode needs at least one caller");
        r.callers = vec![key(1)];
        r.validate().unwrap();
        r.callers = vec![key(1), key(2)];
        r.validate().unwrap();
        r.callers = vec![key(1), key(1)];
        refused(&r, "duplicate caller key");
        r.callers = vec![Base64Bytes(vec![1; 31])];
        refused(&r, "caller key must be 32 bytes");
        // A small-order key.
        let mut identity = vec![0u8; 32];
        identity[0] = 1;
        r.callers = vec![Base64Bytes(identity)];
        refused(&r, "weak");
        // A non-weak key in a non-canonical encoding.
        r.callers = vec![Base64Bytes(
            crate::keys::tests::non_canonical_key().to_vec(),
        )];
        refused(&r, "not canonically encoded");
        // At most 32.
        r.callers = (1..=MAX_CALLERS as u8 + 1).map(key).collect();
        refused(&r, "33 keys, limit is 32");
        r.callers.pop();
        r.validate().unwrap();
    }

    #[test]
    fn name_and_provider_rules() {
        for ok in ["a", "a1", "a-b", "a--b", &"a".repeat(63)] {
            assert!(is_object_name(ok), "{ok}");
        }
        for bad in ["", "a-", "-a", "A", "a_b", "a.b", "é", &"a".repeat(64)] {
            assert!(!is_object_name(bad), "{bad}");
        }
        // Sandbox names keep the 19-character upstream rule.
        let mut r = sample_request();
        r.sandbox.name = "Demo".into();
        refused(&r, "sandbox name");
        r.sandbox.name = "a--b".into();
        refused(&r, "sandbox name");
        r.sandbox.name = "a".repeat(MAX_SANDBOX_NAME_LEN);
        r.validate().unwrap();
        r.sandbox.name = "a".repeat(MAX_SANDBOX_NAME_LEN + 1);
        refused(&r, "sandbox name");
        // Provider names, types and count (at most one).
        let mut r = sample_request();
        r.providers[0].name = "gh-".into();
        refused(&r, "provider name");
        for bad in ["", "git hub", "a\0", &"t".repeat(65)] {
            let mut r = sample_request();
            r.providers[0].provider_type = bad.into();
            refused(&r, "type of gh");
        }
        let mut r = sample_request();
        r.providers.push(ProviderRef {
            name: "g-h".into(),
            provider_type: "github".into(),
        });
        refused(&r, "2 providers, limit is 1");
        r.providers.pop();
        r.validate().unwrap();
        r.providers.clear();
        r.validate().unwrap();
    }

    #[test]
    fn sandbox_field_caps() {
        let edit = |f: &dyn Fn(&mut SandboxSpec)| {
            let mut r = sample_request();
            f(&mut r.sandbox);
            r
        };
        refused(&edit(&|s| s.command = vec![]), "command: empty");
        refused(
            &edit(&|s| s.command = vec![String::new()]),
            "command: empty",
        );
        refused(&edit(&|s| s.command = vec!["a\0".into()]), "NUL byte");
        refused(
            &edit(&|s| s.command = vec!["a".into(); MAX_COMMAND_ARGS + 1]),
            "limit is 64",
        );
        refused(
            &edit(&|s| s.command = vec!["a".repeat(MAX_COMMAND_ARG_BYTES + 1)]),
            "longer than",
        );
        refused(
            &edit(&|s| {
                s.env.insert("1BAD".into(), "x".into());
            }),
            "bad variable name",
        );
        refused(
            &edit(&|s| {
                s.env.insert("K".into(), "v".repeat(MAX_ENV_ENTRY_BYTES));
            }),
            "longer than",
        );
        refused(
            &edit(&|s| {
                s.env = (0..=MAX_ENV_ENTRIES)
                    .map(|i| (format!("K{i}"), "v".into()))
                    .collect();
            }),
            "limit is 64",
        );
        refused(
            &edit(&|s| {
                s.env.insert("K".into(), "a\0".into());
            }),
            "NUL byte in K",
        );
        refused(&edit(&|s| s.policy_yaml = " \n".into()), "empty");
        refused(
            &edit(&|s| s.policy_yaml = "x".repeat(MAX_POLICY_YAML_BYTES + 1)),
            "policy_yaml is",
        );
        refused(
            &edit(&|s| s.policy_yaml = "version: 1\r\n".into()),
            "control character",
        );
        refused(
            &edit(&|s| s.policy_yaml = "version: 1\u{1b}\n".into()),
            "control character",
        );
        edit(&|s| s.policy_yaml = "version: 1\n\tx: y\n".into())
            .validate()
            .unwrap();
    }

    #[test]
    fn canonical_size_cap() {
        // Per-field caps alone allow more than the canonical request cap.
        let mut r = sample_request();
        r.sandbox.policy_yaml = format!("version: 1\n# {}\n", "x".repeat(250 * 1024));
        r.sandbox.command = vec!["a".repeat(MAX_COMMAND_ARG_BYTES); MAX_COMMAND_ARGS];
        r.validate().unwrap();
        r.sandbox.env = (0..MAX_ENV_ENTRIES)
            .map(|i| (format!("K{i:02}"), "v".repeat(MAX_ENV_ENTRY_BYTES - 3)))
            .collect();
        refused(&r, "canonical deploy request is");
    }

    #[test]
    fn upload_size_rules() {
        let with = |tar_size: u64| DeployRequest {
            image: ImageSource::Upload {
                tar_sha256: Digest32([0x77; 32]),
                tar_size,
            },
            ..sample_request()
        };
        with(1).validate().unwrap();
        with(MAX_IMAGE_BYTES).validate().unwrap();
        assert_eq!(MAX_IMAGE_BYTES, 1_073_741_824);
        for size in [0, MAX_IMAGE_BYTES + 1, u64::MAX] {
            refused(&with(size), "tar_size must be 1..=1073741824");
        }
        assert_eq!(with(4096).image.upload_len(), 4096);
    }

    #[test]
    fn headers_roundtrip_and_strict() {
        let signed = SignedDeployRequest {
            request: sample_request(),
            signature_b64: Base64Bytes(vec![9; 64]),
        };
        let h = signed.to_header().unwrap();
        assert_eq!(SignedDeployRequest::from_header(&h).unwrap(), signed);
        // Non-canonical JSON is rejected.
        let pretty = serde_json::to_vec_pretty(&signed).unwrap();
        assert!(SignedDeployRequest::from_header(&b64_encode(&pretty)).is_err());
        // Wrong signature length is rejected.
        let short = SignedDeployRequest {
            request: sample_request(),
            signature_b64: Base64Bytes(vec![9; 63]),
        };
        assert!(SignedDeployRequest::from_header(&short.to_header().unwrap()).is_err());
    }

    /// The signed header with the request, or the whole header, as an array
    /// of its fields: serde takes both, and both are canonical JSON, but they
    /// are second encodings of the same value and are refused.
    #[test]
    fn headers_refuse_positional_arrays() {
        use crate::canonical::canonical_bytes;
        use serde_json::{Value, json};

        let signed = SignedDeployRequest {
            request: sample_request(),
            signature_b64: Base64Bytes(vec![9; 64]),
        };
        let v = serde_json::to_value(&signed).unwrap();
        let request: Vec<Value> = [
            "version",
            "boot_id",
            "access",
            "callers",
            "image",
            "providers",
            "sandbox",
        ]
        .iter()
        .map(|f| v["request"][*f].clone())
        .collect();
        let mut nested = v.clone();
        nested["request"] = Value::Array(request);
        let top = json!([v["request"], v["signature_b64"]]);
        for array in [nested, top] {
            let bytes = canonical_bytes(&array).unwrap();
            assert_eq!(
                serde_json::from_slice::<SignedDeployRequest>(&bytes).unwrap(),
                signed
            );
            let e = SignedDeployRequest::from_header(&b64_encode(&bytes)).unwrap_err();
            assert!(
                matches!(e, ProtocolError::NotTypedCanonical("SignedDeployRequest")),
                "{e}"
            );
        }

        let secrets = DeploySecrets::default();
        let v = serde_json::to_value(&secrets).unwrap();
        let array = json!([v["provider_credentials"]]);
        let bytes = canonical_bytes(&array).unwrap();
        assert_eq!(
            serde_json::from_slice::<DeploySecrets>(&bytes).unwrap(),
            secrets
        );
        assert!(DeploySecrets::from_header(&b64_encode(&bytes)).is_err());
    }

    #[test]
    fn secrets_debug_is_redacted_and_roundtrips() {
        let mut creds = BTreeMap::new();
        creds.insert("GITHUB_TOKEN".to_string(), "ghp_supersecret".to_string());
        let mut secrets = DeploySecrets::default();
        secrets.provider_credentials.insert("gh".into(), creds);
        let dbg = format!("{secrets:?}");
        assert!(dbg.contains("GITHUB_TOKEN"));
        assert!(!dbg.contains("supersecret"), "{dbg}");
        let h = secrets.to_header().unwrap();
        assert_eq!(DeploySecrets::from_header(&h).unwrap(), secrets);
        // provider_credentials is required: the bare empty object is
        // refused.
        assert!(DeploySecrets::from_header(&b64_encode(b"{}")).is_err());
        let empty = DeploySecrets::default();
        assert_eq!(
            String::from_utf8(b64_decode(&empty.to_header().unwrap()).unwrap()).unwrap(),
            r#"{"provider_credentials":{}}"#
        );
        // Secrets of earlier formats fail closed.
        let old = r#"{"commitment_salts":{},"provider_credentials":{},"tar_sizes":{}}"#;
        assert!(DeploySecrets::from_header(&b64_encode(old.as_bytes())).is_err());
    }

    /// Audit A43: the secrets' canonical JSON is written piece by piece
    /// (to measure it, and to check a decoded header) byte for byte as
    /// `to_canonical_vec` builds it: names and values with escapes and
    /// non-ASCII text, empty maps.
    #[test]
    fn secrets_are_encoded_without_building_the_encoding() {
        let mut s = DeploySecrets::default();
        s.provider_credentials.insert(
            "gh".into(),
            BTreeMap::from([
                (
                    "A".to_string(),
                    "quote \" backslash \\ newline \n tab \t \u{1} é".to_string(),
                ),
                ("B".to_string(), "/plain/".to_string()),
            ]),
        );
        s.provider_credentials
            .insert("é \"provider\"".into(), BTreeMap::new());
        for secrets in [s, DeploySecrets::default()] {
            let built = to_canonical_vec(&secrets).unwrap();
            let mut written = Vec::new();
            secrets.write_canonical(&mut written).unwrap();
            assert_eq!(
                String::from_utf8(written).unwrap(),
                String::from_utf8(built.clone()).unwrap()
            );
            assert_eq!(secrets.canonical_len().unwrap(), built.len());
            assert_eq!(
                DeploySecrets::from_header(&b64_encode(&built)).unwrap(),
                secrets
            );
        }
    }

    /// Audit A43: `from_header` checks the canonical form without building
    /// the encoding and still refuses every other spelling of the same
    /// secrets; strict base64 as before.
    #[test]
    fn secrets_header_must_be_canonical() {
        let mut s = DeploySecrets::default();
        s.provider_credentials.insert(
            "gh".into(),
            BTreeMap::from([("T".to_string(), "v".to_string())]),
        );
        let canon = String::from_utf8(to_canonical_vec(&s).unwrap()).unwrap();
        assert_eq!(
            DeploySecrets::from_header(&b64_encode(canon.as_bytes())).unwrap(),
            s
        );
        // Parsed, then refused as another spelling.
        for v in [
            canon.replacen(':', ": ", 1),
            format!(" {canon}"),
            format!("{canon} "),
            format!("{canon}\n"),
            canon.replace("\"v\"", "\"\\u0076\""),
            canon.replace("{\"T\":\"v\"}", "{\"T\":\"x\",\"T\":\"v\"}"),
        ] {
            assert_ne!(v, canon);
            let e = DeploySecrets::from_header(&b64_encode(v.as_bytes())).unwrap_err();
            assert!(
                matches!(e, ProtocolError::NotTypedCanonical("DeploySecrets")),
                "{v}: {e}"
            );
        }
        // Not JSON of the secrets at all.
        for v in [canon.replace("\"v\"", "1"), canon.replace("}}", "}")] {
            assert!(matches!(
                DeploySecrets::from_header(&b64_encode(v.as_bytes())),
                Err(ProtocolError::Json(_))
            ));
        }
        // Base64 as strict as `b64_decode`.
        let header = b64_encode(canon.as_bytes());
        for bad in [
            header.trim_end_matches('=').to_string(),
            format!("{header}="),
            format!("{header}\n"),
            "not base64!".to_string(),
        ] {
            assert!(b64_decode(&bad).is_err(), "{bad}");
            assert!(matches!(
                DeploySecrets::from_header(&bad),
                Err(ProtocolError::Base64(_))
            ));
        }
        // Zeroizing empties the secrets.
        let mut z = s.clone();
        z.zeroize();
        assert!(z.provider_credentials.is_empty());
    }

    /// Audit A43 review: zeroizing overwrites each value where the secrets
    /// store it, before anything is moved or dropped.
    #[test]
    fn secrets_are_overwritten_where_they_are_stored() {
        let mut s = DeploySecrets::default();
        s.provider_credentials.insert(
            "gh".into(),
            BTreeMap::from([("T".to_string(), "token".to_string())]),
        );
        s.clear_values_in_place();
        assert!(s.provider_credentials["gh"]["T"].is_empty());
        s.zeroize();
        assert!(s.provider_credentials.is_empty());
    }

    #[test]
    fn secrets_validation() {
        let req = sample_request();
        let mut s = DeploySecrets::default();
        s.provider_credentials.insert(
            "gh".into(),
            BTreeMap::from([("GITHUB_TOKEN".to_string(), "x".to_string())]),
        );
        s.validate_for(&req).unwrap();
        DeploySecrets::default().validate_for(&req).unwrap();
        let fail = |s: &DeploySecrets, r: &DeployRequest, want: &str| {
            let e = s.validate_for(r).unwrap_err().to_string();
            assert!(e.contains(want), "want {want:?} in {e:?}");
        };
        // Credentials for a provider the request does not have.
        let mut bad = s.clone();
        bad.provider_credentials
            .insert("other".into(), BTreeMap::new());
        fail(&bad, &req, "not a provider of the request");
        for (k, v) in [("1BAD", "x"), ("OK", ""), ("OK", "a\0b")] {
            let mut bad = DeploySecrets::default();
            bad.provider_credentials.insert(
                "gh".into(),
                BTreeMap::from([(k.to_string(), v.to_string())]),
            );
            assert!(bad.validate_for(&req).is_err(), "{k}={v:?}");
        }
        // Canonical size cap.
        let mut bad = s.clone();
        bad.provider_credentials
            .get_mut("gh")
            .unwrap()
            .insert("BIG".into(), "x".repeat(MAX_SECRETS_CANONICAL_BYTES));
        fail(&bad, &req, "canonical deploy secrets");
    }

    /// A request whose sandbox declares `resources`.
    fn with_resources(cpu_millis: Option<u32>, memory_bytes: Option<u64>) -> DeployRequest {
        let mut r = sample_request();
        r.sandbox.resources = Some(SandboxResources {
            cpu_millis,
            memory_bytes,
        });
        r
    }

    /// `resources` is optional, names at least one limit, each within its
    /// bounds.
    #[test]
    fn resource_limit_rules() {
        // Accepted: either limit alone, both, and the bounds themselves.
        with_resources(Some(1500), None).validate().unwrap();
        with_resources(None, Some(512 << 20)).validate().unwrap();
        with_resources(Some(250), Some(1 << 30)).validate().unwrap();
        for cpu in [MIN_SANDBOX_CPU_MILLIS, MAX_SANDBOX_CPU_MILLIS] {
            with_resources(Some(cpu), None).validate().unwrap();
        }
        for mem in [MIN_SANDBOX_MEMORY_BYTES, MAX_SANDBOX_MEMORY_BYTES] {
            with_resources(None, Some(mem)).validate().unwrap();
        }
        // Refused: no limit named, each bound crossed.
        refused(&with_resources(None, None), "of demo name no limit");
        for cpu in [0, MIN_SANDBOX_CPU_MILLIS - 1, MAX_SANDBOX_CPU_MILLIS + 1] {
            refused(
                &with_resources(Some(cpu), None),
                &format!("cpu_millis of demo is {cpu}, it must be 10..=1024000"),
            );
        }
        for mem in [
            0,
            MIN_SANDBOX_MEMORY_BYTES - 1,
            MAX_SANDBOX_MEMORY_BYTES + 1,
        ] {
            refused(
                &with_resources(None, Some(mem)),
                &format!("memory_bytes of demo is {mem}, it must be 6291456..=1099511627776"),
            );
        }
    }

    /// The canonical form names only the limits declared; a request without
    /// `resources` has no such key; both re-encode byte for byte, and an
    /// explicit `null` or unknown key is refused.
    #[test]
    fn resource_limits_canonical_form() {
        let r = with_resources(Some(1500), Some(512 << 20));
        let s = String::from_utf8(r.canonical_bytes().unwrap()).unwrap();
        assert!(
            s.contains(r#""resources":{"cpu_millis":1500,"memory_bytes":536870912}"#),
            "{s}"
        );
        let back: DeployRequest = from_canonical_slice(s.as_bytes()).unwrap();
        assert_eq!(back, r);
        let cpu_only = with_resources(Some(1500), None);
        let s = String::from_utf8(cpu_only.canonical_bytes().unwrap()).unwrap();
        assert!(s.contains(r#""resources":{"cpu_millis":1500}"#), "{s}");
        let without = String::from_utf8(sample_request().canonical_bytes().unwrap()).unwrap();
        assert!(!without.contains("resources"), "{without}");
        // An explicit null does not re-encode: refused.
        let mut v = serde_json::to_value(sample_request()).unwrap();
        v["sandbox"]["resources"] = serde_json::Value::Null;
        let bytes = crate::canonical::canonical_bytes(&v).unwrap();
        assert!(from_canonical_slice::<DeployRequest>(&bytes).is_err());
        // An unknown key inside `resources` is refused.
        let mut v = serde_json::to_value(&r).unwrap();
        v["sandbox"]["resources"]["pids"] = serde_json::json!(100);
        let bytes = crate::canonical::canonical_bytes(&v).unwrap();
        assert!(from_canonical_slice::<DeployRequest>(&bytes).is_err());
    }

    /// What the controller passes to upstream and what Docker must report.
    #[test]
    fn resource_limit_conversions() {
        let r = SandboxResources {
            cpu_millis: Some(1500),
            memory_bytes: Some(512 << 20),
        };
        assert_eq!(r.cli_cpu().as_deref(), Some("1500m"));
        assert_eq!(r.cli_memory().as_deref(), Some("536870912"));
        assert_eq!(r.nano_cpus(), 1_500_000_000);
        assert_eq!(r.memory(), 536_870_912);
        assert_eq!(
            r.describe(),
            "CPU 1500 millicores, memory 536870912 bytes (512 MiB)"
        );
        let none = SandboxResources {
            cpu_millis: None,
            memory_bytes: None,
        };
        assert_eq!((none.nano_cpus(), none.memory()), (0, 0));
        assert_eq!((none.cli_cpu(), none.cli_memory()), (None, None));
        assert_eq!(none.describe(), "CPU not limited, memory not limited");
        assert_eq!(format_binary_bytes(3 << 30), "3 GiB");
        assert_eq!(format_binary_bytes(1536 << 20), "1536 MiB");
        assert_eq!(format_binary_bytes(1000), "1000 bytes");
    }

    #[test]
    fn provider_rule_keys() {
        assert_eq!(provider_rule_key("my-github"), "_provider_my_github");
        assert_eq!(provider_rule_key("-"), "_provider_unnamed");
        assert_eq!(provider_rule_key("Work GitHub!"), "_provider_work_github");
    }

    #[test]
    fn image_id_forms() {
        let d = Digest32([0xab; 32]);
        let s = format_sha256_ref(&d);
        assert_eq!(parse_sha256_ref(&s).unwrap(), d);
        assert!(parse_sha256_ref(&d.to_hex()).is_err());
        assert!(parse_sha256_ref("sha512:00").is_err());
        assert!(parse_sha256_ref(crate::live::UNKNOWN_IMAGE_ID).is_err());
    }

    fn per_caller(n: u8) -> DeployRequest {
        let mut r = sample_request();
        r.access = AccessMode::Restricted;
        r.callers = (2..2 + n)
            .map(|k| Base64Bytes(public_key(k).to_vec()))
            .collect();
        r.sandbox.resources = Some(SandboxResources {
            cpu_millis: Some(500),
            memory_bytes: Some(256 << 20),
        });
        r.isolation = Some(Isolation::PerCaller);
        r
    }

    #[test]
    fn per_caller_request_rules() {
        let r = per_caller(3);
        r.validate().unwrap();
        assert_eq!(r.sandbox_names(), ["demo-1", "demo-2", "demo-3"]);
        assert_eq!(r.sandbox_of(&public_key(3)).as_deref(), Some("demo-2"));
        assert_eq!(r.sandbox_of(&public_key(9)), None);
        let mut shared = r.clone();
        shared.isolation = None;
        assert_eq!(shared.sandbox_names(), ["demo"]);
        assert_eq!(shared.sandbox_of(&public_key(3)), None);
        per_caller(MAX_PER_CALLER_SANDBOXES as u8)
            .validate()
            .unwrap();
        refused(&per_caller(9), "per_caller with 9 callers, limit is 8");
        let mut p = per_caller(1);
        p.access = AccessMode::Public;
        p.callers.clear();
        refused(&p, "per_caller needs restricted access");
        let mut p = per_caller(2);
        p.sandbox.name = "a".repeat(18);
        refused(&p, "is longer than 17 bytes");
        p.sandbox.name = "a".repeat(17);
        p.validate().unwrap();
        for res in [
            None,
            Some(SandboxResources {
                cpu_millis: Some(500),
                memory_bytes: None,
            }),
            Some(SandboxResources {
                cpu_millis: None,
                memory_bytes: Some(256 << 20),
            }),
        ] {
            let mut p = per_caller(2);
            p.sandbox.resources = res;
            refused(&p, "per_caller needs both cpu_millis and memory_bytes");
        }
        let mut p = per_caller(8);
        p.sandbox.policy_yaml = format!("version: 1\n# {}\n", "x".repeat(100 * 1024));
        refused(&p, "over the 1048576-byte READBACK cap");
        p.callers.truncate(2);
        p.validate().unwrap();
    }

    /// The field is additive: absent re-encodes as before, present
    /// round-trips, explicit null and unknown values are refused.
    #[test]
    fn per_caller_wire_form() {
        let r = per_caller(2);
        let text = String::from_utf8(r.canonical_bytes().unwrap()).unwrap();
        assert!(text.contains(r#""isolation":"per_caller""#), "{text}");
        let back: DeployRequest = from_canonical_slice(text.as_bytes()).unwrap();
        assert_eq!(back, r);
        let shared = sample_request();
        let text = String::from_utf8(shared.canonical_bytes().unwrap()).unwrap();
        assert!(!text.contains("isolation"));
        let mut v: serde_json::Value = serde_json::from_str(&text).unwrap();
        v["isolation"] = serde_json::Value::Null;
        let null = crate::canonical::canonical_bytes(&v).unwrap();
        assert!(from_canonical_slice::<DeployRequest>(&null).is_err());
        v["isolation"] = serde_json::json!("per_person");
        let other = crate::canonical::canonical_bytes(&v).unwrap();
        assert!(from_canonical_slice::<DeployRequest>(&other).is_err());
    }
}
