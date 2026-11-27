// SPDX-License-Identifier: Apache-2.0

//! The provider profiles the controller imported at boot, modeled for the
//! checks before ADMIT ([`crate::deploy_check::check_providers`] and
//! [`super::provider_policy::check`]).
//!
//! Upstream OpenShell compiles no profile into the gateway: the controller
//! imports the profile files of the measured image at boot
//! (`openshell provider profile import --global --from DIR`), and
//! `provider create` resolves a provider's type against that catalog. A
//! type without a profile, an undeclared credential, or a missing required
//! credential would otherwise be found only by `provider create`, after
//! ADMIT, which FAULTs the boot.
//!
//! [`load_dir`] reads the same files the import reads (upstream
//! `profile_source_paths`: the regular files of the directory, following
//! symlinks, with the extension `yaml`, `yml` or `json`, sorted) with the
//! same parsers (`serde_yml`, which is `noyalib` at the pinned version, and
//! `serde_json`), and keeps what the credential rules need (including the
//! token grant fields that decide a provider's environment keys) and the
//! network rule the gateway composes into the policy of a sandbox that
//! attaches a provider of the type: every field of upstream's
//! `EndpointProfile` and the binaries (`openshell-providers`
//! `src/profiles.rs:333-470, 563-700, 1203-1250`). The model never accepts
//! more than upstream: a profile id that
//! upstream would have to normalize is left out (its type is then refused),
//! and only the refresh strategies upstream mints at the gateway count as
//! runtime-resolvable.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Context as _, anyhow, bail};
use serde::Deserialize;
use serde::de::IgnoredAny;
use vopenshell_policy_check::{
    ProfileEndpoint, ProfileGraphqlOperation, ProfileMatch, ProfileQueryMatcher, ProfileRule,
    ProviderLayer,
};

/// Largest profile file the controller reads.
pub const MAX_PROFILE_FILE_BYTES: u64 = 1024 * 1024;
/// Most profile files the controller reads from the directory.
pub const MAX_PROFILE_FILES: usize = 256;

/// Refresh strategies whose credential the gateway mints itself (upstream
/// `is_gateway_mintable_strategy`), after upstream's normalization of the
/// YAML spelling (`provider_refresh_strategy_from_yaml`).
const GATEWAY_MINTABLE_STRATEGIES: &[&str] = &[
    "oauth2_refresh_token",
    "oauth2_client_credentials",
    "google_service_account_jwt",
    "aws_sts_assume_role",
];

/// One credential of a profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialSpec {
    /// Logical credential name.
    pub name: String,
    /// Environment variable names under which a value may be stored.
    pub env_vars: Vec<String>,
    /// The profile requires it.
    pub required: bool,
    /// The gateway resolves it at runtime (token grant, gateway-minted
    /// refresh, or a co-minted output of one), so no initial value is
    /// needed.
    pub runtime_resolvable: bool,
    /// Its token grant, if it has one.
    pub token_grant: Option<TokenGrant>,
}

/// The parts of a credential's token grant (upstream `TokenGrantProfile`,
/// `openshell-providers` `src/profiles.rs:169-238`) that decide which
/// environment keys a provider exports and how its grants bind to
/// endpoints.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TokenGrant {
    /// The grant type is token exchange (upstream
    /// `provider_token_grant_type_from_yaml`, `:1425-1431`: trimmed,
    /// lowercased, `-` read as `_`; absent or empty is client credentials).
    pub token_exchange: bool,
    /// `subject_token`: its `source` and `credential`, as written.
    pub subject_token: Option<(String, String)>,
    /// `audience_overrides`: host, port and path of each, as written.
    pub audience_overrides: Vec<AudienceOverride>,
}

/// The selector of one token-grant audience override
/// (`TokenGrantAudienceOverrideProfile`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AudienceOverride {
    /// Host pattern; empty means the endpoint's host.
    pub host: String,
    /// Port; 0 means the endpoint's port.
    pub port: u32,
    /// Path pattern; empty means the endpoint's path.
    pub path: String,
}

impl CredentialSpec {
    /// The keys a provider may store this credential under (upstream
    /// `accepted_stored_keys`): its environment variables, or its trimmed
    /// name when it declares none.
    pub fn accepted_keys(&self) -> Vec<&str> {
        if self.env_vars.is_empty() {
            let name = self.name.trim();
            return (!name.is_empty()).then_some(name).into_iter().collect();
        }
        self.env_vars.iter().map(String::as_str).collect()
    }
}

/// One network endpoint of a profile as upstream's `EndpointProfileSerde`
/// reads it (`src/profiles.rs:367-430`: every field but `host` is
/// optional). Upstream ignores unknown fields; the model refuses them, here
/// and in the rules below, so a field it does not know (after a pin bump)
/// fails the profile load instead of being left out of the composed
/// policy. The load of the pinned profiles is tested.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "mirrors upstream's independent endpoint toggles"
)]
struct EndpointDoc {
    host: String,
    #[serde(default)]
    port: u32,
    #[serde(default)]
    protocol: String,
    #[serde(default)]
    tls: String,
    #[serde(default)]
    access: String,
    #[serde(default)]
    enforcement: String,
    #[serde(default)]
    rules: Option<Vec<RuleDoc>>,
    #[serde(default)]
    allowed_ips: Vec<String>,
    #[serde(default)]
    ports: Vec<u32>,
    #[serde(default)]
    deny_rules: Option<Vec<MatchDoc>>,
    #[serde(default)]
    allow_encoded_slash: bool,
    #[serde(default)]
    websocket_credential_rewrite: bool,
    #[serde(default)]
    request_body_credential_rewrite: bool,
    #[serde(default)]
    allow_uninspected_credentials: bool,
    #[serde(default)]
    persisted_queries: String,
    #[serde(default)]
    graphql_persisted_queries: BTreeMap<String, GraphqlOperationDoc>,
    #[serde(default)]
    graphql_max_body_bytes: u32,
    #[serde(default)]
    json_rpc_max_body_bytes: u32,
    #[serde(default)]
    mcp: Option<IgnoredAny>,
    #[serde(default)]
    path: String,
    #[serde(default)]
    credential_signing: String,
    #[serde(default)]
    signing_service: String,
    #[serde(default)]
    signing_region: String,
}

/// `L7RuleProfile`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleDoc {
    #[serde(default)]
    allow: Option<MatchDoc>,
}

/// `L7AllowProfile` and `L7DenyRuleProfile` (the same fields).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MatchDoc {
    #[serde(default)]
    method: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    command: String,
    #[serde(default)]
    query: BTreeMap<String, MatcherDoc>,
    #[serde(default)]
    operation_type: String,
    #[serde(default)]
    operation_name: String,
    #[serde(default)]
    fields: Vec<String>,
    #[serde(default)]
    params: BTreeMap<String, IgnoredAny>,
    #[serde(default)]
    tool: Option<IgnoredAny>,
}

/// `L7QueryMatcherProfile`: a glob string, or `{glob, any}`.
#[derive(Deserialize)]
#[serde(untagged)]
enum MatcherDoc {
    Glob(String),
    Object {
        #[serde(default)]
        glob: String,
        #[serde(default)]
        any: Vec<String>,
    },
}

/// `GraphqlOperationProfile`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GraphqlOperationDoc {
    #[serde(default)]
    operation_type: String,
    #[serde(default)]
    operation_name: String,
    #[serde(default)]
    fields: Vec<String>,
}

/// `BinaryProfile`: a path, or `{path}` (other fields are an error).
#[derive(Deserialize)]
#[serde(untagged)]
enum BinaryDoc {
    Path(String),
    Object(BinaryObjectDoc),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BinaryObjectDoc {
    path: String,
}

impl MatchDoc {
    fn model(&self) -> ProfileMatch {
        ProfileMatch {
            method: self.method.clone(),
            path: self.path.clone(),
            command: self.command.clone(),
            query: self
                .query
                .iter()
                .map(|(k, m)| {
                    let (glob, any) = match m {
                        MatcherDoc::Glob(g) => (g.clone(), Vec::new()),
                        MatcherDoc::Object { glob, any } => (glob.clone(), any.clone()),
                    };
                    (k.clone(), ProfileQueryMatcher { glob, any })
                })
                .collect(),
            operation_type: self.operation_type.clone(),
            operation_name: self.operation_name.clone(),
            fields: self.fields.clone(),
            mcp_matchers: !self.params.is_empty() || self.tool.is_some(),
        }
    }
}

impl EndpointDoc {
    fn model(&self) -> ProfileEndpoint {
        ProfileEndpoint {
            host: self.host.clone(),
            port: self.port,
            ports: self.ports.clone(),
            protocol: self.protocol.clone(),
            tls: self.tls.clone(),
            access: self.access.clone(),
            enforcement: self.enforcement.clone(),
            rules: self
                .rules
                .iter()
                .flatten()
                .map(|r| ProfileRule {
                    allow: r.allow.as_ref().map(MatchDoc::model),
                })
                .collect(),
            allowed_ips: self.allowed_ips.clone(),
            deny_rules: self
                .deny_rules
                .iter()
                .flatten()
                .map(MatchDoc::model)
                .collect(),
            allow_encoded_slash: self.allow_encoded_slash,
            websocket_credential_rewrite: self.websocket_credential_rewrite,
            request_body_credential_rewrite: self.request_body_credential_rewrite,
            allow_uninspected_credentials: self.allow_uninspected_credentials,
            persisted_queries: self.persisted_queries.clone(),
            graphql_persisted_queries: self
                .graphql_persisted_queries
                .iter()
                .map(|(k, op)| {
                    (
                        k.clone(),
                        ProfileGraphqlOperation {
                            operation_type: op.operation_type.clone(),
                            operation_name: op.operation_name.clone(),
                            fields: op.fields.clone(),
                        },
                    )
                })
                .collect(),
            graphql_max_body_bytes: self.graphql_max_body_bytes,
            json_rpc_max_body_bytes: self.json_rpc_max_body_bytes,
            mcp: self.mcp.is_some(),
            path: self.path.clone(),
            credential_signing: self.credential_signing.clone(),
            signing_service: self.signing_service.clone(),
            signing_region: self.signing_region.clone(),
        }
    }
}

/// The parts of a provider profile the pre-ADMIT checks use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderProfile {
    /// Profile id (the provider type).
    pub id: String,
    /// Declared credentials.
    pub credentials: Vec<CredentialSpec>,
    /// The profile declares provider files (rendered from provider config
    /// at create time; deploys pass no config, so they are refused).
    pub has_files: bool,
    /// The network endpoints the gateway composes into the policy of a
    /// sandbox that attaches a provider of this type.
    pub endpoints: Vec<ProfileEndpoint>,
    /// The binaries of that network rule.
    pub binaries: Vec<String>,
}

impl ProviderProfile {
    /// Attaching the profile makes its endpoints credentialed (upstream
    /// `has_credentialed_endpoints`): it declares credentials, or an
    /// endpoint signs requests.
    pub fn has_credentialed_endpoints(&self) -> bool {
        !self.credentials.is_empty()
            || self
                .endpoints
                .iter()
                .any(|e| !e.credential_signing.trim().is_empty())
    }

    /// What attaching provider `provider` of this type adds to a sandbox's
    /// policy, for [`vopenshell_policy_check::composed_acceptance`].
    pub fn layer(&self, provider: &str) -> ProviderLayer {
        let mut credential_env_vars: Vec<String> = Vec::new();
        for var in self.credentials.iter().flat_map(|c| &c.env_vars) {
            if !credential_env_vars.contains(var) {
                credential_env_vars.push(var.clone());
            }
        }
        ProviderLayer {
            provider: provider.to_string(),
            endpoints: self.endpoints.clone(),
            binaries: self.binaries.clone(),
            has_credentials: !self.credentials.is_empty(),
            credential_env_vars,
        }
    }

    /// Every key a provider of this type may store (upstream rejects other
    /// keys at create).
    pub fn declared_keys(&self) -> BTreeSet<&str> {
        self.credentials
            .iter()
            .flat_map(CredentialSpec::accepted_keys)
            .collect()
    }

    /// The credentials that need an initial, non-blank value (upstream
    /// `required_static_credentials`).
    pub fn required_static(&self) -> impl Iterator<Item = &CredentialSpec> {
        self.credentials
            .iter()
            .filter(|c| c.required && !c.runtime_resolvable)
    }
}

/// The imported profiles by id.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProviderProfiles(BTreeMap<String, ProviderProfile>);

impl ProviderProfiles {
    /// The profile of type `id` (exact match).
    pub fn get(&self, id: &str) -> Option<&ProviderProfile> {
        self.0.get(id)
    }

    /// Number of profiles.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// True if no profile was imported.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Adds `profile`; a second profile with the same id is an error (the
    /// import refuses duplicate ids too).
    pub fn insert(&mut self, profile: ProviderProfile) -> anyhow::Result<()> {
        if self.0.contains_key(&profile.id) {
            bail!("two provider profiles have the id {}", profile.id);
        }
        self.0.insert(profile.id.clone(), profile);
        Ok(())
    }
}

#[derive(Deserialize)]
struct ProfileDoc {
    id: String,
    #[serde(default)]
    credentials: Vec<CredentialDoc>,
    #[serde(default)]
    files: Vec<IgnoredAny>,
    #[serde(default)]
    endpoints: Vec<EndpointDoc>,
    #[serde(default)]
    binaries: Vec<BinaryDoc>,
}

#[derive(Deserialize)]
struct CredentialDoc {
    name: String,
    #[serde(default)]
    env_vars: Vec<String>,
    #[serde(default)]
    required: bool,
    #[serde(default)]
    refresh: Option<RefreshDoc>,
    #[serde(default)]
    token_grant: Option<TokenGrantDoc>,
}

/// `TokenGrantProfile`, the fields [`TokenGrant`] keeps (the import has
/// already refused a document upstream cannot read; other fields are
/// ignored here).
#[derive(Deserialize)]
struct TokenGrantDoc {
    #[serde(default)]
    grant_type: String,
    #[serde(default)]
    subject_token: Option<SubjectTokenDoc>,
    #[serde(default)]
    audience_overrides: Vec<AudienceOverrideDoc>,
}

/// `TokenGrantSubjectTokenProfile`.
#[derive(Deserialize)]
struct SubjectTokenDoc {
    #[serde(default)]
    source: String,
    #[serde(default)]
    credential: String,
}

/// `TokenGrantAudienceOverrideProfile`.
#[derive(Deserialize)]
struct AudienceOverrideDoc {
    #[serde(default)]
    host: String,
    #[serde(default)]
    port: u32,
    #[serde(default)]
    path: String,
}

impl TokenGrantDoc {
    /// Upstream `provider_token_grant_type_from_yaml`; an unknown type
    /// fails the import, and so the model.
    fn model(&self) -> anyhow::Result<TokenGrant> {
        let token_exchange = match self
            .grant_type
            .trim()
            .to_ascii_lowercase()
            .replace('-', "_")
            .as_str()
        {
            "" | "client_credentials" => false,
            "token_exchange" => true,
            other => bail!("unknown token grant type {other:?}"),
        };
        Ok(TokenGrant {
            token_exchange,
            subject_token: self
                .subject_token
                .as_ref()
                .map(|s| (s.source.clone(), s.credential.clone())),
            audience_overrides: self
                .audience_overrides
                .iter()
                .map(|o| AudienceOverride {
                    host: o.host.clone(),
                    port: o.port,
                    path: o.path.clone(),
                })
                .collect(),
        })
    }
}

#[derive(Deserialize)]
struct RefreshDoc {
    #[serde(default)]
    strategy: String,
    #[serde(default)]
    additional_outputs: Vec<OutputDoc>,
}

#[derive(Deserialize)]
struct OutputDoc {
    credential: String,
}

impl RefreshDoc {
    fn gateway_mintable(&self) -> bool {
        let normalized = self.strategy.trim().to_ascii_lowercase().replace('-', "_");
        GATEWAY_MINTABLE_STRATEGIES.contains(&normalized.as_str())
    }
}

/// True for an id upstream keeps unchanged (`normalize_profile_id` is the
/// identity): non-empty lowercase kebab case.
fn is_normalized_id(id: &str) -> bool {
    !id.is_empty()
        && id.split('-').all(|p| {
            !p.is_empty()
                && p.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        })
}

/// Parses one profile document (`yaml`/`yml` with `serde_yml`, `json` with
/// `serde_json`, as upstream's import does). Returns `None` for a profile
/// whose id is not already normalized (left out of the model).
pub fn parse_profile(text: &str, format: &str) -> anyhow::Result<Option<ProviderProfile>> {
    let doc: ProfileDoc = match format {
        "yaml" | "yml" => serde_yml::from_str(text).map_err(|e| anyhow!("{e}"))?,
        "json" => serde_json::from_str(text)?,
        other => bail!("unsupported provider profile format {other:?}"),
    };
    if !is_normalized_id(&doc.id) {
        return Ok(None);
    }
    let co_minted: BTreeSet<&str> = doc
        .credentials
        .iter()
        .filter_map(|c| c.refresh.as_ref())
        .filter(|r| r.gateway_mintable())
        .flat_map(|r| r.additional_outputs.iter().map(|o| o.credential.as_str()))
        .collect();
    let credentials = doc
        .credentials
        .iter()
        .map(|c| {
            Ok(CredentialSpec {
                name: c.name.clone(),
                env_vars: c.env_vars.clone(),
                required: c.required,
                runtime_resolvable: c.token_grant.is_some()
                    || c.refresh.as_ref().is_some_and(RefreshDoc::gateway_mintable)
                    || co_minted.contains(c.name.as_str()),
                token_grant: c
                    .token_grant
                    .as_ref()
                    .map(TokenGrantDoc::model)
                    .transpose()?,
            })
        })
        .collect::<anyhow::Result<_>>()?;
    Ok(Some(ProviderProfile {
        id: doc.id,
        credentials,
        has_files: !doc.files.is_empty(),
        endpoints: doc.endpoints.iter().map(EndpointDoc::model).collect(),
        binaries: doc
            .binaries
            .into_iter()
            .map(|b| match b {
                BinaryDoc::Path(path) | BinaryDoc::Object(BinaryObjectDoc { path }) => path,
            })
            .collect(),
    }))
}

/// Loads the profiles in `dir` as `provider profile import --from` selects
/// them (see the module docs). A file that cannot be read or parsed is an
/// error: the import already accepted it, so the controller could not model
/// the gateway's catalog.
pub fn load_dir(dir: &Path) -> anyhow::Result<ProviderProfiles> {
    let mut paths = Vec::new();
    for entry in std::fs::read_dir(dir).with_context(|| format!("read {}", dir.display()))? {
        let path = entry?.path();
        let format = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if path.is_file() && matches!(format, "yaml" | "yml" | "json") {
            paths.push(path);
        }
    }
    if paths.len() > MAX_PROFILE_FILES {
        bail!("more than {MAX_PROFILE_FILES} provider profile files");
    }
    paths.sort();
    let mut profiles = ProviderProfiles::default();
    for path in paths {
        let format = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        let len = std::fs::metadata(&path)?.len();
        if len > MAX_PROFILE_FILE_BYTES {
            bail!("provider profile {} is too large", path.display());
        }
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("read provider profile {}", path.display()))?;
        match parse_profile(&text, format)
            .with_context(|| format!("parse provider profile {}", path.display()))?
        {
            Some(p) => profiles.insert(p)?,
            None => tracing::warn!(
                file = %path.display(),
                "provider profile id is not normalized; providers cannot use it"
            ),
        }
    }
    Ok(profiles)
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::testing::TempDir;

    /// A GitHub-like profile: one required credential under two variables,
    /// and upstream's `providers/github.yaml` endpoints.
    pub const GITHUB_PROFILE: &str = "id: github\ndisplay_name: GitHub\ncredentials:\n  - name: api_token\n    env_vars: [GITHUB_TOKEN, GH_TOKEN]\n    required: true\nendpoints:\n  - host: api.github.com\n    port: 443\n    protocol: rest\n    access: read-only\n    enforcement: enforce\n  - host: api.github.com\n    port: 443\n    path: /graphql\n    protocol: graphql\n    access: read-only\n    enforcement: enforce\n  - host: github.com\n    port: 443\n    protocol: rest\n    enforcement: enforce\n    rules:\n      - allow: { method: GET, path: \"**\" }\nbinaries: [/usr/bin/gh, /usr/bin/git]\n";

    #[test]
    fn github_like_profile() {
        let p = parse_profile(GITHUB_PROFILE, "yaml").unwrap().unwrap();
        assert_eq!(p.id, "github");
        assert_eq!(
            p.declared_keys(),
            BTreeSet::from(["GITHUB_TOKEN", "GH_TOKEN"])
        );
        assert_eq!(p.required_static().count(), 1);
        assert!(!p.has_files);
        assert!(p.has_credentialed_endpoints());
        let hosts: Vec<(&str, u32, &str, &str)> = p
            .endpoints
            .iter()
            .map(|e| {
                (
                    e.host.as_str(),
                    e.port,
                    e.path.as_str(),
                    e.protocol.as_str(),
                )
            })
            .collect();
        assert_eq!(
            hosts,
            vec![
                ("api.github.com", 443, "", "rest"),
                ("api.github.com", 443, "/graphql", "graphql"),
                ("github.com", 443, "", "rest"),
            ]
        );
        // No credentials and no signing: the endpoints are not credentialed.
        let cursor = parse_profile(
            "id: cursor\ndisplay_name: C\nendpoints:\n  - host: api2.cursor.sh\n    port: 443\n",
            "yaml",
        )
        .unwrap()
        .unwrap();
        assert!(!cursor.has_credentialed_endpoints());
        let signing = parse_profile(
            "id: s3\ndisplay_name: S\nendpoints:\n  - host: s3.amazonaws.com\n    port: 443\n    protocol: rest\n    credential_signing: sigv4\n",
            "yaml",
        )
        .unwrap()
        .unwrap();
        assert!(signing.has_credentialed_endpoints());
    }

    #[test]
    fn endpoint_model() {
        // Every field of upstream's `EndpointProfile`, matchers as a glob
        // string or `{glob, any}`, binaries as a path or `{path}`.
        let text = "id: full\ndisplay_name: F\nendpoints:\n  - host: api.example.com\n    ports: [443, 8443]\n    protocol: graphql\n    tls: skip\n    enforcement: audit\n    rules:\n      - allow:\n          method: POST\n          path: /q\n          query: {a: \"x*\", b: {any: [\"1\", \"2\"]}}\n          operation_type: query\n          fields: [viewer]\n      - {}\n    deny_rules:\n      - operation_type: mutation\n        params: {name: x}\n    allowed_ips: [10.0.0.0/8]\n    allow_encoded_slash: true\n    websocket_credential_rewrite: true\n    request_body_credential_rewrite: true\n    allow_uninspected_credentials: true\n    persisted_queries: allow_registered\n    graphql_persisted_queries:\n      abc: {operation_type: query, operation_name: Q, fields: [viewer]}\n    graphql_max_body_bytes: 1024\n    json_rpc_max_body_bytes: 2048\n    path: /graphql\n    credential_signing: sigv4\n    signing_service: s3\n    signing_region: us-east-1\nbinaries: [/usr/bin/a, {path: /usr/bin/b}]\n";
        let p = parse_profile(text, "yaml").unwrap().unwrap();
        assert_eq!(p.binaries, vec!["/usr/bin/a", "/usr/bin/b"]);
        let e = &p.endpoints[0];
        assert_eq!((e.ports.as_slice(), e.port), (&[443, 8443][..], 0));
        assert_eq!(
            (e.tls.as_str(), e.enforcement.as_str(), e.access.as_str()),
            ("skip", "audit", "")
        );
        let allow = e.rules[0].allow.as_ref().unwrap();
        assert_eq!(allow.query["a"].glob, "x*");
        assert_eq!(allow.query["b"].any, vec!["1", "2"]);
        assert_eq!(allow.fields, vec!["viewer"]);
        assert!(!allow.mcp_matchers);
        assert!(e.rules[1].allow.is_none());
        assert!(e.deny_rules[0].mcp_matchers);
        assert_eq!(e.graphql_persisted_queries["abc"].operation_name, "Q");
        assert!(e.allow_encoded_slash && e.websocket_credential_rewrite);
        assert!(e.request_body_credential_rewrite && e.allow_uninspected_credentials);
        assert_eq!(
            (e.graphql_max_body_bytes, e.json_rpc_max_body_bytes),
            (1024, 2048)
        );
        assert_eq!(
            (
                e.credential_signing.as_str(),
                e.signing_service.as_str(),
                e.signing_region.as_str()
            ),
            ("sigv4", "s3", "us-east-1")
        );
        assert!(!e.mcp);
        let mcp = parse_profile(
            "id: m\ndisplay_name: M\nendpoints:\n  - host: a.example.com\n    port: 443\n    protocol: mcp\n    mcp: {strict_tool_names: true}\n",
            "yaml",
        )
        .unwrap()
        .unwrap();
        assert!(mcp.endpoints[0].mcp);
        // The layer of a provider: the credentials' variables, once each.
        let gh = parse_profile(GITHUB_PROFILE, "yaml").unwrap().unwrap();
        let layer = gh.layer("work");
        assert_eq!(layer.provider, "work");
        assert_eq!(layer.credential_env_vars, vec!["GITHUB_TOKEN", "GH_TOKEN"]);
        assert!(layer.has_credentials && layer.credentialed());
        assert_eq!(layer.endpoints, gh.endpoints);
        // A field the model does not know fails the load, in an endpoint
        // and in its rules; so does a binary object with another field.
        for bad in [
            "endpoints:\n  - host: a.example.com\n    port: 443\n    timeout: 5\n",
            "endpoints:\n  - host: a.example.com\n    port: 443\n    rules:\n      - allow: {method: GET, verb: x}\n",
            "binaries: [{path: /a, harness: x}]\n",
        ] {
            let text = format!("id: x\ndisplay_name: X\n{bad}");
            assert!(parse_profile(&text, "yaml").is_err(), "{bad}");
        }
    }

    #[test]
    fn runtime_resolvable_credentials() {
        // The AWS shape of upstream's example profiles: a gateway-minted
        // primary credential co-mints its two siblings.
        let aws = "id: aws\ndisplay_name: AWS\ncredentials:\n  - name: access_key_id\n    env_vars: [AWS_ACCESS_KEY_ID]\n    required: true\n    refresh:\n      strategy: AWS-STS-Assume-Role\n      additional_outputs:\n        - output: secret_access_key\n          credential: secret_access_key\n  - name: secret_access_key\n    env_vars: [AWS_SECRET_ACCESS_KEY]\n    required: true\n  - name: session_token\n    env_vars: [AWS_SESSION_TOKEN]\n    required: true\n";
        let p = parse_profile(aws, "yaml").unwrap().unwrap();
        let need: Vec<&str> = p.required_static().map(|c| c.name.as_str()).collect();
        assert_eq!(need, vec!["session_token"]);
        // A strategy the gateway does not mint needs a static value, and so
        // does an unknown one.
        for strategy in ["static", "external", "oauth2_device_code"] {
            let text = format!(
                "id: x\ndisplay_name: X\ncredentials:\n  - name: t\n    required: true\n    refresh:\n      strategy: {strategy}\n"
            );
            let p = parse_profile(&text, "yaml").unwrap().unwrap();
            assert_eq!(p.required_static().count(), 1, "{strategy}");
            // No env_vars: the logical name is the stored key.
            assert_eq!(p.declared_keys(), BTreeSet::from(["t"]));
        }
        let grant = "{\"id\":\"tg\",\"display_name\":\"T\",\"credentials\":[{\"name\":\"t\",\"required\":true,\"token_grant\":{\"token_endpoint\":\"https://x\"}}]}";
        let p = parse_profile(grant, "json").unwrap().unwrap();
        assert_eq!(p.required_static().count(), 0);
    }

    #[test]
    fn ids_and_files() {
        assert!(
            parse_profile("id: GitHub\ndisplay_name: G\n", "yaml")
                .unwrap()
                .is_none()
        );
        assert!(
            parse_profile("id: a--b\ndisplay_name: G\n", "yaml")
                .unwrap()
                .is_none()
        );
        let p = parse_profile(
            "id: f\ndisplay_name: F\nfiles:\n  - path: /x\n    content: y\n",
            "yaml",
        )
        .unwrap()
        .unwrap();
        assert!(p.has_files);
        assert!(parse_profile("display_name: no id\n", "yaml").is_err());
        assert!(parse_profile("id: x\n", "toml").is_err());
    }

    #[test]
    fn loads_like_the_import() {
        let tmp = TempDir::new("profiles");
        let d = tmp.path();
        std::fs::write(d.join("github.yaml"), GITHUB_PROFILE).unwrap();
        std::fs::write(
            d.join("b.json"),
            "{\"id\":\"b\",\"display_name\":\"B\",\"credentials\":[]}",
        )
        .unwrap();
        // Not selected by the import: other extensions, directories.
        std::fs::write(d.join("README.md"), "not a profile").unwrap();
        std::fs::write(d.join("c.YAML"), "not: [valid").unwrap();
        std::fs::create_dir(d.join("sub.yaml")).unwrap();
        let p = load_dir(d).unwrap();
        assert_eq!(p.len(), 2);
        assert!(p.get("github").is_some() && p.get("b").is_some());
        // A selected file that does not parse fails the load.
        std::fs::write(d.join("bad.yml"), "id: [\n").unwrap();
        assert!(load_dir(d).is_err());
        std::fs::remove_file(d.join("bad.yml")).unwrap();
        // So does a duplicate id.
        std::fs::write(d.join("dup.yaml"), GITHUB_PROFILE).unwrap();
        assert!(load_dir(d).unwrap_err().to_string().contains("github"));
    }

    /// The SHA-256 of `third_party/openshell-providers/SHA256SUMS`: the
    /// `openshell-provider-profiles` artifact of the images built from the
    /// pinned commit (`scripts/build-image.sh`).
    const PINNED_PROFILES_SET: &str =
        "b02a3c21bbd00457c63db92103fb2f2a66d8ad6e5167bba3ae8a9e56c6d62912";

    /// Upstream's `providers/*.yaml` at the pinned commit, vendored
    /// unchanged (`third_party/openshell-providers/README.md`).
    pub fn pinned_profiles_dir() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../third_party/openshell-providers")
    }

    /// Why `dir` is not the vendored pinned profiles: a file that does not
    /// match `SHA256SUMS` (by name, in `LC_ALL=C` order, and SHA-256), a
    /// file `SHA256SUMS` does not list, or a set other than
    /// [`PINNED_PROFILES_SET`].
    fn vendored_profiles_error(dir: &Path) -> Option<String> {
        use sha2::{Digest as _, Sha256};
        let sums = match std::fs::read_to_string(dir.join("SHA256SUMS")) {
            Ok(s) => s,
            Err(e) => return Some(format!("SHA256SUMS: {e}")),
        };
        let set = hex::encode(Sha256::digest(sums.as_bytes()));
        if set != PINNED_PROFILES_SET {
            return Some(format!("the set is {set}, not {PINNED_PROFILES_SET}"));
        }
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| n != "README.md" && n != "SHA256SUMS")
            .collect();
        names.sort();
        let have: String = names
            .iter()
            .map(|n| {
                let bytes = std::fs::read(dir.join(n)).unwrap_or_default();
                format!("{}  {n}\n", hex::encode(Sha256::digest(&bytes)))
            })
            .collect();
        (have != sums).then(|| format!("the files are\n{have}not\n{sums}"))
    }

    #[test]
    fn pinned_profiles_are_upstreams() {
        let dir = pinned_profiles_dir();
        assert_eq!(vendored_profiles_error(&dir), None);
        // A changed, added or removed file is found.
        let tmp = TempDir::new("pinned-profiles");
        let copy = |to: &Path| {
            for e in std::fs::read_dir(&dir).unwrap() {
                let e = e.unwrap();
                std::fs::copy(e.path(), to.join(e.file_name())).unwrap();
            }
        };
        for (case, change) in [
            ("changed", 0),
            ("added", 1),
            ("removed", 2),
            ("resummed", 3),
        ] {
            let d = tmp.path().join(case);
            std::fs::create_dir(&d).unwrap();
            copy(&d);
            assert_eq!(vendored_profiles_error(&d), None, "{case}");
            match change {
                0 => {
                    let f = d.join("github.yaml");
                    let text = std::fs::read_to_string(&f).unwrap();
                    std::fs::write(&f, text.replace("binaries:", "binaries: ")).unwrap();
                }
                1 => std::fs::write(d.join("extra.yaml"), GITHUB_PROFILE).unwrap(),
                2 => std::fs::remove_file(d.join("cursor.yaml")).unwrap(),
                _ => {
                    // SHA256SUMS rewritten to match a changed file: the set
                    // no longer is the pinned one.
                    let f = d.join("github.yaml");
                    std::fs::write(&f, GITHUB_PROFILE).unwrap();
                    let sums = std::fs::read_to_string(d.join("SHA256SUMS")).unwrap();
                    let old = sums.lines().find(|l| l.ends_with("  github.yaml")).unwrap();
                    let new = format!(
                        "{}  github.yaml",
                        hex::encode(<sha2::Sha256 as sha2::Digest>::digest(GITHUB_PROFILE))
                    );
                    std::fs::write(d.join("SHA256SUMS"), sums.replace(old, &new)).unwrap();
                }
            }
            let err = vendored_profiles_error(&d);
            assert!(err.is_some(), "{case}");
        }
    }

    /// The model parses every profile of the pinned upstream release.
    #[test]
    fn upstream_example_profiles_parse() {
        let p = load_dir(&pinned_profiles_dir()).unwrap();
        assert_eq!(p.len(), 17);
        let gh = p.get("github").unwrap();
        assert_eq!(gh.required_static().count(), 1);
        assert_eq!(gh.endpoints.len(), 3);
        assert!(gh.has_credentialed_endpoints());
        assert!(!p.get("cursor").unwrap().has_credentialed_endpoints());
    }
}
