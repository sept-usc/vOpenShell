// SPDX-License-Identifier: Apache-2.0

//! The policy a sandbox gets once the rules of the providers it attaches
//! are composed in, and upstream's checks of that composed policy, modeled
//! (see the crate docs, "Provider rules composed in").
//!
//! For each attached provider whose type has a profile, the gateway builds
//! the profile's network rule (`ProviderTypeProfile::network_policy_rule`,
//! `openshell-providers` `src/profiles.rs:1022-1028`, with
//! `endpoint_to_proto` at `:1633-1680`) and composes it into the sandbox's
//! policy under the provider's reserved key (`compose_effective_policy`,
//! `openshell-policy` `src/compose.rs:52-90`). That composed policy is
//! checked three times:
//!
//! 1. at `sandbox create` (`openshell-server` `src/grpc/sandbox.rs:566-631`):
//!    credentialed endpoints left without L7 inspection
//!    (`validate_candidate_sandbox_credential_policy`, `src/grpc/policy.rs:2494-2513`
//!    with `:3280-3492`), endpoint ambiguity and the credential sources of
//!    signing endpoints (`validate_candidate_provider_attachments`,
//!    `:2382-2410`, with `:2034-2059` and `:2181-2293`);
//! 2. when the supervisor fetches its configuration (`load_sandbox_config`,
//!    `:2898-2944`): `validate_sandbox_policy` and the credentialed-endpoint
//!    check again;
//! 3. when the supervisor loads it (`openshell-supervisor-network`
//!    `src/opa.rs:446-505`): `validate_sandbox_policy`, endpoint ambiguity
//!    and the L7 validation.
//!
//! A refusal at 2 or 3 keeps the sandbox from becoming ready. The
//! controller creates the sandbox after ADMIT, so each of these refusals
//! would FAULT the boot; [`check`] makes them before ADMIT, in that order.
//! It also applies this crate's rules for destinations inside the CVM to
//! the endpoints the provider rules add.
//!
//! Profile features the rest of this crate does not model are refused: MCP
//! endpoints, `tool`/`params` matchers and a rule without `allow`.

use std::collections::BTreeMap;

use openshell_policy_schema::PolicyDocument;
use vopenshell_protocol::deploy::provider_rule_key;

use super::bounds::{self, Budget, Exhausted};
use super::host_pattern::HostPattern;
use super::proto::{
    self, Endpoint, GraphqlOperation, L7Match, Policy, QueryMatcher, Rule, TLS_SKIP,
};
use super::{ambiguity, glob, runtime, validate};
use crate::diag::{Q, Violations, joined};

/// Where upstream refuses a composed policy.
const COMPOSED_AT_CREATE: &str = "upstream OpenShell would refuse this policy with the rules of the sandbox's providers composed in, at sandbox create";
const COMPOSED_AT_LOAD: &str = "upstream OpenShell would refuse this policy with the rules of the sandbox's providers composed in, when the sandbox starts";

/// The AWS credentials a SigV4 signing endpoint needs from a provider
/// profile (`SIGV4_REQUIRED_CREDENTIAL_KEYS`, `src/grpc/policy.rs:2179`).
const SIGV4_REQUIRED_CREDENTIAL_KEYS: [&str; 2] = ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"];

/// One network endpoint of a provider profile, as the profile file spells it
/// (upstream `EndpointProfile`, `openshell-providers` `src/profiles.rs:333-361`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "mirrors upstream's independent endpoint toggles"
)]
pub struct ProfileEndpoint {
    /// Host pattern.
    pub host: String,
    /// Single port.
    pub port: u32,
    /// Ports (when non-empty, instead of `port`).
    pub ports: Vec<u32>,
    /// L7 protocol (empty: L4 only).
    pub protocol: String,
    /// TLS mode as written (`skip` disables inspection).
    pub tls: String,
    /// Access preset as written.
    pub access: String,
    /// Enforcement mode as written.
    pub enforcement: String,
    /// L7 allow rules.
    pub rules: Vec<ProfileRule>,
    /// Allowed destination addresses.
    pub allowed_ips: Vec<String>,
    /// L7 deny rules.
    pub deny_rules: Vec<ProfileMatch>,
    /// Keep percent-encoded `/` in paths.
    pub allow_encoded_slash: bool,
    /// Rewrite credential placeholders in WebSocket text messages.
    pub websocket_credential_rewrite: bool,
    /// Rewrite credential placeholders in request bodies.
    pub request_body_credential_rewrite: bool,
    /// Credentials may pass uninspected.
    pub allow_uninspected_credentials: bool,
    /// GraphQL persisted query mode.
    pub persisted_queries: String,
    /// Registered GraphQL persisted queries.
    pub graphql_persisted_queries: BTreeMap<String, ProfileGraphqlOperation>,
    /// GraphQL body limit.
    pub graphql_max_body_bytes: u32,
    /// JSON-RPC body limit.
    pub json_rpc_max_body_bytes: u32,
    /// The endpoint has an `mcp` section (not modeled: refused).
    pub mcp: bool,
    /// Path pattern.
    pub path: String,
    /// Request signing (`sigv4`, `sigv4:body`, `sigv4:no_body`).
    pub credential_signing: String,
    /// Signing service.
    pub signing_service: String,
    /// Signing region.
    pub signing_region: String,
}

/// One L7 allow rule of a profile endpoint (`L7RuleProfile`: `allow` is
/// optional in a profile).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProfileRule {
    /// The rule's `allow` matcher.
    pub allow: Option<ProfileMatch>,
}

/// An `allow` matcher or a deny rule of a profile endpoint
/// (`L7AllowProfile`, `L7DenyRuleProfile`: the same fields).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProfileMatch {
    /// HTTP method.
    pub method: String,
    /// Path glob.
    pub path: String,
    /// SQL command.
    pub command: String,
    /// Query parameter matchers.
    pub query: BTreeMap<String, ProfileQueryMatcher>,
    /// GraphQL operation type.
    pub operation_type: String,
    /// GraphQL operation name.
    pub operation_name: String,
    /// GraphQL root fields.
    pub fields: Vec<String>,
    /// The matcher has `params` or `tool` (MCP matchers; not modeled:
    /// refused).
    pub mcp_matchers: bool,
}

/// A query matcher (`L7QueryMatcherProfile`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProfileQueryMatcher {
    /// Glob.
    pub glob: String,
    /// Alternatives.
    pub any: Vec<String>,
}

/// A registered GraphQL operation (`GraphqlOperationProfile`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProfileGraphqlOperation {
    /// Operation type.
    pub operation_type: String,
    /// Operation name.
    pub operation_name: String,
    /// Root fields.
    pub fields: Vec<String>,
}

/// What one provider the sandbox attaches contributes, when its type has a
/// profile (upstream `provider_policy_context_from_records`,
/// `src/grpc/policy.rs:3280-3340`). Deploys give providers no config, so a
/// profile's endpoints are always active.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProviderLayer {
    /// The provider's name; its rule's key is
    /// [`vopenshell_protocol::deploy::provider_rule_key`] of it.
    pub provider: String,
    /// The profile's endpoints.
    pub endpoints: Vec<ProfileEndpoint>,
    /// The profile's binary paths.
    pub binaries: Vec<String>,
    /// The profile declares at least one credential.
    pub has_credentials: bool,
    /// The environment variables of the profile's credentials
    /// (`credential_env_vars`).
    pub credential_env_vars: Vec<String>,
}

impl ProviderLayer {
    /// Attaching the profile makes its endpoints credentialed (upstream
    /// `has_credentialed_endpoints`, `src/profiles.rs:1095-1101`): it
    /// declares credentials, or an endpoint signs requests.
    pub fn credentialed(&self) -> bool {
        self.has_credentials
            || self
                .endpoints
                .iter()
                .any(|e| !e.credential_signing.trim().is_empty())
    }

    /// `profile_declares_sigv4_credentials` (`src/grpc/policy.rs:2239-2244`).
    fn declares_sigv4_credentials(&self) -> bool {
        SIGV4_REQUIRED_CREDENTIAL_KEYS
            .iter()
            .all(|key| self.credential_env_vars.iter().any(|v| v == key))
    }
}

/// `endpoint_to_proto` (`src/profiles.rs:1633-1680`) for the modeled
/// subset.
fn endpoint_to_proto(e: &ProfileEndpoint) -> Result<Endpoint, String> {
    if e.mcp || e.protocol.eq_ignore_ascii_case("mcp") {
        return Err("an MCP endpoint".into());
    }
    let to_match = |m: &ProfileMatch| -> Result<L7Match, String> {
        if m.mcp_matchers {
            return Err("tool or params matchers".to_string());
        }
        Ok(L7Match {
            method: m.method.clone(),
            path: m.path.clone(),
            command: m.command.clone(),
            query: m
                .query
                .iter()
                .map(|(k, q)| {
                    (
                        k.clone(),
                        QueryMatcher {
                            glob: q.glob.clone(),
                            any: q.any.clone(),
                        },
                    )
                })
                .collect(),
            operation_type: m.operation_type.clone(),
            operation_name: m.operation_name.clone(),
            fields: m.fields.clone(),
        })
    };
    let rules = e
        .rules
        .iter()
        .map(|r| {
            r.allow
                .as_ref()
                .ok_or_else(|| "a rule without allow".to_string())
                .and_then(to_match)
        })
        .collect::<Result<_, _>>()?;
    let deny_rules = e
        .deny_rules
        .iter()
        .map(to_match)
        .collect::<Result<_, _>>()?;
    let (tls, enforcement, access) = proto::profile_mode_values(&e.tls, &e.enforcement, &e.access);
    Ok(Endpoint {
        host: e.host.clone(),
        port: e.port,
        protocol: e.protocol.clone(),
        tls,
        enforcement,
        access,
        rules,
        allowed_ips: e.allowed_ips.clone(),
        ports: e.ports.clone(),
        deny_rules,
        allow_encoded_slash: e.allow_encoded_slash,
        persisted_queries: e.persisted_queries.clone(),
        graphql_persisted_queries: e
            .graphql_persisted_queries
            .iter()
            .map(|(k, op)| {
                (
                    k.clone(),
                    GraphqlOperation {
                        operation_type: op.operation_type.clone(),
                        operation_name: op.operation_name.clone(),
                        fields: op.fields.clone(),
                    },
                )
            })
            .collect(),
        graphql_max_body_bytes: e.graphql_max_body_bytes,
        path: e.path.clone(),
        websocket_credential_rewrite: e.websocket_credential_rewrite,
        request_body_credential_rewrite: e.request_body_credential_rewrite,
        signing_service: e.signing_service.clone(),
        signing_region: e.signing_region.clone(),
        json_rpc_max_body_bytes: e.json_rpc_max_body_bytes,
        allow_uninspected_credentials: e.allow_uninspected_credentials,
        credential_signing: e.credential_signing.clone(),
    })
}

/// Each provider rule's key in the composed policy, with the layer it came
/// from.
type ProviderRules<'a> = Vec<(String, &'a ProviderLayer)>;

/// The composed policy: `base` plus each layer's rule
/// (`compose_effective_policy`), with its [`ProviderRules`].
fn compose<'a>(
    base: &Policy,
    layers: &'a [ProviderLayer],
) -> Result<(Policy, ProviderRules<'a>), String> {
    let mut effective = base.clone();
    let mut keys = Vec::with_capacity(layers.len());
    for layer in layers {
        let rule_name = provider_rule_key(&layer.provider);
        let endpoints = layer
            .endpoints
            .iter()
            .map(endpoint_to_proto)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|feature| {
                format!(
                    "the profile of provider {} has {feature}, whose acceptance by upstream OpenShell this crate does not model",
                    layer.provider
                )
            })?;
        // `unique_provider_rule_key`: a numeric suffix on a collision (the
        // deploy rules refuse colliding providers of one sandbox).
        let key = if effective.network_policies.contains_key(&rule_name) {
            (2u32..)
                .map(|n| format!("{rule_name}_{n}"))
                .find(|k| !effective.network_policies.contains_key(k))
                .unwrap_or_default()
        } else {
            rule_name.clone()
        };
        // `network_policy_rule` names the rule; `compose` keeps that name.
        effective.network_policies.insert(
            key.clone(),
            Rule {
                name: rule_name,
                endpoints,
                binaries: layer.binaries.clone(),
            },
        );
        keys.push((key, layer));
    }
    Ok((effective, keys))
}

/// Upstream `endpoint_ports`: the list, else the single port if set.
fn endpoint_ports(e: &Endpoint) -> Vec<u32> {
    if e.ports.is_empty() {
        (e.port > 0).then_some(e.port).into_iter().collect()
    } else {
        e.ports.clone()
    }
}

/// `endpoint_ports_for_validation` (`src/grpc/policy.rs:2261-2267`): the
/// list, else the single port even when unset.
fn endpoint_ports_for_validation(e: &Endpoint) -> Vec<u32> {
    if e.ports.is_empty() {
        vec![e.port]
    } else {
        e.ports.clone()
    }
}

/// `canonical_endpoint_path` (`src/grpc/policy.rs:3389-3394`).
fn canonical_endpoint_path(path: &str) -> String {
    match path.trim() {
        "" | "**" | "/**" => "/**".to_string(),
        path => path.to_string(),
    }
}

/// `host_patterns_overlap(left, right).unwrap_or(false)` (`openshell-core`
/// `src/host_pattern.rs:236-240`).
fn host_patterns_overlap(left: &str, right: &str, budget: &mut Budget) -> Result<bool, Exhausted> {
    match (HostPattern::new(left), HostPattern::new(right)) {
        (Ok(left), Ok(right)) => left.overlaps(&right, budget),
        _ => Ok(false),
    }
}

/// `contains_glob_syntax` (`src/grpc/policy.rs:2289-2293`).
fn contains_glob_syntax(value: &str) -> bool {
    value.contains(['*', '?', '['])
}

/// `EndpointPathPattern::new(pattern).matches(path)` (`openshell-core`
/// `src/endpoint_path.rs:26-69`, which upstream's `endpoint_path::matches`
/// calls): an empty pattern, `**` and `/**` match every path, a trailing
/// `/**` matches the named path and everything below it, other patterns
/// are globs, and an invalid glob matches only itself.
pub fn endpoint_path_matches(pattern: &str, path: &str) -> bool {
    if pattern == path || matches!(pattern, "" | "**" | "/**") {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix("/**") {
        return path == prefix
            || path
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/'));
    }
    glob::Pattern::new(pattern).is_ok_and(|p| p.matches(path))
}

/// `path_pattern_covers` (`src/grpc/policy.rs:2279-2287`).
fn path_pattern_covers(binding: &str, policy: &str) -> bool {
    if binding == policy || matches!(binding, "" | "**" | "/**") {
        return true;
    }
    if contains_glob_syntax(policy) {
        return false;
    }
    endpoint_path_matches(binding, policy)
}

/// `host_pattern_covers` (`src/grpc/policy.rs:2269-2277`).
fn host_pattern_covers(
    binding: &str,
    policy: &str,
    budget: &mut Budget,
) -> Result<bool, Exhausted> {
    if binding.eq_ignore_ascii_case(policy) {
        return Ok(true);
    }
    if contains_glob_syntax(policy) {
        return Ok(false);
    }
    match HostPattern::new(binding) {
        Ok(p) => p.matches(policy, budget),
        Err(_) => Ok(false),
    }
}

/// A credentialed endpoint scope (`CredentialedEndpointScope`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Scope {
    host: String,
    ports: Vec<u32>,
    path: String,
}

impl Scope {
    /// `endpoint_matches_credentialed_scope` (`src/grpc/policy.rs:3375-3387`).
    fn covers(&self, e: &Endpoint, budget: &mut Budget) -> Result<bool, Exhausted> {
        let ports = endpoint_ports(e);
        Ok(host_patterns_overlap(&e.host, &self.host, budget)?
            && (ports.is_empty()
                || self.ports.is_empty()
                || ports.iter().any(|p| self.ports.contains(p)))
            && path_pattern_covers(&self.path, &canonical_endpoint_path(&e.path)))
    }
}

/// The credentialed scopes of the credentialed layers' endpoints
/// (`provider_policy_context_from_records`).
fn credentialed_scopes(policy: &Policy, keys: &[(String, &ProviderLayer)]) -> Vec<Scope> {
    let mut scopes: Vec<Scope> = Vec::new();
    for (key, layer) in keys {
        if !layer.credentialed() {
            continue;
        }
        for e in policy
            .network_policies
            .get(key)
            .map(|r| r.endpoints.as_slice())
            .unwrap_or_default()
        {
            let scope = Scope {
                host: e.host.to_ascii_lowercase(),
                ports: endpoint_ports(e),
                path: canonical_endpoint_path(&e.path),
            };
            if !scopes.contains(&scope) {
                scopes.push(scope);
            }
        }
    }
    scopes
}

/// `stamp_provider_credentialed_endpoints` and
/// `validate_uninspected_credentialed_endpoints` (`src/grpc/policy.rs:3404-3490`):
/// the first credentialed endpoint that is L4-only or `tls: skip` without
/// `allow_uninspected_credentials`.
fn uninspected_credentialed(
    policy: &Policy,
    scopes: &[Scope],
    budget: &mut Budget,
) -> Result<Violations, Exhausted> {
    let mut violations = Violations::new();
    for (rule_name, rule) in &policy.network_policies {
        for e in &rule.endpoints {
            let mut covered = false;
            for scope in scopes {
                if scope.covers(e, budget)? {
                    covered = true;
                    break;
                }
            }
            if !covered {
                continue;
            }
            let mode = if e.protocol.trim().is_empty() {
                "L4-only"
            } else if e.tls == TLS_SKIP {
                "tls: skip"
            } else {
                continue;
            };
            if e.allow_uninspected_credentials {
                continue;
            }
            violations.push(format_args!(
                "credentialed endpoint '{}:{}' in rule '{}' uses {mode}; configure L7 inspection or explicitly set allow_uninspected_credentials: true",
                Q(&e.host),
                endpoint_ports(e).first().copied().unwrap_or(e.port),
                Q(rule_name)
            ));
            return Ok(violations);
        }
    }
    Ok(violations)
}

/// `validate_policy_signing_credential_sources` (`src/grpc/policy.rs:2181-2226`)
/// without `credential_binding` (refused): a signing endpoint needs an
/// attached provider whose profile declares the SigV4 credentials and whose
/// endpoints cover it.
fn signing_sources(
    policy: &Policy,
    keys: &[(String, &ProviderLayer)],
    budget: &mut Budget,
) -> Result<Violations, Exhausted> {
    let mut violations = Violations::new();
    // Whether `profile` covers every port of `e`.
    let profile_covers =
        |profile: &[Endpoint], e: &Endpoint, budget: &mut Budget| -> Result<bool, Exhausted> {
            for port in endpoint_ports_for_validation(e) {
                let mut port_covered = false;
                for p in profile {
                    if endpoint_ports_for_validation(p).contains(&port)
                        && host_pattern_covers(&p.host, &e.host, budget)?
                        && path_pattern_covers(&p.path, &e.path)
                    {
                        port_covered = true;
                        break;
                    }
                }
                if !port_covered {
                    return Ok(false);
                }
            }
            Ok(true)
        };
    for rule in policy.network_policies.values() {
        for e in &rule.endpoints {
            if e.credential_signing.is_empty() {
                continue;
            }
            let mut covered = false;
            for (key, layer) in keys {
                let profile = policy
                    .network_policies
                    .get(key)
                    .map(|r| r.endpoints.as_slice())
                    .unwrap_or_default();
                if layer.declares_sigv4_credentials()
                    && !profile.is_empty()
                    && profile_covers(profile, e, budget)?
                {
                    covered = true;
                    break;
                }
            }
            if !covered {
                violations.push(format_args!(
                    "credential_signing endpoint '{}:{}{}' has no resolvable AWS credential source; attach an endpoint-bearing provider profile that declares AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY and covers this endpoint, or set credential_binding.provider to an attached endpointless profile that declares those credentials",
                    Q(&e.host),
                    joined(&endpoint_ports_for_validation(e), ","),
                    Q(&e.path)
                ));
                return Ok(violations);
            }
        }
    }
    Ok(violations)
}

/// This crate's rules for destinations inside the CVM and for `tls: skip`
/// endpoints, on the endpoints the provider rules add (see
/// [`crate::checks::check_profile_endpoint`]).
fn cvm_destinations(policy: &Policy, keys: &[(String, &ProviderLayer)]) -> Result<(), String> {
    for (key, layer) in keys {
        for (i, e) in policy
            .network_policies
            .get(key)
            .map(|r| r.endpoints.as_slice())
            .unwrap_or_default()
            .iter()
            .enumerate()
        {
            crate::checks::check_profile_endpoint(
                &format!(
                    "network_policies.{key}.endpoints[{i}] (from the profile of provider {})",
                    layer.provider
                ),
                &e.host,
                &e.allowed_ips,
                &crate::checks::RequestChecks {
                    tls_skip: e.tls == TLS_SKIP,
                    protocol: &e.protocol,
                    access: e.access != 0,
                    rules: !e.rules.is_empty(),
                    deny_rules: !e.deny_rules.is_empty(),
                    enforcement: e.enforcement != 0,
                },
            )?;
        }
    }
    Ok(())
}

/// Upstream's acceptance of `doc` (one `crate::parse` accepted) with
/// `layers` composed in, and this crate's destination rules on the composed
/// provider endpoints (see the module docs). `layers` are the attached
/// providers whose type has a profile, in the deploy request's order.
pub(crate) fn check(doc: &PolicyDocument, layers: &[ProviderLayer]) -> Result<(), String> {
    let unmodeled = super::unmodeled(doc);
    if !unmodeled.is_empty() {
        return Err(format!(
            "the policy uses {}, whose acceptance by upstream OpenShell this crate does not model",
            unmodeled.join(", ")
        ));
    }
    let base = proto::to_proto(doc).map_err(|e| format!("{}: {e}", super::AT_CREATE))?;
    let (policy, keys) = compose(&base, layers)?;
    bounds::check(&policy)?;
    let mut budget = Budget::new();
    let scopes = credentialed_scopes(&policy, &keys);

    // 1. `sandbox create`.
    uninspected_credentialed(&policy, &scopes, &mut budget)?.refused(COMPOSED_AT_CREATE)?;
    ambiguity::find_endpoint_ambiguities(&policy, &mut budget)?.refused(COMPOSED_AT_CREATE)?;
    signing_sources(&policy, &keys, &mut budget)?.refused(COMPOSED_AT_CREATE)?;
    // 2. and 3. The configuration and the supervisor's policy load (the
    // credentialed-endpoint check and endpoint ambiguity are repeated there
    // and found above).
    validate::validate_sandbox_policy(&policy).refused(COMPOSED_AT_LOAD)?;
    runtime::validate_l7_policies(&policy).refused(COMPOSED_AT_LOAD)?;

    cvm_destinations(&policy, &keys)
}

#[cfg(test)]
mod tests {
    use super::*;

    const EMPTY: &str = "version: 1\n";

    fn host_patterns_overlap(left: &str, right: &str) -> bool {
        super::host_patterns_overlap(left, right, &mut Budget::new()).unwrap()
    }

    fn host_pattern_covers(binding: &str, policy: &str) -> bool {
        super::host_pattern_covers(binding, policy, &mut Budget::new()).unwrap()
    }

    fn parse(yaml: &str) -> PolicyDocument {
        crate::parse(yaml).unwrap()
    }

    /// The `github` layer with only its first endpoint (api.github.com:443,
    /// REST, read-only, enforce), changed by `f`.
    fn first_github_endpoint(f: impl FnOnce(&mut ProfileEndpoint)) -> ProviderLayer {
        let mut l = github();
        l.endpoints.truncate(1);
        f(&mut l.endpoints[0]);
        l
    }

    fn ep(host: &str, port: u32) -> ProfileEndpoint {
        ProfileEndpoint {
            host: host.into(),
            port,
            ..Default::default()
        }
    }

    fn rest(host: &str, access: &str) -> ProfileEndpoint {
        ProfileEndpoint {
            protocol: "rest".into(),
            access: access.into(),
            enforcement: "enforce".into(),
            ..ep(host, 443)
        }
    }

    fn allow(method: &str, path: &str) -> ProfileRule {
        ProfileRule {
            allow: Some(ProfileMatch {
                method: method.into(),
                path: path.into(),
                ..Default::default()
            }),
        }
    }

    /// Upstream's `providers/github.yaml` at the pinned commit, attached as
    /// provider `gh`.
    fn github() -> ProviderLayer {
        ProviderLayer {
            provider: "gh".into(),
            endpoints: vec![
                rest("api.github.com", "read-only"),
                ProfileEndpoint {
                    path: "/graphql".into(),
                    protocol: "graphql".into(),
                    ..rest("api.github.com", "read-only")
                },
                ProfileEndpoint {
                    rules: vec![
                        allow("GET", "**"),
                        allow("HEAD", "**"),
                        allow("OPTIONS", "**"),
                        allow("POST", "/**/git-upload-pack"),
                    ],
                    ..rest("github.com", "")
                },
            ],
            binaries: [
                "/usr/bin/gh",
                "/usr/local/bin/gh",
                "/usr/bin/git",
                "/usr/local/bin/git",
            ]
            .map(String::from)
            .to_vec(),
            has_credentials: true,
            credential_env_vars: vec!["GITHUB_TOKEN".into(), "GH_TOKEN".into()],
        }
    }

    /// The S3 shape of upstream's `providers/aws-s3.yaml`: signing
    /// endpoints and the SigV4 credentials.
    fn s3() -> ProviderLayer {
        let signed = |host: &str| ProfileEndpoint {
            credential_signing: "sigv4".into(),
            signing_service: "s3".into(),
            ..rest(host, "read-write")
        };
        ProviderLayer {
            provider: "s3".into(),
            endpoints: vec![
                signed("*.s3.amazonaws.com"),
                signed("s3.amazonaws.com"),
                signed("*.s3.*.amazonaws.com"),
                signed("s3.*.amazonaws.com"),
            ],
            binaries: vec![],
            has_credentials: true,
            credential_env_vars: [
                "AWS_ACCESS_KEY_ID",
                "AWS_SECRET_ACCESS_KEY",
                "AWS_SESSION_TOKEN",
            ]
            .map(String::from)
            .to_vec(),
        }
    }

    fn policy(endpoint: &str) -> String {
        format!(
            "version: 1\nnetwork_policies:\n  github_api:\n    endpoints:\n      - host: api.github.com\n        port: 443\n{endpoint}    binaries:\n      - path: /usr/bin/curl\n"
        )
    }

    fn composed(yaml: &str, layers: &[ProviderLayer]) -> Result<(), String> {
        check(&parse(yaml), layers)
    }

    #[test]
    fn composition_like_upstream() {
        let base = proto::to_proto(&parse(&policy(""))).unwrap();
        let mut second = github();
        second.provider = "GH".into();
        let layers = [github(), second];
        let (p, keys) = compose(&base, &layers).unwrap();
        let names: Vec<(&str, &str)> = p
            .network_policies
            .iter()
            .map(|(k, r)| (k.as_str(), r.name.as_str()))
            .collect();
        // The second `_provider_gh` gets a suffix and keeps the rule name.
        assert_eq!(
            names,
            vec![
                ("_provider_gh", "_provider_gh"),
                ("_provider_gh_2", "_provider_gh"),
                ("github_api", "github_api"),
            ]
        );
        assert_eq!(keys[1].0, "_provider_gh_2");
        let rule = &p.network_policies["_provider_gh"];
        assert_eq!(rule.binaries.len(), 4);
        assert_eq!(rule.endpoints[1].path, "/graphql");
        assert_eq!(rule.endpoints[2].rules.len(), 4);
        // The authored rule is unchanged.
        assert_eq!(
            p.network_policies["github_api"].endpoints[0].host,
            "api.github.com"
        );
    }

    /// The review's example: the authored rule alone is accepted, but the
    /// `github` profile's endpoint for the same host and port enforces, so
    /// the composed policy is ambiguous. Upstream's own verdict (the
    /// pinned commit, `scripts/policy-vectors` on the composed policy):
    /// "network policies '_provider_gh' endpoint[0] (api.github.com:443) and
    /// 'github_api' endpoint[0] (api.github.com:443) overlap on port(s) 443
    /// with conflicting metadata: enforcement=1 vs 2".
    #[test]
    fn ambiguity_with_provider_rules() {
        let audit = policy(
            "        protocol: rest\n        access: read-only\n        enforcement: audit\n",
        );
        crate::upstream_acceptance(&audit).unwrap();
        composed(&audit, &[]).unwrap();
        let e = composed(&audit, &[github()]).unwrap_err();
        assert!(e.starts_with(COMPOSED_AT_CREATE), "{e}");
        assert!(
            e.contains("network policies '_provider_gh' endpoint[0] and 'github_api' endpoint[0] overlap on port(s) 443 with conflicting metadata: enforcement=1 vs 2"),
            "{e}"
        );
        // The same endpoint as the profile's is not ambiguous; nor is one
        // with a more specific path.
        for ok in [
            "        protocol: rest\n        access: read-only\n        enforcement: enforce\n",
            "        protocol: rest\n        access: read-write\n        enforcement: enforce\n",
            "        path: /repos/**\n        protocol: rest\n        access: read-only\n        enforcement: audit\n",
        ] {
            composed(&policy(ok), &[github()]).unwrap();
        }
        // Other connection metadata conflicts too (an explicit TCP endpoint
        // is inspected for the credential check, so only ambiguity refuses
        // it).
        let tcp = composed(&policy("        protocol: tcp\n"), &[github()]).unwrap_err();
        assert!(
            tcp.contains("transparent_tcp_eligible=false vs true"),
            "{tcp}"
        );
        // So do two providers whose profiles disagree.
        let mut audit_profile = github();
        audit_profile.provider = "other".into();
        audit_profile.endpoints[0].enforcement = "audit".into();
        let e = composed(EMPTY, &[github(), audit_profile]).unwrap_err();
        assert!(
            e.contains("'_provider_gh' endpoint[0] and '_provider_other' endpoint[0]"),
            "{e}"
        );
    }

    /// The example policies the end-to-end runs deploy with a `github`
    /// provider compose with its profile.
    #[test]
    fn example_policies_compose_with_github() {
        let examples = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples");
        for rel in ["private-agent/policy.yaml", "public-service/policy.yaml"] {
            let yaml = std::fs::read_to_string(examples.join(rel)).unwrap();
            crate::admitted_policy(&yaml).unwrap_or_else(|e| panic!("{rel}: {e}"));
            composed(&yaml, &[github()]).unwrap_or_else(|e| panic!("{rel}: {e}"));
        }
    }

    /// Upstream's `providers/openrouter.yaml` at the pinned commit,
    /// attached as provider `openrouter`.
    fn openrouter() -> ProviderLayer {
        ProviderLayer {
            provider: "openrouter".into(),
            endpoints: vec![rest("openrouter.ai", "read-write")],
            binaries: vec!["/usr/local/bin/opencode".into()],
            has_credentials: true,
            credential_env_vars: vec!["OPENROUTER_API_KEY".into()],
        }
    }

    /// The policies of the coding agent examples (pi-agent and
    /// opencode-agent) compose with the `openrouter` profile both attach:
    /// Pi's own rule for Node.js has the profile's connection settings, and
    /// opencode's policy has no rule. The same rule in audit mode would make
    /// the composed policy ambiguous, which upstream refuses at `sandbox
    /// create`.
    #[test]
    fn example_policies_compose_with_openrouter() {
        let examples = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples");
        for rel in ["pi-agent/policy.yaml", "opencode-agent/policy.yaml"] {
            let yaml = std::fs::read_to_string(examples.join(rel)).unwrap();
            crate::admitted_policy(&yaml).unwrap_or_else(|e| panic!("{rel}: {e}"));
            composed(&yaml, &[openrouter()]).unwrap_or_else(|e| panic!("{rel}: {e}"));
        }
        let pi = std::fs::read_to_string(examples.join("pi-agent/policy.yaml")).unwrap();
        assert!(pi.contains("enforcement: enforce"));
        let audit = pi.replace("enforcement: enforce", "enforcement: audit");
        composed(&audit, &[]).unwrap();
        let e = composed(&audit, &[openrouter()]).unwrap_err();
        assert!(
            e.contains("'_provider_openrouter' endpoint[0] and 'openrouter-inference' endpoint[0] overlap on port(s) 443 with conflicting metadata: enforcement=1 vs 2"),
            "{e}"
        );
    }

    #[test]
    fn uninspected_credentials() {
        let e = composed(&policy(""), &[github()]).unwrap_err();
        assert_eq!(
            e,
            format!(
                "{COMPOSED_AT_CREATE}: credentialed endpoint 'api.github.com:443' in rule 'github_api' uses L4-only; configure L7 inspection or explicitly set allow_uninspected_credentials: true"
            )
        );
        // `tls: skip` with an explicit TCP protocol, which the deploy checks
        // accept as authored, and with request checks, which they refuse
        // (`checks::check_tls_skip`) and upstream refuses here first.
        let tcp_skip = policy("        protocol: tcp\n        tls: skip\n");
        // Refused since receiver binding (`checks::check_receiver_binding`).
        assert!(crate::admitted_policy(&tcp_skip).is_err());
        let rest_skip = policy(
            "        protocol: rest\n        access: read-only\n        enforcement: enforce\n        tls: skip\n",
        );
        assert!(crate::admitted_policy(&rest_skip).is_err());
        for yaml in [tcp_skip, rest_skip] {
            let skip = composed(&yaml, &[github()]).unwrap_err();
            assert!(skip.contains("uses tls: skip"), "{skip}");
        }
        // Overlapping host patterns and port lists.
        for host in [
            "*.github.com",
            "**.github.com",
            "API.GITHUB.COM",
            "github.com",
        ] {
            let yaml = format!(
                "version: 1\nnetwork_policies:\n  r:\n    endpoints:\n      - host: \"{host}\"\n        port: 443\n"
            );
            let e = composed(&yaml, &[github()]).unwrap_err();
            assert!(e.contains("uses L4-only"), "{host}: {e}");
        }
        // Accepted: an opt-in, another port or host, a profile without
        // credentials.
        composed(
            &policy("        allow_uninspected_credentials: true\n"),
            &[github()],
        )
        .unwrap();
        let other = "version: 1\nnetwork_policies:\n  r:\n    endpoints:\n      - host: api.github.com\n        port: 8443\n      - host: example.com\n        port: 443\n";
        composed(other, &[github()]).unwrap();
        let mut plain = github();
        plain.has_credentials = false;
        composed(
            &policy("        allow_uninspected_credentials: true\n"),
            std::slice::from_ref(&plain),
        )
        .unwrap();
        // A credentialed profile's own L4 endpoint is refused unless it
        // opts in (upstream's copilot profile opts in).
        let mut l4 = github();
        l4.endpoints.push(ep("telemetry.example.com", 443));
        let e = composed(EMPTY, std::slice::from_ref(&l4)).unwrap_err();
        assert!(
            e.contains("'telemetry.example.com:443' in rule '_provider_gh'"),
            "{e}"
        );
        l4.endpoints[3].allow_uninspected_credentials = true;
        composed(EMPTY, &[l4]).unwrap();
        // Without credentials, L4 endpoints are not credentialed (cursor).
        plain.endpoints.push(ep("telemetry.example.com", 443));
        composed(EMPTY, &[plain]).unwrap();
    }

    #[test]
    fn signing_endpoints() {
        composed(EMPTY, &[s3()]).unwrap();
        // Without the SigV4 credentials there is no credential source.
        let mut no_keys = s3();
        no_keys.credential_env_vars = vec!["AWS_SESSION_TOKEN".into()];
        let e = composed(EMPTY, &[no_keys]).unwrap_err();
        assert!(
            e.contains("credential_signing endpoint '*.s3.amazonaws.com:443' has no resolvable AWS credential source"),
            "{e}"
        );
        // The signing fields are validated when the sandbox starts.
        for (field, why) in [
            (
                "credential_signing",
                "unrecognized credential_signing value 'sigv5'",
            ),
            (
                "signing_service",
                "credential_signing set but signing_service is empty",
            ),
            (
                "request_body_credential_rewrite",
                "both credential_signing and request_body_credential_rewrite",
            ),
        ] {
            // One endpoint: two signing endpoints that disagree are already
            // ambiguous at create.
            let mut bad = s3();
            bad.endpoints.truncate(1);
            match field {
                "credential_signing" => bad.endpoints[0].credential_signing = "sigv5".into(),
                "signing_service" => bad.endpoints[0].signing_service.clear(),
                _ => bad.endpoints[0].request_body_credential_rewrite = true,
            }
            let e = composed(EMPTY, &[bad]).unwrap_err();
            assert!(e.starts_with(COMPOSED_AT_LOAD), "{field}: {e}");
            assert!(e.contains(why), "{field}: {e}");
        }
        // An authored L7 rule of the same path specificity on a signed host
        // conflicts with the signing endpoint.
        let bucket = "version: 1\nnetwork_policies:\n  r:\n    endpoints:\n      - host: bucket.s3.amazonaws.com\n        port: 443\n        protocol: rest\n        access: read-only\n        enforcement: enforce\n";
        let e = composed(bucket, &[s3()]).unwrap_err();
        assert!(e.contains("credential_signing=\"sigv4\" vs \"\""), "{e}");
    }

    #[test]
    fn profile_endpoint_validation() {
        let refused_at_load = |layer: ProviderLayer, why: &str| {
            let e = composed(EMPTY, &[layer]).unwrap_err();
            assert!(e.starts_with(COMPOSED_AT_LOAD), "{why}: {e}");
            assert!(e.contains(why), "{why}: {e}");
        };
        // Mode values upstream converts but refuses.
        refused_at_load(
            first_github_endpoint(|e| e.tls = "terminate".into()),
            "unknown tls value 'terminate'",
        );
        refused_at_load(
            first_github_endpoint(|e| e.tls = "bogus".into()),
            "unknown tls enum value -1",
        );
        refused_at_load(
            first_github_endpoint(|e| e.enforcement = "strict".into()),
            "unknown enforcement enum value -1",
        );
        // L7 rules: an access preset and rules together; a two-label host
        // wildcard (the supervisor's own check).
        refused_at_load(
            first_github_endpoint(|e| e.rules = vec![allow("GET", "/x")]),
            "rules and access are mutually exclusive",
        );
        refused_at_load(
            first_github_endpoint(|e| e.host = "api.*".into()),
            "TLD wildcard 'api.*'",
        );
        // An unknown mode next to another endpoint of the same host is
        // already ambiguous at create, as upstream finds it.
        let mut bogus = github();
        bogus.endpoints[0].tls = "bogus".into();
        let e = composed(EMPTY, &[bogus]).unwrap_err();
        assert!(
            e.starts_with(COMPOSED_AT_CREATE) && e.contains("tls=-1 vs 0"),
            "{e}"
        );
        // Features this crate does not model.
        let unmodeled = |layer: ProviderLayer, why: &str| {
            let e = composed(EMPTY, &[layer]).unwrap_err();
            assert!(
                e.contains(&format!("the profile of provider gh has {why}"))
                    && e.contains("does not model"),
                "{why}: {e}"
            );
        };
        unmodeled(
            first_github_endpoint(|e| e.protocol = "MCP".into()),
            "an MCP endpoint",
        );
        unmodeled(first_github_endpoint(|e| e.mcp = true), "an MCP endpoint");
        unmodeled(
            first_github_endpoint(|e| e.rules = vec![ProfileRule { allow: None }]),
            "a rule without allow",
        );
        unmodeled(
            first_github_endpoint(|e| {
                e.deny_rules = vec![ProfileMatch {
                    mcp_matchers: true,
                    ..Default::default()
                }];
            }),
            "tool or params matchers",
        );
    }

    #[test]
    fn provider_destinations_inside_the_cvm() {
        let with_host = |host: &str, ips: &[&str]| {
            let mut l = github();
            l.has_credentials = false;
            l.endpoints = vec![ProfileEndpoint {
                allowed_ips: ips.iter().map(|s| s.to_string()).collect(),
                ..ep(host, 443)
            }];
            composed(EMPTY, &[l])
        };
        for (host, ips, why) in [
            ("host.openshell.internal", &[][..], "reaches the CVM itself"),
            ("*.openshell.internal", &[], "reaches the CVM itself"),
            ("h?st.openshell.internal", &[], "not supported"),
            ("x.localhost", &[], "under .localhost"),
            ("127.0.0.1", &[], "loopback"),
            ("*.0.0.1", &[], "numeric"),
            ("", &["10.0.0.0/8"], "has no host"),
            ("api.example.com", &["169.254.0.0/16"], "overlaps"),
        ] {
            let e = with_host(host, ips).unwrap_err();
            assert!(
                e.contains("from the profile of provider gh") && e.contains(why),
                "{host}: {e}"
            );
        }
        // Glob syntax upstream's profiles use, whose last label keeps every
        // match away from the CVM's names.
        for host in [
            "*-aiplatform.googleapis.com",
            "inference.generativeai.*.oci.oraclecloud.com",
            "*.s3.*.amazonaws.com",
            "**.example.com",
            "api.example.com",
        ] {
            with_host(host, &[]).unwrap_or_else(|e| panic!("{host}: {e}"));
        }
    }

    /// A provider endpoint with `tls: skip` and request checks is refused
    /// like an authored one (`checks::check_tls_skip`): upstream accepts
    /// it and relays its CONNECT tunnels raw. `tls: skip` alone, or with
    /// `protocol: tcp`, is accepted.
    #[test]
    fn provider_tls_skip_with_request_checks() {
        type Change = fn(&mut ProfileEndpoint);
        let with = |f: Change| {
            let mut l = github();
            l.has_credentials = false;
            let mut e = ProfileEndpoint {
                tls: "skip".into(),
                ..ep("api.example.com", 443)
            };
            f(&mut e);
            l.endpoints = vec![e];
            composed(EMPTY, &[l])
        };
        let cases: [(Change, &str); 5] = [
            (
                |e| {
                    e.protocol = "rest".into();
                    e.access = "read-only".into();
                    e.enforcement = "enforce".into();
                },
                "protocol \"rest\", access, enforcement",
            ),
            (
                |e| {
                    e.protocol = "websocket".into();
                    e.rules = vec![allow("GET", "/ws")];
                },
                "protocol \"websocket\", rules",
            ),
            (
                |e| {
                    e.protocol = "rest".into();
                    e.access = "read-write".into();
                    e.deny_rules = vec![ProfileMatch {
                        method: "DELETE".into(),
                        path: "/**".into(),
                        ..Default::default()
                    }];
                },
                "protocol \"rest\", access, deny_rules",
            ),
            (
                |e| e.enforcement = "audit".into(),
                "together with enforcement:",
            ),
            (|e| e.access = "full".into(), "together with access:"),
        ];
        for (f, want) in cases {
            let err = with(f).unwrap_err();
            assert!(
                err.contains(
                    "network_policies._provider_gh.endpoints[0] (from the profile of provider gh) sets tls: skip together with"
                ) && err.contains(want),
                "{want}: {err}"
            );
        }
        // tls: skip alone passes check_tls_skip, and receiver binding then
        // refuses it on a named host, as for the policy's own endpoints.
        let named: [Change; 3] = [
            |_| {},
            |e| e.protocol = "tcp".into(),
            |e| e.protocol = "TCP".into(),
        ];
        for f in named {
            let err = with(f).unwrap_err();
            assert!(err.contains("(receiver binding)"), "{err}");
        }
    }

    /// The work bounds apply to the composed policy: the provider rules'
    /// endpoints count.
    #[test]
    fn composed_policy_is_bounded() {
        let endpoints = |n: usize| {
            let mut yaml = String::from("version: 1\nnetwork_policies:\n  r:\n    endpoints:\n");
            for i in 0..n {
                yaml.push_str(&format!("      - {{host: h{i}.example.com, port: 443}}\n"));
            }
            yaml
        };
        let profile = github().endpoints.len();
        let at_limit = endpoints(bounds::MAX_ENDPOINTS - profile);
        crate::upstream_acceptance(&at_limit).unwrap();
        composed(&at_limit, &[github()]).unwrap();
        let over = endpoints(bounds::MAX_ENDPOINTS - profile + 1);
        crate::upstream_acceptance(&over).unwrap();
        let e = composed(&over, &[github()]).unwrap_err();
        assert!(
            e.contains("exceeds the limits of vopenshell's policy checks: it has 1025 endpoints"),
            "{e}"
        );
    }

    #[test]
    fn host_overlap_like_upstream() {
        // Upstream's own cases (`openshell-core` host_pattern tests and the
        // prover's).
        assert!(host_patterns_overlap("api.github.com", "API.GitHub.com"));
        assert!(!host_patterns_overlap("api.github.com", "github.com"));
        assert!(host_patterns_overlap(
            "*.s3.amazonaws.com",
            "bucket.s3.amazonaws.com"
        ));
        assert!(!host_patterns_overlap(
            "*.s3.amazonaws.com",
            "s3.amazonaws.com"
        ));
        assert!(host_patterns_overlap(
            "**.amazonaws.com",
            "s3.*.amazonaws.com"
        ));
        assert!(host_patterns_overlap(
            "*.s3.*.amazonaws.com",
            "a.s3.us-east-1.amazonaws.com"
        ));
        assert!(host_patterns_overlap("**", "api.github.com"));
        assert!(!host_patterns_overlap("**.github.com", "github.com"));
        assert!(host_patterns_overlap(
            "*-api.example.com",
            "tenant-api.example.com"
        ));
        assert!(!host_patterns_overlap(
            "*-api.example.com",
            "tenant.example.com"
        ));
        // Invalid patterns overlap nothing (upstream's `unwrap_or(false)`).
        assert!(!host_patterns_overlap("api.github.com.", "api.github.com"));
        assert!(!host_patterns_overlap("", "**"));
        assert!(!host_patterns_overlap("{a,b}.com", "a.com"));
    }

    #[test]
    fn path_cover_like_upstream() {
        assert!(path_pattern_covers("/**", "/v1/messages"));
        assert!(path_pattern_covers("/graphql", "/graphql"));
        assert!(!path_pattern_covers("/graphql", "/**"));
        assert!(!path_pattern_covers("/graphql", "/graphql/x"));
        assert!(path_pattern_covers("/v1/**", "/v1"));
        assert!(path_pattern_covers("/v1/**", "/v1/chat"));
        assert!(!path_pattern_covers("/v1/**", "/v10"));
        assert!(path_pattern_covers("/v*/messages", "/v1/messages"));
        assert!(path_pattern_covers("/v1/*", "/v1/chat/messages"));
        assert!(!path_pattern_covers(
            "/v1/*/messages",
            "/v1/chat/completions"
        ));
        assert!(!path_pattern_covers("/v1/*", "/v1*"));
        // An invalid glob matches only itself.
        assert!(!path_pattern_covers("/a**b", "/axb"));
        assert!(path_pattern_covers("[", "["));
        assert!(path_pattern_covers("/a/[bc]", "/a/b"));
        assert_eq!(canonical_endpoint_path(" /** "), "/**");
        assert_eq!(canonical_endpoint_path(" /x "), "/x");
        assert!(host_pattern_covers(
            "*.s3.amazonaws.com",
            "b.s3.amazonaws.com"
        ));
        assert!(!host_pattern_covers(
            "*.s3.amazonaws.com",
            "*.s3.amazonaws.com.x"
        ));
        assert!(host_pattern_covers(
            "*.S3.amazonaws.com",
            "*.s3.amazonaws.com"
        ));
    }

    /// Upstream's own cases (`openshell-core` `src/endpoint_path.rs:75-101`).
    #[test]
    fn endpoint_path_matches_like_upstream() {
        assert!(endpoint_path_matches("", "/v1/messages"));
        assert!(endpoint_path_matches("**", "/v1/messages"));
        assert!(endpoint_path_matches("/**", "/v1/messages"));
        assert!(endpoint_path_matches("/v1/**", "/v1"));
        assert!(endpoint_path_matches("/v1/**", "/v1/messages"));
        assert!(endpoint_path_matches("/v1/**", "/v1/chat/messages"));
        assert!(!endpoint_path_matches("/v1/**", "/v2/messages"));
        assert!(!endpoint_path_matches("/v1/**", "/v10"));
        assert!(endpoint_path_matches("/v*/messages", "/v1/messages"));
        assert!(!endpoint_path_matches("/v*/messages", "/v1/completions"));
        assert!(endpoint_path_matches("/v1/*", "/v1/chat/messages"));
        assert!(!endpoint_path_matches(
            "/v1/*/messages",
            "/v1/chat/completions"
        ));
        assert!(endpoint_path_matches("[", "["));
        assert!(!endpoint_path_matches("[", "/v1/messages"));
    }
}
