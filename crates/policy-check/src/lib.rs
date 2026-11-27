// SPDX-License-Identifier: Apache-2.0

//! Pure checks of the OpenShell policies in deploy requests.
//!
//! The verifier (claim `policy.effective`), the client (before it signs a
//! request) and the guest controller (before ADMIT) all run this crate, so
//! a policy the verifier would refuse is refused before anything is
//! recorded. It does no I/O and depends only on `vopenshell-protocol` and
//! upstream's authored policy schema, vendored unmodified in
//! `third_party/openshell-policy-schema`.
//!
//! # The effective policy against the admitted one
//!
//! ADMIT carries the owner-signed policy YAML of the boot's sandbox;
//! READBACK carries the effective policy OpenShell reports for it
//! (`openshell sandbox get`, JSON in upstream's authored schema).
//! [`compare`] checks that the second is the first, after OpenShell's own
//! conversion, plus only the additions upstream makes at the pinned commit:
//!
//! 1. **Conversion.** The CLI parses the YAML (`openshell-policy-schema`),
//!    converts it to protobuf, the gateway canonicalizes it, and `sandbox
//!    get` renders it back. For the supported subset, that round trip
//!    changes only: an empty rule `name` becomes the rule key; `ports` with
//!    one element is rendered as `port`, and `ports` with several hides
//!    `port`; a query matcher with no alternatives (`{any: []}`) is rendered
//!    as the empty glob `""`; an empty `process` section and a `json_rpc`
//!    section without a body limit disappear; and version 0 is rendered as
//!    version 1. [`model_conversion`] applies exactly these.
//!    `tests/fixtures/policy-vectors.json`, produced by upstream's own code
//!    (`scripts/gen-policy-vectors.sh`), checks the model.
//! 2. **Baseline paths.** When the policy has network rules, the supervisor
//!    appends the baseline paths that exist in the image and are not listed
//!    yet ([`BASELINE_READ_ONLY`], [`BASELINE_READ_WRITE`]; upstream
//!    `PROXY_BASELINE_READ_ONLY`/`_READ_WRITE` in
//!    `crates/openshell-supervisor/src/lib.rs`), creating the filesystem
//!    section with `include_workdir: true` if there was none.
//! 3. **Provider rules.** Every provider of the deploy request is attached
//!    to the sandbox. For each one whose type has a profile, the gateway
//!    adds the profile's network rule under the reserved key
//!    [`provider_rule_key`] of the provider's name
//!    (`crates/openshell-policy/src/compose.rs`); a profile without
//!    endpoints adds an empty rule, which still makes the policy networked
//!    for the baseline paths (2). ADMIT refuses providers whose keys
//!    collide, so upstream adds no collision suffix and each key belongs to
//!    exactly one provider; any other `_provider_` key fails. The rule's
//!    content comes from the release's provider profiles: it is shown in
//!    full in the claim detail, not checked.
//!
//! Anything else that differs is a FAIL. Policies that use features whose
//! conversion this crate does not model (MCP endpoints, `tool`/`params`
//! matchers, keys with the reserved provider prefix) are refused with that
//! reason: the comparison fails closed.
//!
//! # No network middlewares
//!
//! vOpenShell runs no network middleware: no middleware container, and not
//! upstream's built-in `openshell/regex` either. Every function of this
//! crate that takes a policy YAML refuses one with a non-empty
//! `network_middlewares` section before anything else looks at it (an empty
//! section is the same as none), so no check here models middleware
//! entries.
//!
//! # Rules for policies inside the CVM
//!
//! [`check_policy`] (design section 5) refuses, before ADMIT and again in the
//! verifier:
//! - endpoint hosts that reach the CVM itself: the gateway aliases
//!   `host.openshell.internal`, `host.docker.internal` and
//!   `host.containers.internal` (upstream maps them to the gateway's
//!   loopback address, where its API and the sandbox's own service routes
//!   listen without the endpoint's caller authentication), `localhost` and
//!   `*.localhost`, any host pattern that matches one of them, IP literals
//!   that are loopback, unspecified or link-local (including IPv4-mapped
//!   IPv6 and the cloud metadata server 169.254.169.254) and numeric hosts
//!   that are not canonical IPv4 literals (case-insensitive, one trailing
//!   dot ignored);
//! - endpoint hosts in any syntax other than an IP literal or plain DNS
//!   labels (letters, digits, `-`, `_`), optionally after a first label `*`
//!   (one label) or `**` (one or more): upstream's two host matchers give
//!   `?`, `[...]`, `{a,b}`, `\` and a `*` inside a label glob meaning, so
//!   such a host could match a gateway alias (see [`check_host`]);
//! - endpoints without a host (absent or empty): upstream matches them
//!   against every host name, the gateway aliases included, and chooses the
//!   gateway's address for an alias before it applies `allowed_ips`;
//! - an endpoint with `tls: skip` that also sets a `protocol` other than
//!   `tcp`, `access`, `rules`, `deny_rules` or `enforcement`: upstream
//!   relays every CONNECT tunnel to a `tls: skip` endpoint as raw bytes, so
//!   those request checks would not apply to HTTPS traffic;
//! - `allowed_ips` entries overlapping 127.0.0.0/8, 169.254.0.0/16,
//!   0.0.0.0/8, `::1`, `::` or fe80::/10 (also as IPv4-mapped IPv6), and
//!   entries that do not parse.
//!
//! A hostname that DNS resolves to such an address is not detectable here;
//! upstream's supervisor refuses loopback, unspecified and link-local
//! resolved addresses for every policy host.
//!
//! # Landlock path rules
//!
//! [`check_landlock`] applies the rules that keep the filesystem access
//! Landlock grants within what the policy and the listed additions say
//! (`hard_requirement`, normalized paths, nothing beneath `/proc` or
//! `/sys` and only device nodes beneath `/dev`, nothing beneath a
//! read-write path, and a working directory that is a listed read-write
//! path); see the `landlock` module. It is separate from
//! [`admitted_policy`] because it needs to know whether the sandbox is
//! networked and, where known, its working directory.
//!
//! The ledger tracker (`vopenshell_protocol::tracker`) requires READBACK to
//! record a workspace root exactly when `include_workdir` is in effect for
//! the sandbox's policy. It cannot parse policies, so every reader of a
//! ledger gets its tracker from [`ledger_tracker`] or [`parse_ledger`],
//! which give it [`include_workdir_effective`].
//!
//! # Upstream's acceptance
//!
//! The controller creates the sandbox after ADMIT, and a policy upstream
//! refuses there FAULTs the boot, which uses up its only deployment.
//! [`upstream_acceptance`] therefore ports, from upstream's code at the
//! pinned commit, every refusal that depends only on the policy, of
//! `openshell sandbox create` (the CLI's conversion to protobuf, the
//! gateway's policy size limit, `validate_sandbox_policy`: process identity,
//! filesystem paths, endpoint hosts, ports and wildcards, and L7 rules;
//! endpoint ambiguity) and of the supervisor's policy load (its L7
//! validation), which keeps the sandbox from becoming ready. It covers the
//! policy as authored: it cannot decide the workload identity against the
//! image, or anything that depends on the providers the sandbox attaches
//! (see below); it refuses `credential_binding` and `credential_signing`,
//! whose validation needs the providers' records. The tests check its
//! verdict against upstream's own in the policy vectors (`upstream_error`,
//! `upstream_create_error`, `upstream_runtime_error`) and its protobuf size
//! against upstream's (`upstream_policy_bytes`).
//!
//! The guest runs these checks inside the CVM before ADMIT, so their work is
//! bounded whatever the policy holds. Before the pattern overlap searches
//! (endpoint ambiguity and the provider-rule checks below), a policy is
//! refused with more than [`MAX_ENDPOINTS`] endpoints (provider rules
//! included), an endpoint host of more than [`MAX_HOST_PATTERN_BYTES`]
//! bytes, [`MAX_HOST_PATTERN_LABELS`] labels or [`MAX_RECURSIVE_LABELS`]
//! `**` labels, or an endpoint `path` of more than
//! [`MAX_ENDPOINT_PATH_BYTES`] bytes; and the searches of one check share a
//! budget of [`MAX_SEARCH_STEPS`] steps (each a memoized search over pairs
//! of pattern positions), past which the policy is refused. These limits
//! are this crate's, far above real policies, not upstream's; they fail
//! closed. Endpoint ambiguity stops collecting after 32 conflicting pairs.
//! Refusals are bounded too (`diag.rs`): each check lists at most three
//! violations, each cut at 1 KiB while it is formatted, quotes at most 128
//! bytes of any name or value from the policy, and counts the others
//! without formatting them.
//!
//! # Provider rules composed in
//!
//! At `sandbox create` the gateway composes the network rule of every
//! attached provider whose type has a profile into the sandbox's policy
//! (under [`provider_rule_key`]), and it, the sandbox's configuration and
//! the supervisor check that composed policy again. [`composed_acceptance`]
//! makes those refusals before ADMIT, given the providers' profiles
//! ([`ProviderLayer`], which the guest controller reads from the profiles
//! it imported at boot): it composes the rules as upstream does and runs,
//! in upstream's order, the check that credentialed endpoints are
//! inspected at L7 (or opt out with `allow_uninspected_credentials`),
//! endpoint ambiguity (for example a rule for `api.github.com:443` whose
//! `enforcement` differs from the `github` profile's), the credential
//! sources of signing endpoints, `validate_sandbox_policy` and the
//! supervisor's L7 validation. It then applies the destination rules and
//! the `tls: skip` rule above to the endpoints the provider rules add, with
//! one difference: a provider host may use glob syntax when its last label
//! keeps every match away from the CVM's names (`check_profile_host` in
//! `checks.rs`; upstream's own profiles use such hosts, and the profiles
//! come from the release image, not from the owner). Profile features this
//! crate does not model (MCP endpoints, `tool`/`params` matchers, a rule
//! without `allow`) are refused.

mod checks;
mod diag;
mod landlock;
mod upstream;

use serde_json::{Map, Value};
use vopenshell_protocol::canonical::canonical_bytes;
pub use vopenshell_protocol::deploy::{PROVIDER_RULE_PREFIX, provider_rule_key};
use vopenshell_protocol::{LedgerEvent, LedgerTracker, ParsedLedger, ProviderRef};

pub use checks::{BLOCKED_HOST_NAMES, check_allowed_ip, check_host, check_policy};
pub use landlock::{
    DEV_PATHS, LandlockFacts, MAX_WORKDIR_BYTES, OPENSHELL_ROOT, RwOrigin, SUPERVISOR_CA_MATERIAL,
    SUPERVISOR_CA_ROOT, baseline_read_only_additions, baseline_read_write_additions,
    check_landlock, include_workdir_effective, is_at_or_beneath, is_beneath, networked,
};
pub use upstream::{
    MAX_ENDPOINT_PATH_BYTES, MAX_ENDPOINTS, MAX_HOST_PATTERN_BYTES, MAX_HOST_PATTERN_LABELS,
    MAX_POLICY_SIZE, MAX_RECURSIVE_LABELS, MAX_SEARCH_STEPS, ProfileEndpoint,
    ProfileGraphqlOperation, ProfileMatch, ProfileQueryMatcher, ProfileRule, ProviderLayer,
    endpoint_path_matches,
};

/// Read-only baseline paths the supervisor may append (upstream order).
pub const BASELINE_READ_ONLY: [&str; 7] = [
    "/usr",
    "/lib",
    "/etc",
    "/app",
    "/var/log",
    "/proc",
    "/dev/urandom",
];
/// Read-write baseline paths the supervisor may append (upstream order).
pub const BASELINE_READ_WRITE: [&str; 2] = ["/tmp", "/dev/null"];

/// The rendered admitted policy may be at most this many times its YAML
/// size (canonical JSON). The READBACK bound allows the effective policy
/// `2 * len(policy_yaml)` bytes
/// ([`vopenshell_protocol::tracker::readback_bound`]), so a policy that
/// expands more (for example through YAML aliases) is refused before ADMIT
/// instead of exceeding the bound after it.
pub const MAX_RENDERED_POLICY_FACTOR: usize = 2;

/// What the effective policy adds to the admitted one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PolicyAdditions {
    /// Baseline read-only paths appended by the supervisor.
    pub read_only: Vec<String>,
    /// Baseline read-write paths appended by the supervisor.
    pub read_write: Vec<String>,
    /// The supervisor created the filesystem section (the admitted policy
    /// had none), with `include_workdir: true`.
    pub created_filesystem: bool,
    /// Network rules contributed by providers.
    pub provider_rules: Vec<ProviderRule>,
}

/// One provider-contributed network rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderRule {
    /// Rule key in the effective policy.
    pub key: String,
    /// The admitted provider it belongs to.
    pub provider: String,
    /// The provider's type.
    pub provider_type: String,
    /// The rule as the effective policy reports it (canonical JSON).
    pub rule: Value,
}

impl PolicyAdditions {
    /// True when the effective policy is exactly the admitted one.
    pub fn is_empty(&self) -> bool {
        self.read_only.is_empty()
            && self.read_write.is_empty()
            && !self.created_filesystem
            && self.provider_rules.is_empty()
    }

    /// One-line summary for a claim detail.
    pub fn summary(&self) -> String {
        if self.is_empty() {
            return "no additions".into();
        }
        let mut parts = Vec::new();
        if !self.read_only.is_empty() || !self.read_write.is_empty() {
            let mut paths = Vec::new();
            if !self.read_only.is_empty() {
                paths.push(format!("read-only {}", self.read_only.join(" ")));
            }
            if !self.read_write.is_empty() {
                paths.push(format!("read-write {}", self.read_write.join(" ")));
            }
            parts.push(format!(
                "supervisor baseline paths{}: {}",
                if self.created_filesystem {
                    " (new filesystem section, include_workdir true)"
                } else {
                    ""
                },
                paths.join("; ")
            ));
        }
        for r in &self.provider_rules {
            parts.push(format!(
                "provider rule {} (provider {}, type {}; content from the release's profile, not checked): {}",
                r.key, r.provider, r.provider_type, r.rule
            ));
        }
        parts.join("; ")
    }
}

/// The admitted policy YAML of the sandbox in the form `openshell sandbox
/// get` renders it, after every check (see the module docs): no
/// `network_middlewares`, [`model_conversion`], [`upstream_acceptance`],
/// [`check_policy`], and the size bound [`MAX_RENDERED_POLICY_FACTOR`].
pub fn admitted_policy(yaml: &str) -> Result<Value, String> {
    let doc = parse(yaml)?;
    let rendered = model_document(&doc)?;
    upstream::check(&doc)?;
    check_policy(&rendered)?;
    let size = canonical_bytes(&rendered)
        .map_err(|e| format!("the admitted policy does not render canonically: {e}"))?
        .len();
    if size > MAX_RENDERED_POLICY_FACTOR * yaml.len() {
        return Err(format!(
            "the admitted policy renders to {size} bytes, more than {MAX_RENDERED_POLICY_FACTOR} times its {} YAML bytes",
            yaml.len()
        ));
    }
    Ok(rendered)
}

/// Upstream's conversion of an authored policy YAML, modeled (module docs,
/// 1). Parses with upstream's authored-schema parser (its resource limits,
/// unknown-field and duplicate-key rejection) and refuses unsupported
/// features and `network_middlewares`. Does not run [`check_policy`]; use
/// [`admitted_policy`] for a deploy request.
pub fn model_conversion(yaml: &str) -> Result<Value, String> {
    model_document(&parse(yaml)?)
}

/// Upstream's acceptance of an authored policy YAML at `openshell sandbox
/// create` and when the supervisor loads it, for the refusals that depend
/// only on the policy (module docs, "Upstream's acceptance"). Does not run
/// [`model_conversion`]'s or [`check_policy`]'s rules; use
/// [`admitted_policy`] for a deploy request.
pub fn upstream_acceptance(yaml: &str) -> Result<(), String> {
    upstream::check(&parse(yaml)?)
}

/// Upstream's acceptance of the sandbox's authored policy YAML with the
/// rules of the providers it attaches composed in, and the destination
/// rules on the endpoints those rules add (module docs, "Provider rules
/// composed in"). `layers` are the deploy request's providers whose type
/// has a profile, in the request's `providers` order. Run it after
/// [`admitted_policy`], which checks the policy as authored.
pub fn composed_acceptance(yaml: &str, layers: &[ProviderLayer]) -> Result<(), String> {
    upstream::compose::check(&parse(yaml)?, layers)
}

/// An empty ledger tracker that decides `include_workdir` with
/// [`include_workdir_effective`]
/// ([`vopenshell_protocol::tracker::IncludeWorkdirRule`]): the tracker
/// every reader and writer of a ledger uses.
pub fn ledger_tracker() -> LedgerTracker {
    LedgerTracker::new().with_include_workdir_rule(include_workdir_effective)
}

/// [`vopenshell_protocol::parse_ledger`] with [`ledger_tracker`]: replays
/// `events` and applies every ledger rule, including the workspace root
/// READBACK records.
pub fn parse_ledger(events: &[LedgerEvent]) -> vopenshell_protocol::Result<ParsedLedger> {
    vopenshell_protocol::parse_ledger_with(events, ledger_tracker())
}

/// Parses with upstream's authored-schema parser (its resource limits,
/// unknown-field and duplicate-key rejection) and refuses
/// `network_middlewares` (module docs, "No network middlewares"). Every
/// function of this crate that takes a policy YAML starts here.
fn parse(yaml: &str) -> Result<openshell_policy_schema::PolicyDocument, String> {
    let doc = openshell_policy_schema::parse_policy(yaml)
        .map_err(|e| format!("the admitted policy does not parse: {e}"))?;
    checks::check_no_middlewares(&doc)?;
    Ok(doc)
}

fn model_document(doc: &openshell_policy_schema::PolicyDocument) -> Result<Value, String> {
    let mut v = openshell_policy_schema::policy_to_json_value(doc)
        .map_err(|e| format!("the admitted policy does not serialize: {e}"))?;
    let unsupported = unsupported_features(&v);
    if !unsupported.is_empty() {
        return Err(format!(
            "the admitted policy uses {}, which this verifier cannot compare yet",
            unsupported.join(", ")
        ));
    }
    normalize_roundtrip(&mut v);
    Ok(v)
}

/// The READBACK effective policy, checked against upstream's authored schema
/// (unknown fields are refused) and re-rendered canonically.
pub fn effective_policy(effective: &Value) -> Result<Value, String> {
    let doc: openshell_policy_schema::PolicyDocument = serde_json::from_value(effective.clone())
        .map_err(|e| format!("the effective policy is not an OpenShell policy: {e}"))?;
    openshell_policy_schema::policy_to_json_value(&doc)
        .map_err(|e| format!("the effective policy does not serialize: {e}"))
}

/// Compares the effective policy with the admitted one. `providers` are the
/// deploy request's providers, all of which the sandbox attaches, and only
/// those. Returns the additions upstream made, or the first differences.
pub fn compare(
    admitted: &Value,
    effective: &Value,
    providers: &[ProviderRef],
) -> Result<PolicyAdditions, String> {
    let mut eff = effective.clone();
    let mut additions = PolicyAdditions::default();

    // 3. Provider rules.
    if let Some(rules) = eff
        .get_mut("network_policies")
        .and_then(Value::as_object_mut)
    {
        let keys: Vec<String> = rules
            .keys()
            .filter(|k| k.starts_with(PROVIDER_RULE_PREFIX))
            .cloned()
            .collect();
        for key in keys {
            // The request's providers have distinct keys (the deploy
            // rules), so at most one matches, and a key is never used twice.
            let provider = providers
                .iter()
                .find(|p| provider_rule_key(&p.name) == key)
                .ok_or_else(|| {
                    format!(
                        "network rule {} is not the rule key of any provider the sandbox attaches",
                        diag::Q(&key)
                    )
                })?;
            let rule = rules.remove(&key).unwrap_or(Value::Null);
            additions.provider_rules.push(ProviderRule {
                key,
                provider: provider.name.clone(),
                provider_type: provider.provider_type.clone(),
                rule,
            });
        }
        if rules.is_empty()
            && let Some(o) = eff.as_object_mut()
        {
            o.remove("network_policies");
        }
    }

    // 2. Baseline paths, only when the supervisor runs a network policy.
    let networked = admitted
        .get("network_policies")
        .and_then(Value::as_object)
        .is_some_and(|m| !m.is_empty())
        || !additions.provider_rules.is_empty();
    if networked {
        strip_baseline(admitted, &mut eff, &mut additions)?;
    }

    // Everything else must be equal.
    let mut diffs = diag::Violations::new();
    diff("", admitted, &eff, &mut diffs);
    diffs.refused("the effective policy differs from the admitted policy")?;
    Ok(additions)
}

fn unsupported_features(policy: &Value) -> Vec<String> {
    let mut found = std::collections::BTreeSet::new();
    if let Some(rules) = policy.get("network_policies").and_then(Value::as_object) {
        for (key, rule) in rules {
            if key.starts_with(PROVIDER_RULE_PREFIX) {
                found.insert(format!("the reserved rule prefix {PROVIDER_RULE_PREFIX}"));
            }
            for ep in rule
                .get("endpoints")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let protocol = ep.get("protocol").and_then(Value::as_str).unwrap_or("");
                if protocol.eq_ignore_ascii_case("mcp") || ep.get("mcp").is_some() {
                    found.insert("MCP endpoints".to_string());
                }
                for list in ["rules", "deny_rules"] {
                    for r in ep.get(list).and_then(Value::as_array).into_iter().flatten() {
                        let m = if list == "rules" {
                            r.get("allow")
                        } else {
                            Some(r)
                        };
                        if m.is_some_and(|m| m.get("tool").is_some() || m.get("params").is_some()) {
                            found.insert("tool or params matchers".to_string());
                        }
                    }
                }
            }
        }
    }
    found.into_iter().collect()
}

/// The conversion's changes for the supported subset (module docs, 1).
fn normalize_roundtrip(policy: &mut Value) {
    let Some(obj) = policy.as_object_mut() else {
        return;
    };
    if obj.get("version").and_then(Value::as_u64) == Some(0) {
        obj.insert("version".into(), Value::from(1));
    }
    if obj
        .get("process")
        .and_then(Value::as_object)
        .is_some_and(Map::is_empty)
    {
        obj.remove("process");
    }
    let Some(rules) = obj
        .get_mut("network_policies")
        .and_then(Value::as_object_mut)
    else {
        return;
    };
    for (key, rule) in rules.iter_mut() {
        let Some(rule) = rule.as_object_mut() else {
            continue;
        };
        if rule
            .get("name")
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
        {
            rule.insert("name".into(), Value::String(key.clone()));
        }
        for ep in rule
            .get_mut("endpoints")
            .and_then(Value::as_array_mut)
            .into_iter()
            .flatten()
        {
            let Some(ep) = ep.as_object_mut() else {
                continue;
            };
            let ports = ep
                .get("ports")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            match ports.len() {
                0 => {}
                1 => {
                    ep.remove("ports");
                    ep.insert("port".into(), ports[0].clone());
                }
                _ => {
                    ep.remove("port");
                }
            }
            if ep
                .get("json_rpc")
                .is_some_and(|j| j.get("max_body_bytes").and_then(Value::as_u64).unwrap_or(0) == 0)
            {
                ep.remove("json_rpc");
            }
            for list in ["rules", "deny_rules"] {
                for r in ep
                    .get_mut(list)
                    .and_then(Value::as_array_mut)
                    .into_iter()
                    .flatten()
                {
                    let m = if list == "rules" {
                        r.get_mut("allow")
                    } else {
                        Some(r)
                    };
                    if let Some(q) = m
                        .and_then(|m| m.get_mut("query"))
                        .and_then(Value::as_object_mut)
                    {
                        // `{any: []}` serializes as `{}`; upstream renders a
                        // matcher without alternatives as the empty glob.
                        for v in q.values_mut() {
                            if v.as_object().is_some_and(|o| {
                                o.get("any")
                                    .and_then(Value::as_array)
                                    .is_none_or(Vec::is_empty)
                            }) {
                                *v = Value::String(String::new());
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Removes the supervisor's baseline additions from `eff` (module docs, 2)
/// and records them, or explains why `eff`'s filesystem section is not the
/// admitted one plus baseline paths.
fn strip_baseline(
    admitted: &Value,
    eff: &mut Value,
    additions: &mut PolicyAdditions,
) -> Result<(), String> {
    let adm_fs = admitted.get("filesystem_policy");
    let Some(eff_fs) = eff.get("filesystem_policy").cloned() else {
        return Ok(());
    };
    let list = |fs: Option<&Value>, k: &str| -> Vec<String> {
        fs.and_then(|f| f.get(k))
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default()
    };
    let adm_ro = list(adm_fs, "read_only");
    let adm_rw = list(adm_fs, "read_write");
    let eff_ro = list(Some(&eff_fs), "read_only");
    let eff_rw = list(Some(&eff_fs), "read_write");
    let listed = |p: &str| adm_ro.iter().any(|x| x == p) || adm_rw.iter().any(|x| x == p);

    let added_ro = appended("read_only", &adm_ro, &eff_ro, &BASELINE_READ_ONLY, &listed)?;
    let added_rw = appended("read_write", &adm_rw, &eff_rw, &BASELINE_READ_WRITE, &|p| {
        listed(p) || added_ro.iter().any(|x| x == p)
    })?;
    if adm_fs.is_none() {
        if added_ro.is_empty() && added_rw.is_empty() {
            return Err(
                "the effective policy has a filesystem section the admitted policy does not have"
                    .into(),
            );
        }
        if eff_fs.get("include_workdir").and_then(Value::as_bool) != Some(true) {
            return Err(
                "the supervisor-created filesystem section does not include the workdir".into(),
            );
        }
        if let Some(o) = eff.as_object_mut() {
            o.remove("filesystem_policy");
        }
        additions.created_filesystem = true;
    } else if let Some(fs) = eff
        .get_mut("filesystem_policy")
        .and_then(Value::as_object_mut)
    {
        for (k, kept) in [("read_only", &adm_ro), ("read_write", &adm_rw)] {
            if kept.is_empty() {
                fs.remove(k);
            } else {
                fs.insert(
                    k.into(),
                    Value::Array(kept.iter().cloned().map(Value::String).collect()),
                );
            }
        }
    }
    additions.read_only = added_ro;
    additions.read_write = added_rw;
    Ok(())
}

/// `eff` must be `adm` followed by baseline paths, in baseline order, none
/// of them already listed. Returns the appended paths.
fn appended(
    field: &str,
    adm: &[String],
    eff: &[String],
    baseline: &[&str],
    listed: &dyn Fn(&str) -> bool,
) -> Result<Vec<String>, String> {
    if eff.len() < adm.len() || eff[..adm.len()] != *adm {
        return Err(format!(
            "filesystem_policy.{field} does not start with the admitted paths (admitted {adm:?}, effective {eff:?})"
        ));
    }
    let extra = &eff[adm.len()..];
    let mut next = 0;
    for p in extra {
        let pos = baseline[next..]
            .iter()
            .position(|b| b == p)
            .map(|i| i + next)
            .ok_or_else(|| {
                format!(
                    "filesystem_policy.{field} adds {p}, which is not a supervisor baseline path (or is out of order)"
                )
            })?;
        if listed(p) {
            return Err(format!(
                "filesystem_policy.{field} adds {p}, which the admitted policy already lists"
            ));
        }
        next = pos + 1;
    }
    Ok(extra.to_vec())
}

/// Collects the paths where `a` (admitted) and `b` (effective) differ
/// (listed within the bounds of [`diag`]; each key quoted through
/// [`diag::Q`]).
fn diff(path: &str, a: &Value, b: &Value, out: &mut diag::Violations) {
    let at = |k: &str| {
        if path.is_empty() {
            diag::Q(k).to_string()
        } else {
            format!("{path}.{}", diag::Q(k))
        }
    };
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => {
            let keys: std::collections::BTreeSet<&String> = x.keys().chain(y.keys()).collect();
            for k in keys {
                match (x.get(k), y.get(k)) {
                    (Some(va), Some(vb)) => diff(&at(k), va, vb, out),
                    (Some(_), None) => out.push(format_args!("{} is missing", at(k))),
                    (None, Some(vb)) => {
                        out.push(format_args!("{} is added: {}", at(k), Brief(vb)));
                    }
                    (None, None) => {}
                }
            }
        }
        (Value::Array(x), Value::Array(y)) if x.len() == y.len() => {
            for (i, (va, vb)) in x.iter().zip(y).enumerate() {
                diff(&format!("{path}[{i}]"), va, vb, out);
            }
        }
        _ if a == b => {}
        _ => out.push(format_args!(
            "{}: admitted {}, effective {}",
            if path.is_empty() { "(policy)" } else { path },
            Brief(a),
            Brief(b)
        )),
    }
}

/// A value in a difference: its JSON, cut at 117 bytes (then `...`),
/// serialized only as far as it is written.
struct Brief<'a>(&'a Value);

impl std::fmt::Display for Brief<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        /// Keeps at most `cap` bytes, then fails.
        struct Capped {
            out: Vec<u8>,
            cap: usize,
        }
        impl std::io::Write for Capped {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                let room = self.cap - self.out.len();
                self.out.extend_from_slice(&buf[..buf.len().min(room)]);
                if buf.len() > room {
                    return Err(std::io::Error::other("cut"));
                }
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut w = Capped {
            out: Vec::new(),
            cap: 120,
        };
        if serde_json::to_writer(&mut w, self.0).is_ok() {
            return f.write_str(&String::from_utf8_lossy(&w.out));
        }
        let mut end = w.out.len().min(117);
        while std::str::from_utf8(&w.out[..end]).is_err() {
            end -= 1;
        }
        write!(f, "{}...", String::from_utf8_lossy(&w.out[..end]))
    }
}

#[cfg(test)]
mod tests;
