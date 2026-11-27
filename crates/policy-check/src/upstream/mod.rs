// SPDX-License-Identifier: Apache-2.0

//! Upstream's acceptance of a policy at `sandbox create` and when the
//! supervisor loads it, modeled (see the crate docs, "Upstream's
//! acceptance").
//!
//! The controller runs `openshell sandbox create --policy <file>` after
//! ADMIT and waits for the sandbox to become ready; if upstream refuses the
//! policy on the way, the boot FAULTs, and its one deployment with it.
//! [`check`] makes every refusal that depends only on the policy itself
//! before ADMIT, by porting upstream's code at the pinned commit:
//!
//! 1. the CLI's conversion to protobuf ([`proto::to_proto`]: unknown `tls`,
//!    `enforcement` or `access` values);
//! 2. the gateway's policy size limit (`MAX_POLICY_SIZE` on the protobuf
//!    encoding, `openshell-server` `src/grpc/validation.rs:267-279`) and its
//!    refusal of the reserved provider rule prefix (`:1018-1030`);
//! 3. `validate_sandbox_policy` ([`validate`]): process identity, filesystem
//!    paths, endpoint hosts, ports and wildcards, and L7 rules;
//! 4. endpoint ambiguity ([`ambiguity`]), which the gateway checks at
//!    create and the supervisor again when it loads the policy;
//! 5. the supervisor's L7 validation when it loads the policy
//!    ([`runtime`]): a refusal there keeps the sandbox from becoming ready,
//!    which FAULTs the boot just the same.
//!
//! Before 3, it refuses a policy beyond this crate's work bounds
//! ([`bounds`]): too many endpoints, hosts or paths too long, or overlap
//! searches that would exceed their step budget.
//!
//! The policy has no `network_middlewares`: `crate::parse` refuses them
//! before any of this runs, so neither the conversion nor the checks model
//! middleware entries (or upstream's checks of them).
//!
//! What it cannot decide from the policy alone, and so does not check:
//! everything that depends on the providers the sandbox attaches.
//! [`compose`] checks that: it composes the attached providers' profile
//! rules into the policy as the gateway does and runs these checks,
//! upstream's provider-dependent ones (credentialed endpoints left
//! uninspected, the credential sources of signing endpoints) and this
//! crate's destination rules on the composed policy. Policies with fields
//! whose create-time validation depends on provider records
//! (`credential_binding`, `credential_signing`) are refused here, as are
//! the features the conversion model does not cover (MCP, `tool`/`params`
//! matchers).

mod ambiguity;
mod bounds;
pub(crate) mod compose;
mod glob;
mod host_pattern;
mod proto;
mod runtime;
mod validate;

pub use compose::{
    ProfileEndpoint, ProfileGraphqlOperation, ProfileMatch, ProfileQueryMatcher, ProfileRule,
    ProviderLayer, endpoint_path_matches,
};

use openshell_policy_schema::PolicyDocument;
use vopenshell_protocol::deploy::PROVIDER_RULE_PREFIX;

use crate::diag::{Q, Violations};

pub use bounds::{
    MAX_ENDPOINT_PATH_BYTES, MAX_ENDPOINTS, MAX_HOST_PATTERN_BYTES, MAX_HOST_PATTERN_LABELS,
    MAX_RECURSIVE_LABELS, MAX_SEARCH_STEPS,
};
pub(crate) use validate::MAX_FILESYSTEM_PATHS;

/// Upstream `MAX_POLICY_SIZE` (`openshell-server` `src/grpc/mod.rs:160`):
/// the largest protobuf encoding of a sandbox policy the gateway accepts.
pub const MAX_POLICY_SIZE: usize = 262_144;

/// Endpoint ambiguity collection stops after this many conflicting pairs
/// (the policy is refused either way).
const MAX_COLLECTED: usize = 32;

/// Where upstream refuses a policy.
const AT_CREATE: &str = "upstream OpenShell would refuse this policy at sandbox create";
const AT_LOAD: &str =
    "upstream OpenShell's supervisor would refuse this policy when the sandbox starts";

/// Upstream's acceptance of the parsed policy (see the module docs; `doc`
/// is one `crate::parse` accepted). Returns the problems found in the first
/// failing stage.
pub(crate) fn check(doc: &PolicyDocument) -> Result<(), String> {
    let unmodeled = unmodeled(doc);
    if !unmodeled.is_empty() {
        return Err(format!(
            "the policy uses {}, whose acceptance by upstream OpenShell this crate does not model",
            unmodeled.join(", ")
        ));
    }
    let policy = proto::to_proto(doc).map_err(|e| format!("{AT_CREATE}: {e}"))?;

    let mut violations = Violations::new();
    let size = policy.encoded_len();
    if size > MAX_POLICY_SIZE {
        violations.push(format_args!(
            "policy serialized size exceeds maximum ({size} > {MAX_POLICY_SIZE})"
        ));
        return violations.refused(AT_CREATE);
    }
    if let Some(key) = policy
        .network_policies
        .keys()
        .find(|k| k.starts_with(PROVIDER_RULE_PREFIX))
    {
        violations.push(format_args!(
            "network_policies key '{}' uses the reserved '{PROVIDER_RULE_PREFIX}' prefix",
            Q(key)
        ));
        return violations.refused(AT_CREATE);
    }
    bounds::check(&policy)?;
    validate::validate_sandbox_policy(&policy).refused(AT_CREATE)?;
    let mut budget = bounds::Budget::new();
    ambiguity::find_endpoint_ambiguities(&policy, &mut budget)?.refused(AT_CREATE)?;
    runtime::validate_l7_policies(&policy).refused(AT_LOAD)
}

/// The protobuf size of the policy the CLI sends for `doc` (one
/// `crate::parse` accepted), for the tests against upstream's own
/// (`upstream_policy_bytes` in the policy vectors).
#[cfg(test)]
pub(crate) fn policy_encoded_len(doc: &PolicyDocument) -> Result<usize, String> {
    let unmodeled = unmodeled(doc);
    if !unmodeled.is_empty() {
        return Err(unmodeled.join(", "));
    }
    Ok(proto::to_proto(doc)?.encoded_len())
}

/// Features whose acceptance this crate does not model (see the module
/// docs).
fn unmodeled(doc: &PolicyDocument) -> Vec<&'static str> {
    let mut found = std::collections::BTreeSet::new();
    for rule in doc.network_policies.values() {
        for ep in &rule.endpoints {
            if ep.protocol.eq_ignore_ascii_case("mcp") || ep.mcp.is_some() {
                found.insert("MCP endpoints");
            }
            if ep
                .rules
                .iter()
                .any(|r| r.allow.tool.is_some() || !r.allow.params.is_empty())
                || ep
                    .deny_rules
                    .iter()
                    .any(|d| d.tool.is_some() || !d.params.is_empty())
            {
                found.insert("tool or params matchers");
            }
            // Validated against the attached providers' records and
            // profiles at create (`openshell-server` `src/grpc/policy.rs:2304-2326,
            // 2142-2222`), and stamped as credentialed endpoints.
            if ep.credential_binding.is_some() || !ep.credential_signing.is_empty() {
                found.insert("credential_binding or credential_signing");
            }
        }
    }
    found.into_iter().collect()
}
