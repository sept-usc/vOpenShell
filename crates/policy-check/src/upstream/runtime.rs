// SPDX-License-Identifier: Apache-2.0

//! The supervisor's L7 policy validation, ported from
//! `openshell-supervisor-network` at the pinned commit. When a sandbox
//! starts, its supervisor loads the policy with `OpaEngine::from_proto`
//! (`src/opa.rs:446-505`): after the checks the gateway already made, it
//! converts the policy to the OPA data document (`proto_to_opa_data_json`,
//! `:2234-2593`), canonicalizes protocol names (`normalize_endpoint_protocols`,
//! `:1711-1750`) and refuses the policy if `validate_l7_policies`
//! (`src/l7/mod.rs:1208-1708`) reports an error, so the sandbox never
//! becomes ready. Some of those errors are not gateway errors (for example
//! an empty query glob, a GraphQL persisted query without `fields`, or a
//! two-label host wildcard such as `api.*`), so a policy can pass
//! `sandbox create` and still fail here.
//!
//! This port evaluates the same predicates on the protobuf view
//! ([`super::proto`]), reading each field the way the OPA data document
//! exposes it: a field the conversion omits when empty is "absent". Only
//! errors are reproduced; warnings do not block the load. MCP-only checks
//! are left out (MCP is refused before this runs), as is
//! `credential_binding` (also refused). `credential_signing` is set only by
//! composed provider rules ([`super::compose`]).

use super::proto::{
    ENFORCEMENT_ENFORCE, Endpoint, GraphqlOperation, L7Match, Policy, QueryMatcher,
};
use crate::diag::{Q, Violations, joined};

/// `normalize_endpoint_protocols`: the canonical spelling of a known
/// protocol, or the protocol as written.
fn normalized_protocol(protocol: &str) -> String {
    if protocol.eq_ignore_ascii_case("tcp") {
        return "tcp".into();
    }
    match protocol.to_ascii_lowercase().as_str() {
        p @ ("rest" | "websocket" | "graphql" | "sql" | "json-rpc" | "mcp") => p.to_string(),
        _ => protocol.to_string(),
    }
}

/// The errors `validate_l7_policies` reports for the policy (one violation
/// per error, listed within the bounds of [`crate::diag`]). Each location
/// quotes the rule key and the map keys in it through [`Q`].
pub(crate) fn validate_l7_policies(policy: &Policy) -> Violations {
    let mut errors = Violations::new();
    for (name, rule) in &policy.network_policies {
        for (i, ep) in rule.endpoints.iter().enumerate() {
            validate_endpoint(&format!("{}.endpoints[{i}]", Q(name)), ep, &mut errors);
        }
    }
    errors
}

/// A rule's `operation_type`/`operation_name`/`fields` (`fields` is in the
/// OPA document only when non-empty): `json_rule_has_graphql_fields`
/// (`src/l7/mod.rs:1092-1101`).
fn rule_has_graphql_fields(r: &L7Match) -> bool {
    !r.operation_type.is_empty() || !r.operation_name.is_empty() || !r.fields.is_empty()
}

/// `json_rule_has_transport_fields` (`src/l7/mod.rs:1103-1105`): `method`,
/// `path` and `query` are in the document only when non-empty.
fn rule_has_transport_fields(r: &L7Match) -> bool {
    !r.method.is_empty() || !r.path.is_empty() || !r.query.is_empty()
}

/// `glob_uses_wildcard` (`src/l7/mod.rs:1087-1090`).
fn glob_uses_wildcard(glob: &str) -> bool {
    glob.bytes()
        .any(|b| matches!(b, b'*' | b'?' | b'[' | b']' | b'{' | b'}'))
}

fn validate_endpoint(loc: &str, ep: &Endpoint, errors: &mut Violations) {
    let protocol = normalized_protocol(&ep.protocol);
    let protocol = protocol.as_str();
    let has_rules = !ep.rules.is_empty();
    let has_deny_rules = !ep.deny_rules.is_empty();
    // `json_endpoint_has_graphql_policy` (`src/l7/mod.rs:1117-1139`).
    let websocket_has_graphql_policy = protocol == "websocket"
        && (!ep.graphql_persisted_queries.is_empty()
            || (!ep.persisted_queries.is_empty() && ep.persisted_queries != "deny")
            || ep.rules.iter().any(rule_has_graphql_fields)
            || ep.deny_rules.iter().any(rule_has_graphql_fields));

    // `validate_endpoint_modes` finds nothing: the conversion produced known
    // values. The endpoint path rule is also a gateway rule.
    if !ep.path.is_empty() && !ep.path.starts_with('/') && ep.path != "**" {
        errors.push(format_args!(
            "{loc}: endpoint path must start with '/' or be '**', got '{}'",
            Q(&ep.path)
        ));
    }
    validate_host_wildcard(errors, loc, &ep.host);
    // `port` and `ports` are never both in the document (it holds `ports`
    // only).

    // `rules_would_deny_all` here ignores `fields` (unlike the gateway's).
    let rules_would_deny_all = has_rules
        && ep.rules.iter().all(|allow| {
            allow.method.is_empty()
                && allow.path.is_empty()
                && allow.command.is_empty()
                && allow.operation_type.is_empty()
                && allow.operation_name.is_empty()
        });
    let access = match ep.access {
        1 => "read-only",
        2 => "read-write",
        3 => "full",
        _ => "",
    };
    super::validate::validate_l7_endpoint_semantics(
        protocol,
        access,
        has_rules,
        has_deny_rules,
        rules_would_deny_all,
        &mut |msg| errors.push(format_args!("{loc}: {msg}")),
    );
    // `additional_l7_fields` (`src/l7/mod.rs:1145-1206`).
    let mut additional = Vec::new();
    for (name, present) in [
        ("enforcement", ep.enforcement != 0),
        ("path", !ep.path.is_empty()),
        ("allow_encoded_slash", ep.allow_encoded_slash),
        (
            "websocket_credential_rewrite",
            ep.websocket_credential_rewrite,
        ),
        (
            "request_body_credential_rewrite",
            ep.request_body_credential_rewrite,
        ),
        ("persisted_queries", !ep.persisted_queries.is_empty()),
        (
            "graphql_persisted_queries",
            !ep.graphql_persisted_queries.is_empty(),
        ),
        ("graphql_max_body_bytes", ep.graphql_max_body_bytes > 0),
        ("json_rpc_max_body_bytes", ep.json_rpc_max_body_bytes > 0),
        ("credential_signing", !ep.credential_signing.is_empty()),
        ("signing_service", !ep.signing_service.is_empty()),
        ("signing_region", !ep.signing_region.is_empty()),
    ] {
        if present {
            additional.push(name);
        }
    }
    if protocol == "tcp" && !additional.is_empty() {
        errors.push(format_args!(
            "{loc}: protocol tcp does not support L7-only fields: {}; remove those fields",
            joined(&additional, ", ")
        ));
    }
    if !ep.persisted_queries.is_empty()
        && !matches!(ep.persisted_queries.as_str(), "deny" | "allow_registered")
    {
        errors.push(format_args!(
            "{loc}: persisted_queries must be 'deny' or 'allow_registered', got '{}'",
            Q(&ep.persisted_queries)
        ));
    }
    // `graphql_max_body_bytes`/`json_rpc_max_body_bytes` are in the document
    // only when positive, so their positivity check never fails.
    for (key, op) in &ep.graphql_persisted_queries {
        validate_persisted_query(
            errors,
            &format!("{loc}.graphql_persisted_queries[{}]", Q(key)),
            op,
        );
    }
    if protocol == "sql" && ep.enforcement == ENFORCEMENT_ENFORCE {
        errors.push(format_args!(
            "{loc}: SQL enforcement requires full SQL parsing (not available in v1); use `enforcement: audit`"
        ));
    }

    for (deny_idx, deny) in ep.deny_rules.iter().enumerate() {
        let deny_loc = format!("{loc}.deny_rules[{deny_idx}]");
        validate_matcher_map(errors, &format!("{deny_loc}.query"), &deny.query);
        validate_jsonrpc_rule_fields(errors, &deny_loc, deny, protocol);
        let deny_has_graphql = rule_has_graphql_fields(deny);
        if protocol == "websocket" && deny_has_graphql && rule_has_transport_fields(deny) {
            errors.push(format_args!(
                "{deny_loc}: WebSocket GraphQL deny rules must not combine method/path/query with operation_type/operation_name/fields"
            ));
        }
        if protocol == "graphql" || (protocol == "websocket" && deny_has_graphql) {
            validate_graphql_rule(errors, &deny_loc, deny);
        }
    }

    // An explicitly empty `rules` or `deny_rules` list is never in the
    // document (the conversion omits empty lists).
    if has_rules && (protocol == "rest" || protocol == "websocket") {
        for (rule_idx, allow) in ep.rules.iter().enumerate() {
            validate_matcher_map(
                errors,
                &format!("{loc}.rules[{rule_idx}].allow.query"),
                &allow.query,
            );
        }
    }
    for (rule_idx, allow) in ep.rules.iter().enumerate() {
        let rule_loc = format!("{loc}.rules[{rule_idx}].allow");
        validate_jsonrpc_rule_fields(errors, &rule_loc, allow, protocol);
        let allow_has_graphql = rule_has_graphql_fields(allow);
        if websocket_has_graphql_policy && allow.method.eq_ignore_ascii_case("WEBSOCKET_TEXT") {
            errors.push(format_args!(
                "{rule_loc}: WebSocket endpoints with GraphQL operation policy must use operation_type/operation_name/fields rules for client messages instead of WEBSOCKET_TEXT"
            ));
        }
        if protocol == "websocket" && allow_has_graphql && rule_has_transport_fields(allow) {
            errors.push(format_args!(
                "{rule_loc}: WebSocket GraphQL allow rules must not combine method/path/query with operation_type/operation_name/fields"
            ));
        }
        if protocol == "graphql" || (protocol == "websocket" && allow_has_graphql) {
            validate_graphql_rule(errors, &rule_loc, allow);
        }
    }
}

/// `validate_host_wildcard` (`src/l7/mod.rs:640-683`).
fn validate_host_wildcard(errors: &mut Violations, loc: &str, host: &str) {
    if !host.contains('*') {
        return;
    }
    let shown = Q(host);
    if host == "*" || host == "**" {
        errors.push(format_args!(
            "{loc}: host wildcard '{shown}' matches all hosts; use specific patterns like '*.example.com'"
        ));
        return;
    }
    let labels: Vec<&str> = host.split('.').collect();
    let first_label = labels.first().copied().unwrap_or_default();
    if first_label.contains("**") && first_label != "**" {
        errors.push(format_args!(
            "{loc}: recursive host wildcard '**' is only allowed as the entire first DNS label, got '{shown}'"
        ));
        return;
    }
    for label in labels.iter().skip(1) {
        if label.contains("**") {
            errors.push(format_args!(
                "{loc}: recursive host wildcard '**' is only allowed as the entire first DNS label, got '{shown}'"
            ));
            return;
        }
        if label.contains('*') && *label != "*" {
            errors.push(format_args!(
                "{loc}: middle DNS label wildcard must be the entire label '*', got '{shown}'"
            ));
            return;
        }
    }
    if labels.len() <= 2 {
        errors.push(format_args!(
            "{loc}: TLD wildcard '{shown}' is not allowed; use subdomain wildcards like '*.example.com' instead"
        ));
    }
}

/// `validate_graphql_operation_type` (`src/l7/mod.rs:685-706`), required.
fn validate_graphql_operation_type(errors: &mut Violations, loc: &str, value: &str) {
    if value.is_empty() {
        errors.push(format_args!(
            "{loc}.operation_type: required for GraphQL L7 rules"
        ));
        return;
    }
    if !matches!(
        value.to_ascii_lowercase().as_str(),
        "query" | "mutation" | "subscription" | "*"
    ) {
        errors.push(format_args!(
            "{loc}.operation_type: expected query, mutation, subscription, or *, got '{}'",
            Q(value)
        ));
    }
}

/// `validate_graphql_fields` (`src/l7/mod.rs:708-740`) for a `fields` list
/// that is in the document.
fn validate_graphql_fields(errors: &mut Violations, loc: &str, fields: &[String]) {
    if fields.is_empty() {
        errors.push(format_args!(
            "{loc}.fields: list must not be empty; omit fields to match all root fields"
        ));
        return;
    }
    if fields.iter().any(String::is_empty) {
        errors.push(format_args!("{loc}.fields: field glob must not be empty"));
    }
}

/// `validate_graphql_rule` (`src/l7/mod.rs:742-764`) with `required` for an
/// allow or deny rule, whose `fields` is in the document only when
/// non-empty.
fn validate_graphql_rule(errors: &mut Violations, loc: &str, rule: &L7Match) {
    validate_graphql_operation_type(errors, loc, &rule.operation_type);
    if !rule.fields.is_empty() {
        validate_graphql_fields(errors, loc, &rule.fields);
    }
}

/// `validate_graphql_rule` for a persisted query, whose document entry
/// always holds `operation_type`, `operation_name` and `fields`
/// (`src/opa.rs:2456-2471`, `src/l7/mod.rs:1462-1475`).
fn validate_persisted_query(errors: &mut Violations, loc: &str, op: &GraphqlOperation) {
    validate_graphql_operation_type(errors, loc, &op.operation_type);
    validate_graphql_fields(errors, loc, &op.fields);
}

/// `validate_matcher_map` and `validate_matcher_value` (`src/l7/mod.rs:766-861`)
/// for a matcher map that is in the document (only when non-empty). Each
/// matcher is `{"glob": ..}` when its glob is set, `{"any": [..]}` when its
/// list is set, and `{}` when neither is (`l7_matchers_to_json`,
/// `src/opa.rs:2201-2219`).
fn validate_matcher_map(
    errors: &mut Violations,
    loc: &str,
    query: &std::collections::BTreeMap<String, QueryMatcher>,
) {
    for (key, m) in query {
        let key = Q(key);
        match (m.glob.is_empty(), m.any.is_empty()) {
            (true, true) => errors.push(format_args!(
                "{loc}.{key}: unknown matcher keys; only `glob` or `any` are supported"
            )),
            (false, false) => errors.push(format_args!(
                "{loc}.{key}: matcher cannot specify both `glob` and `any`"
            )),
            _ => {}
        }
    }
}

/// `validate_jsonrpc_rule_fields` (`src/l7/mod.rs:863-936`) without `tool`
/// and `params` (refused before this runs) and without the MCP branch.
fn validate_jsonrpc_rule_fields(
    errors: &mut Violations,
    loc: &str,
    rule: &L7Match,
    protocol: &str,
) {
    if protocol != "json-rpc" {
        return;
    }
    if rule.method.is_empty() {
        errors.push(format_args!(
            "{loc}.method: required for {protocol} L7 rules"
        ));
    } else if rule.method != "*" && glob_uses_wildcard(&rule.method) {
        errors.push(format_args!(
            "{loc}.method: generic JSON-RPC method rules do not support glob or wildcard matchers; use \"*\" to allow all methods or an exact method name"
        ));
    }
    if !rule.path.is_empty() || !rule.query.is_empty() {
        errors.push(format_args!(
            "{loc}: {protocol} L7 rules must use method, not path/query"
        ));
    }
}
