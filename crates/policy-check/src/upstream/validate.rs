// SPDX-License-Identifier: Apache-2.0

//! Upstream's create-time policy validation, ported from `openshell-policy`
//! at the pinned commit: `validate_sandbox_policy_with_mcp_presence`
//! (`src/lib.rs:1412-1683`, which the gateway runs at `sandbox create`
//! through `validate_and_canonicalize_policy` and `validate_policy_safety`,
//! `openshell-server` `src/grpc/sandbox.rs:551-563`), with
//! `validate_filesystem_paths` (`src/lib.rs:1357-1404`),
//! `host_wildcard_shape_invalid` (`:1686-1703`),
//! `validate_tcp_dns_host_selector` (`:1708-1736`) and the L7 rules of
//! `src/l7_validate.rs:128-188, 243-328`. MCP-only checks are left out: MCP
//! endpoints are refused before this runs. So are upstream's checks of
//! `network_middlewares` entries: `crate::parse` refuses every policy with
//! such entries.

use std::fmt;

use super::host_pattern::HostPattern;
use super::proto::{Endpoint, Policy, TLS_PASSTHROUGH, TLS_SKIP, TLS_TERMINATE};
use crate::diag::{Q, Violations, joined};

/// `MAX_FILESYSTEM_PATHS` (`openshell-policy` `src/lib.rs:1016`).
pub(crate) const MAX_FILESYSTEM_PATHS: usize = 256;
/// `MAX_PATH_LENGTH` (`src/lib.rs:1019`).
const MAX_PATH_LENGTH: usize = 4096;

/// `validate_sandbox_policy_with_mcp_presence` without the MCP checks: every
/// violation, in upstream's order (listed within the bounds of
/// [`crate::diag`]).
pub(crate) fn validate_sandbox_policy(policy: &Policy) -> Violations {
    let mut violations = Violations::new();

    if let Some(process) = &policy.process {
        for (field, value) in [
            ("run_as_user", &process.run_as_user),
            ("run_as_group", &process.run_as_group),
        ] {
            if !value.is_empty() && !is_valid_sandbox_identity(value) {
                violations.push(format_args!(
                    "{field} must be 'sandbox' or a numeric UID/GID in range [1, 4294967294], got '{}'",
                    Q(value)
                ));
            }
        }
    }

    // `landlock.compatibility` is always valid here: the authored schema's
    // enum admits only the two values upstream accepts.

    if let Some(fs) = &policy.filesystem {
        validate_filesystem_paths(&fs.read_only, &fs.read_write, &mut violations);
    }

    for (key, rule) in &policy.network_policies {
        let name = if rule.name.is_empty() {
            key
        } else {
            &rule.name
        };
        for (endpoint_index, ep) in rule.endpoints.iter().enumerate() {
            validate_endpoint(name, endpoint_index, ep, &mut violations);
        }
    }
    violations
}

/// `is_valid_sandbox_identity` (`src/lib.rs:839-846`).
fn is_valid_sandbox_identity(value: &str) -> bool {
    value == "sandbox"
        || value
            .parse::<u32>()
            .is_ok_and(|uid| (1..=u32::MAX - 1).contains(&uid))
}

fn validate_filesystem_paths(
    read_only: &[String],
    read_write: &[String],
    violations: &mut Violations,
) {
    let total_paths = read_only.len() + read_write.len();
    if total_paths > MAX_FILESYSTEM_PATHS {
        violations.push(format_args!(
            "too many filesystem paths ({total_paths} > {MAX_FILESYSTEM_PATHS})"
        ));
    }
    for path_str in read_only.iter().chain(read_write) {
        if path_str.len() > MAX_PATH_LENGTH {
            violations.push(format_args!(
                "path exceeds maximum length ({} > {MAX_PATH_LENGTH})",
                path_str.len()
            ));
            continue;
        }
        let path = std::path::Path::new(path_str);
        if !path.has_root() {
            violations.push(format_args!(
                "path must be absolute (start with '/'): {}",
                Q(path_str)
            ));
        }
        if path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            violations.push(format_args!(
                "path contains '..' traversal component: {}",
                Q(path_str)
            ));
        }
    }
    for path_str in read_write {
        if path_str.trim_end_matches('/').is_empty() {
            violations.push(format_args!(
                "read-write path is overly broad: {}",
                Q(path_str)
            ));
        }
    }
}

/// `network policy '<name>'`: the subject of an endpoint's violations.
#[derive(Clone, Copy)]
struct PolicyAt<'a>(&'a str);

impl fmt::Display for PolicyAt<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "network policy '{}'", Q(self.0))
    }
}

/// The per-endpoint part of `validate_sandbox_policy_with_mcp_presence`
/// (`src/lib.rs:1462-1674`).
fn validate_endpoint(name: &str, endpoint_index: usize, ep: &Endpoint, out: &mut Violations) {
    let at = PolicyAt(name);
    let host = Q(&ep.host);
    let explicit_tcp = is_explicit_tcp_protocol(&ep.protocol);
    if ep.host.trim().is_empty() && explicit_tcp {
        out.push(format_args!(
            "{at}: protocol tcp requires a DNS hostname; hostless allowed_ips endpoints are supported only by the forward proxy"
        ));
    } else if ep.host.trim().is_empty() && ep.allowed_ips.is_empty() {
        out.push(format_args!(
            "{at}: endpoint host must not be empty unless allowed_ips constrains a non-TCP proxy endpoint"
        ));
    } else if explicit_tcp {
        if ep.host.parse::<std::net::IpAddr>().is_ok() {
            out.push(format_args!(
                "{at}: protocol tcp endpoint '{host}' must use a DNS hostname, not an IP literal"
            ));
        } else if let Err(reason) = validate_tcp_dns_host_selector(&ep.host) {
            out.push(format_args!(
                "{at}: protocol tcp endpoint has invalid DNS host selector '{host}': {}",
                Q(&reason)
            ));
        }
    }

    let effective_ports: &[u32] = if ep.ports.is_empty() {
        if ep.port != 0 {
            std::slice::from_ref(&ep.port)
        } else {
            &[]
        }
    } else {
        &ep.ports
    };
    if effective_ports.is_empty() {
        out.push(format_args!(
            "{at}: endpoint '{host}' must declare at least one port"
        ));
    }
    for &port in effective_ports {
        if !(1..=u32::from(u16::MAX)).contains(&port) {
            out.push(format_args!(
                "{at}: endpoint '{host}' has invalid port {port}; expected 1..=65535"
            ));
        }
    }
    if ep.host.contains('*')
        && (ep.host.starts_with("*.") || ep.host.starts_with("**."))
        && ep.host.split('.').count() <= 2
    {
        out.push(format_args!(
            "{at}: TLD wildcard '{host}' is not allowed; use subdomain wildcards like '*.example.com' instead"
        ));
    }
    if host_wildcard_shape_invalid(&ep.host) {
        out.push(format_args!(
            "{at}: invalid host wildcard '{host}'; middle DNS label wildcards must be the entire label '*' and recursive '**' is only allowed as the entire first label"
        ));
    }

    // `src/lib.rs:1528-1549`: only a composed provider rule sets
    // `credential_signing` (an authored policy's is refused before this
    // runs).
    if !ep.credential_signing.is_empty()
        && !matches!(
            ep.credential_signing.as_str(),
            "sigv4" | "sigv4:body" | "sigv4:no_body"
        )
    {
        out.push(format_args!(
            "{at}: endpoint '{host}' has unrecognized credential_signing value '{}' (expected sigv4, sigv4:body, or sigv4:no_body)",
            Q(&ep.credential_signing)
        ));
    }
    if !ep.credential_signing.is_empty() && ep.signing_service.is_empty() {
        out.push(format_args!(
            "{at}: endpoint '{host}' has credential_signing set but signing_service is empty"
        ));
    }
    if !ep.credential_signing.is_empty() && ep.request_body_credential_rewrite {
        out.push(format_args!(
            "{at}: endpoint '{host}' has both credential_signing and request_body_credential_rewrite set; these options are mutually exclusive"
        ));
    }

    // The L7 errors, in upstream's order after the others.
    let mut l7 = |reason: fmt::Arguments<'_>| {
        out.push(format_args!(
            "{at}: endpoint {endpoint_index} has invalid L7 configuration: {reason}"
        ));
    };
    let rules_would_deny_all = !ep.rules.is_empty()
        && ep.rules.iter().all(|allow| {
            // `params` is always empty here.
            allow.method.is_empty()
                && allow.path.is_empty()
                && allow.command.is_empty()
                && allow.operation_type.is_empty()
                && allow.operation_name.is_empty()
                && allow.fields.is_empty()
        });
    let access = match ep.access {
        1 => "read-only",
        2 => "read-write",
        3 => "full",
        _ => "",
    };
    validate_l7_endpoint_semantics(
        &ep.protocol,
        access,
        !ep.rules.is_empty(),
        !ep.deny_rules.is_empty(),
        rules_would_deny_all,
        &mut l7,
    );
    // For an authored policy this finds nothing (the conversion produced
    // known values); a provider rule can carry others.
    validate_endpoint_mode_values(ep.tls, ep.enforcement, ep.access, &mut l7);
    let mut explicit_tcp_fields = Vec::new();
    if ep.enforcement != 0 {
        explicit_tcp_fields.push("enforcement");
    }
    if !ep.path.is_empty() {
        explicit_tcp_fields.push("path");
    }
    if ep.allow_encoded_slash {
        explicit_tcp_fields.push("allow_encoded_slash");
    }
    if ep.websocket_credential_rewrite {
        explicit_tcp_fields.push("websocket_credential_rewrite");
    }
    if ep.request_body_credential_rewrite {
        explicit_tcp_fields.push("request_body_credential_rewrite");
    }
    if !ep.persisted_queries.is_empty() {
        explicit_tcp_fields.push("persisted_queries");
    }
    if !ep.graphql_persisted_queries.is_empty() {
        explicit_tcp_fields.push("graphql_persisted_queries");
    }
    if ep.graphql_max_body_bytes > 0 {
        explicit_tcp_fields.push("graphql_max_body_bytes");
    }
    if ep.json_rpc_max_body_bytes > 0 {
        explicit_tcp_fields.push("json_rpc_max_body_bytes");
    }
    // `l7_validate.rs:158-174`.
    if explicit_tcp && !explicit_tcp_fields.is_empty() {
        l7(format_args!(
            "protocol tcp does not support L7-only fields: {}; remove those fields",
            joined(&explicit_tcp_fields, ", ")
        ));
    }
    if !ep.path.is_empty() && !ep.path.starts_with('/') && ep.path != "**" {
        l7(format_args!("path must start with '/' or be '**'"));
    }
    if !ep.persisted_queries.is_empty()
        && !matches!(ep.persisted_queries.as_str(), "deny" | "allow_registered")
    {
        l7(format_args!(
            "persisted_queries must be 'deny' or 'allow_registered', got '{}'",
            Q(&ep.persisted_queries)
        ));
    }
    if ep.protocol == "sql" && ep.enforcement == super::proto::ENFORCEMENT_ENFORCE {
        l7(format_args!(
            "SQL enforcement requires full SQL parsing; use enforcement: audit"
        ));
    }
    if ep.protocol == "graphql" {
        let operation = |t: &str| matches!(t, "query" | "mutation" | "subscription");
        for (rule_index, allow) in ep.rules.iter().enumerate() {
            if !operation(&allow.operation_type) {
                l7(format_args!(
                    "rules[{rule_index}].allow.operation_type must be query, mutation, or subscription"
                ));
            }
        }
        for (rule_index, deny) in ep.deny_rules.iter().enumerate() {
            if !operation(&deny.operation_type) {
                l7(format_args!(
                    "deny_rules[{rule_index}].operation_type must be query, mutation, or subscription"
                ));
            }
        }
        for (key, op) in &ep.graphql_persisted_queries {
            if !operation(&op.operation_type) {
                l7(format_args!(
                    "graphql_persisted_queries[{}].operation_type must be query, mutation, or subscription",
                    Q(key)
                ));
            }
        }
    }
}

/// `validate_endpoint_mode_values` (`l7_validate.rs:77-91`, with
/// `unknown_tls_value` at `:71-75`): `terminate` and `passthrough` are known
/// enum values that are refused, and a value outside the enums (-1 for an
/// unknown profile string) is refused as such.
fn validate_endpoint_mode_values(
    tls: i32,
    enforcement: i32,
    access: i32,
    report: &mut dyn FnMut(fmt::Arguments<'_>),
) {
    let unknown_tls = "; omit the field to keep automatic TLS termination";
    match tls {
        0 | TLS_SKIP => {}
        TLS_TERMINATE => report(format_args!("unknown tls value 'terminate'{unknown_tls}")),
        TLS_PASSTHROUGH => report(format_args!("unknown tls value 'passthrough'{unknown_tls}")),
        _ => report(format_args!("unknown tls enum value {tls}")),
    }
    if !(0..=2).contains(&enforcement) {
        report(format_args!("unknown enforcement enum value {enforcement}"));
    }
    if !(0..=3).contains(&access) {
        report(format_args!("unknown access enum value {access}"));
    }
}

/// `is_explicit_tcp_protocol` (`l7_validate.rs:128-130`).
pub(crate) fn is_explicit_tcp_protocol(protocol: &str) -> bool {
    protocol.eq_ignore_ascii_case("tcp")
}

/// `L7Protocol::parse` (`l7_validate.rs:106-117`).
fn l7_protocol(protocol: &str) -> Option<&'static str> {
    match protocol.to_ascii_lowercase().as_str() {
        "rest" => Some("rest"),
        "websocket" => Some("websocket"),
        "graphql" => Some("graphql"),
        "sql" => Some("sql"),
        "json-rpc" => Some("json-rpc"),
        "mcp" => Some("mcp"),
        _ => None,
    }
}

/// `validate_l7_endpoint_semantics` (`l7_validate.rs:243-328`) with
/// `allow_all_known_mcp_methods` false (MCP is refused before this runs):
/// each error goes to `report`. The supervisor runs it too
/// ([`super::runtime`]).
pub(crate) fn validate_l7_endpoint_semantics(
    protocol: &str,
    access: &str,
    has_rules: bool,
    has_deny_rules: bool,
    rules_would_deny_all: bool,
    report: &mut dyn FnMut(fmt::Arguments<'_>),
) {
    let l7 = l7_protocol(protocol);
    let explicit_tcp = is_explicit_tcp_protocol(protocol);
    let jsonrpc_family = matches!(l7, Some("json-rpc" | "mcp"));
    let is_mcp = l7 == Some("mcp");
    let is_jsonrpc = l7 == Some("json-rpc");
    let shown = Q(protocol);

    if !protocol.is_empty() && l7.is_none() && !explicit_tcp {
        report(format_args!(
            "unknown protocol '{shown}' (expected tcp, rest, websocket, graphql, sql, json-rpc, or mcp)"
        ));
    }
    if explicit_tcp && (!access.is_empty() || has_rules || has_deny_rules) {
        report(format_args!(
            "protocol tcp does not support access, rules, or deny_rules; remove those L7 fields"
        ));
    }
    if has_rules && !access.is_empty() {
        report(format_args!("rules and access are mutually exclusive"));
    }
    if jsonrpc_family && !access.is_empty() {
        report(format_args!(
            "protocol {shown} does not support access presets"
        ));
    }
    if is_jsonrpc && !has_rules && access.is_empty() {
        report(format_args!(
            "protocol {shown} requires explicit rules with allow.method"
        ));
    }
    if l7.is_some() && !is_mcp && !is_jsonrpc && !has_rules && access.is_empty() {
        report(format_args!(
            "protocol requires rules or access to define allowed traffic"
        ));
    }
    if is_mcp && !has_rules && access.is_empty() {
        report(format_args!(
            "protocol mcp requires rules when mcp.allow_all_known_mcp_methods is false"
        ));
    }
    if rules_would_deny_all {
        report(format_args!(
            "rules would deny all traffic (no allow clause found); use `access: full` or add allow clauses to rules"
        ));
    }
    if has_deny_rules && l7.is_none() {
        report(format_args!(
            "deny_rules require protocol (L7 inspection must be enabled)"
        ));
    }
    if has_deny_rules && !is_mcp && !has_rules && access.is_empty() {
        report(format_args!(
            "deny_rules require rules or access to define the base allow set"
        ));
    }
}

/// `host_wildcard_shape_invalid` (`src/lib.rs:1686-1703`).
fn host_wildcard_shape_invalid(host: &str) -> bool {
    if host == "*" || host == "**" {
        return true;
    }
    if !host.contains('*') {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    let first_label = labels.first().copied().unwrap_or_default();
    if first_label.contains("**") && first_label != "**" {
        return true;
    }
    labels
        .iter()
        .skip(1)
        .any(|label| label.contains("**") || (label.contains('*') && *label != "*"))
}

/// `validate_tcp_dns_host_selector` (`src/lib.rs:1708-1736`).
fn validate_tcp_dns_host_selector(host: &str) -> Result<(), String> {
    if host.trim() != host {
        return Err("leading or trailing whitespace is not allowed".to_string());
    }
    if host.ends_with('.') {
        return Err("omit the trailing DNS root dot".to_string());
    }
    // `HostSelector::new(&[host], &[])` (`openshell-core`
    // `src/host_pattern.rs:43-57`): with one include and no exclude, it
    // compiles that one pattern.
    HostPattern::new(host)?;
    let representative = host
        .split('.')
        .map(|label| {
            if label == "**" {
                "x".to_string()
            } else {
                label.replace('*', "x")
            }
        })
        .collect::<Vec<_>>()
        .join(".");
    let is_root = dns_name_from_ascii(&format!("{representative}."))
        .map_err(|error| format!("selector cannot represent a valid DNS name: {error}"))?;
    if is_root {
        return Err("DNS root is not a destination hostname".to_string());
    }
    Ok(())
}

/// `hickory_proto::rr::Name::from_ascii` (hickory-proto 0.26.1, the version
/// upstream's lock file pins: `src/rr/domain/name.rs:535-537, 586-669`, with
/// `Label::from_ascii` `label.rs:78-96`, `Label::from_raw_bytes` `:37-48`,
/// `is_safe_ascii` `:225-235` and the 255-byte name limit `name.rs:59-70`).
/// Returns whether the name is the root.
fn dns_name_from_ascii(local: &str) -> Result<bool, String> {
    enum State {
        Label,
        Escape1,
        Escape2(u32),
        Escape3(u32, u32),
    }
    fn is_safe_ascii(c: char, is_first: bool) -> bool {
        match c {
            c if !c.is_ascii() => false,
            c if c.is_alphanumeric() => true,
            '-' if !is_first => true,
            '_' | '.' => true,
            '*' if is_first => true,
            _ => false,
        }
    }
    // `Name::encoded_len`: label count + label bytes + 1.
    fn append(encoded_len: &mut usize, labels: &mut usize, label: &str) -> Result<(), String> {
        if label.len() > 63 {
            return Err(format!("label bytes exceed 63: {}", label.len()));
        }
        let valid = label == "*"
            || (!label.is_empty()
                && label.is_ascii()
                && label.chars().take(1).all(|c| is_safe_ascii(c, true))
                && label.chars().skip(1).all(|c| is_safe_ascii(c, false)));
        if !valid {
            return Err(format!("Malformed label: {label}"));
        }
        let new_len = *encoded_len + label.len() + 1;
        if new_len > 255 {
            return Err(format!("name length exceeds 255: {new_len}"));
        }
        *encoded_len = new_len;
        *labels += 1;
        Ok(())
    }
    let digit = |ch: char| ch.to_digit(8).ok_or_else(|| format!("illegal char: {ch}"));

    if local == "." {
        return Ok(true);
    }
    let mut encoded_len = 1;
    let mut labels = 0;
    let mut label = String::new();
    let mut state = State::Label;
    for ch in local.chars() {
        state = match state {
            State::Label => match ch {
                '.' => {
                    append(&mut encoded_len, &mut labels, &label)?;
                    label.clear();
                    State::Label
                }
                '\\' => State::Escape1,
                ch if !ch.is_control() && !ch.is_whitespace() => {
                    label.push(ch);
                    State::Label
                }
                _ => return Err(format!("unrecognized char: {ch}")),
            },
            State::Escape1 => {
                if ch.is_numeric() {
                    State::Escape2(digit(ch)?)
                } else {
                    label.push(ch);
                    State::Label
                }
            }
            State::Escape2(i) => {
                if ch.is_numeric() {
                    State::Escape3(i, digit(ch)?)
                } else {
                    return Err(format!("unrecognized char: {ch}"));
                }
            }
            State::Escape3(i, ii) => {
                if ch.is_numeric() {
                    let val = i * 64 + ii * 8 + digit(ch)?;
                    label.push(char::from_u32(val).ok_or_else(|| format!("illegal char: {ch}"))?);
                    State::Label
                } else {
                    return Err(format!("unrecognized char: {ch}"));
                }
            }
        };
    }
    if !label.is_empty() {
        append(&mut encoded_len, &mut labels, &label)?;
    }
    let is_fqdn = label.is_empty() && !local.is_empty();
    Ok(labels == 0 && is_fqdn)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_names() {
        for ok in [
            "api.example.com.",
            "x.example.com.",
            "_srv.example.com.",
            "a-b.example.com.",
            "a\\.b.example.com.",
            "*.",
        ] {
            assert_eq!(dns_name_from_ascii(ok), Ok(false), "{ok}");
        }
        assert_eq!(dns_name_from_ascii("."), Ok(true));
        let long_label = format!("{}.com.", "a".repeat(64));
        let long_name = format!("{}.", vec!["a".repeat(63); 4].join("."));
        for bad in [
            "-a.example.com.",
            "a?.example.com.",
            "a[b].example.com.",
            "caf\u{e9}.example.com.",
            "a\u{1}b.com.",
            "a\\9.com.",
            long_label.as_str(),
            long_name.as_str(),
        ] {
            assert!(dns_name_from_ascii(bad).is_err(), "{bad:?} accepted");
        }
    }

    #[test]
    fn tcp_host_selectors() {
        for ok in [
            "redis.example.com",
            "*.example.com",
            "**.example.com",
            "a-*.example.com",
            "*-.example.com",
        ] {
            validate_tcp_dns_host_selector(ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
        for bad in [
            " redis.example.com",
            "redis.example.com.",
            "redis..example.com",
            "re?is.example.com",
            "-redis.example.com",
        ] {
            assert!(
                validate_tcp_dns_host_selector(bad).is_err(),
                "{bad:?} accepted"
            );
        }
    }

    #[test]
    fn host_wildcard_shapes() {
        for bad in [
            "*",
            "**",
            "a**.example.com",
            "api.*x.com",
            "api.**.com",
            "a.b*",
        ] {
            assert!(host_wildcard_shape_invalid(bad), "{bad}");
        }
        for ok in [
            "*.example.com",
            "**.example.com",
            "api.*.com",
            "a*b.example.com",
            "x.y",
        ] {
            assert!(!host_wildcard_shape_invalid(ok), "{ok}");
        }
    }

    #[test]
    fn identities() {
        for ok in ["sandbox", "1", "1000", "4294967294", "+5"] {
            assert!(is_valid_sandbox_identity(ok), "{ok}");
        }
        for bad in ["", "0", "root", "4294967295", "-1", "jovyan", " 1"] {
            assert!(!is_valid_sandbox_identity(bad), "{bad}");
        }
    }
}
