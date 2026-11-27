// SPDX-License-Identifier: Apache-2.0

//! The policy rules for the sandbox inside the CVM (design section 5; see the
//! crate docs), and the refusal of `network_middlewares`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use openshell_policy_schema::PolicyDocument;
use serde_json::Value;

use crate::diag::Q;

/// Host names that reach the CVM itself: upstream's gateway aliases (mapped
/// to the gateway's loopback address in every supervisor) and `localhost`.
/// Every name under `.localhost` is refused too.
pub const BLOCKED_HOST_NAMES: [&str; 4] = [
    "host.openshell.internal",
    "host.docker.internal",
    "host.containers.internal",
    "localhost",
];

/// Refuses a policy with `network_middlewares` entries (the crate docs, "No
/// network middlewares"): vOpenShell runs no middleware, neither one the
/// policy names nor upstream's built-in `openshell/regex`. An empty section
/// is accepted: upstream renders it as no section at all.
pub(crate) fn check_no_middlewares(doc: &PolicyDocument) -> Result<(), String> {
    let mut keys = doc.network_middlewares.keys();
    let Some(first) = keys.next() else {
        return Ok(());
    };
    let others = match keys.len() {
        0 => String::new(),
        n => format!(" and {n} more"),
    };
    Err(format!(
        "network_middlewares has the entry {:?}{others}: vOpenShell runs no network middleware, neither a registered one nor upstream's built-in openshell/regex, so the sandbox policy may not attach any (remove the section)",
        Q(first)
    ))
}

/// Runs every rule of the crate docs' "Rules for policies inside the CVM"
/// on a rendered policy ([`crate::model_conversion`]): every endpoint names
/// a host that passes [`check_host`], every `allowed_ips` entry passes
/// [`check_allowed_ip`], no endpoint sets `tls: skip` together with
/// request checks (`check_tls_skip`), and receiver binding holds
/// ([`check_receiver_binding`]). Returns the first problem.
/// Upstream's own refusals are [`crate::upstream_acceptance`]'s.
///
/// An endpoint without a host (absent or empty) is refused whatever its
/// `allowed_ips`: upstream matches such an endpoint against every host name
/// on its ports (`openshell-supervisor-network` `data/sandbox-policy.rego`
/// `endpoint_allowed`, hostless rule), and for a gateway alias it chooses
/// the gateway's address before it looks at `allowed_ips`
/// (`src/proxy/destination.rs` `build_validation_plan`), so
/// `{port: 17670, allowed_ips: [10.0.0.0/8]}` reaches the gateway's
/// loopback service route.
pub fn check_policy(rendered: &Value) -> Result<(), String> {
    for (key, rule) in rendered
        .get("network_policies")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        for (i, ep) in rule
            .get("endpoints")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .enumerate()
        {
            let at = format!("network_policies.{}.endpoints[{i}]", Q(key));
            match ep.get("host") {
                Some(Value::String(host)) if !host.is_empty() => {
                    check_host(host).map_err(|e| format!("{at}.host: {e}"))?;
                }
                Some(Value::String(_)) | None => {
                    return Err(format!(
                        "{at} has no host: an endpoint without a host matches every host name on its ports, the gateway aliases included, whatever its allowed_ips (name the host)"
                    ));
                }
                Some(_) => return Err(format!("{at}.host is not a string")),
            }
            for entry in ep
                .get("allowed_ips")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let entry = entry
                    .as_str()
                    .ok_or_else(|| format!("{at}.allowed_ips: an entry is not a string"))?;
                check_allowed_ip(entry).map_err(|e| format!("{at}.allowed_ips: {e}"))?;
            }
            // A field counts as set when it is present and not empty, so a
            // value of any other type counts too (fail closed).
            let set = |key: &str| match ep.get(key) {
                None | Some(Value::Null) => false,
                Some(Value::String(s)) => !s.is_empty(),
                Some(Value::Array(a)) => !a.is_empty(),
                Some(_) => true,
            };
            let protocol = match ep.get("protocol") {
                None | Some(Value::Null) => "",
                Some(Value::String(p)) => p,
                Some(_) => return Err(format!("{at}.protocol is not a string")),
            };
            check_tls_skip(
                &at,
                &RequestChecks {
                    tls_skip: ep.get("tls").and_then(Value::as_str) == Some("skip"),
                    protocol,
                    access: set("access"),
                    rules: set("rules"),
                    deny_rules: set("deny_rules"),
                    enforcement: set("enforcement"),
                },
            )?;
            if let Some(Value::String(host)) = ep.get("host") {
                check_receiver_binding(
                    &at,
                    host,
                    ep.get("tls").and_then(Value::as_str) == Some("skip"),
                )?;
            }
        }
    }
    Ok(())
}

/// Receiver binding: the appliance's OpenShell supervisor carries traffic to
/// a destination named by host name only through its own TLS, which
/// validates the server against the web roots
/// (`third_party/openshell-patches/0001-receiver-binding.patch`), because
/// the party that deploys the sandbox may control name resolution and
/// routing. So that the policy text says what is enforced, an endpoint that
/// names its host may not set `tls: skip`: the supervisor refuses every
/// uninspected relay to a host name, so it could never be reached. An
/// endpoint whose host is an IP address is relayed as before and is bound to
/// no receiver; the verifier says so with every result. `at` names the
/// endpoint in an error.
pub(crate) fn check_receiver_binding(at: &str, host: &str, tls_skip: bool) -> Result<(), String> {
    let lower = host.to_ascii_lowercase();
    let normalized = lower.strip_suffix('.').unwrap_or(&lower);
    let literal = normalized
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(normalized);
    if tls_skip && literal.parse::<IpAddr>().is_err() {
        return Err(format!(
            "{at} sets tls: skip on the host {:?}: the appliance relays traffic to a host name only through TLS that validates the server (receiver binding), so this endpoint could never be reached (remove tls: skip)",
            Q(host)
        ));
    }
    Ok(())
}

/// What [`check_tls_skip`] reads of one endpoint.
pub(crate) struct RequestChecks<'a> {
    /// The endpoint sets `tls: skip`.
    pub tls_skip: bool,
    /// Its `protocol` as written (empty when absent).
    pub protocol: &'a str,
    /// It sets an `access` preset.
    pub access: bool,
    /// It has `rules`.
    pub rules: bool,
    /// It has `deny_rules`.
    pub deny_rules: bool,
    /// It sets `enforcement`.
    pub enforcement: bool,
}

/// Refuses an endpoint with `tls: skip` that also asks for request checks:
/// a `protocol` other than `tcp` (in any case, as upstream reads it),
/// `access`, `rules`, `deny_rules` or `enforcement`. `at` names the endpoint
/// in an error.
///
/// Upstream accepts the combination; its supervisor only warns, and only on
/// port 443 (`openshell-supervisor-network` `src/l7/mod.rs:1475-1480`). At
/// the pinned commit its proxy reads the endpoint's TLS mode before it looks
/// at a CONNECT tunnel, and for `tls: skip` relays the tunnel as raw bytes
/// and returns, before any TLS termination or request parsing
/// (`src/proxy.rs:2687-2688` and `:2958-2996`). The endpoint's request
/// checks therefore never apply to HTTPS traffic, or to anything else sent
/// through CONNECT, although the policy text reads as request-checked.
/// Upstream documents `tls: skip` for client-certificate mTLS and non-HTTP
/// protocols (`docs/security/best-practices.mdx`), which need none of these
/// fields; without `tls: skip`, the same endpoint's requests are checked.
pub(crate) fn check_tls_skip(at: &str, e: &RequestChecks<'_>) -> Result<(), String> {
    if !e.tls_skip {
        return Ok(());
    }
    let mut fields = Vec::new();
    if !e.protocol.is_empty() && !e.protocol.eq_ignore_ascii_case("tcp") {
        fields.push(format!("protocol {:?}", Q(e.protocol)));
    }
    for (set, name) in [
        (e.access, "access"),
        (e.rules, "rules"),
        (e.deny_rules, "deny_rules"),
        (e.enforcement, "enforcement"),
    ] {
        if set {
            fields.push(name.to_string());
        }
    }
    if fields.is_empty() {
        return Ok(());
    }
    Err(format!(
        "{at} sets tls: skip together with {}: OpenShell relays every CONNECT tunnel to a tls: skip endpoint as raw bytes, without terminating TLS or parsing requests, so these request checks would not apply to HTTPS traffic (remove tls: skip to have requests checked, or remove those fields to allow the host and port without request checks)",
        fields.join(", ")
    ))
}

/// Loopback, unspecified ("this network", 0.0.0.0/8) or link-local
/// (169.254.0.0/16, which holds the cloud metadata server) IPv4.
fn blocked_v4(ip: Ipv4Addr) -> bool {
    ip.is_loopback() || ip.octets()[0] == 0 || ip.is_link_local()
}

/// Loopback, unspecified, link-local (fe80::/10), or an IPv4-mapped or
/// IPv4-compatible address whose IPv4 address is blocked.
fn blocked_v6(ip: Ipv6Addr) -> bool {
    ip.is_loopback()
        || ip.is_unspecified()
        || (ip.segments()[0] & 0xffc0) == 0xfe80
        || ip.to_ipv4().is_some_and(blocked_v4)
}

fn blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => blocked_v4(v4),
        IpAddr::V6(v6) => blocked_v6(v6),
    }
}

/// A plain DNS label: ASCII lowercase letters, digits, `-` and `_`, none of
/// which either upstream host matcher gives a meaning.
fn is_plain_label(label: &str) -> bool {
    !label.is_empty()
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// A label `inet_aton` reads as a number (decimal or `0x` hexadecimal), so
/// a name ending in it may be read as an IPv4 address.
fn is_numeric_label(label: &str) -> bool {
    label.bytes().all(|b| b.is_ascii_digit())
        || (label.starts_with("0x") && label[2..].bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Whether the host pattern `pattern` matches the name `name` (both as
/// lowercase labels), for the syntax [`check_host`] accepts: plain labels
/// match themselves, a first label `*` matches exactly one label and a first
/// label `**` one or more. Both upstream matchers agree with this on names
/// without empty labels (see [`check_host`]), so it is exact there.
fn pattern_matches(pattern: &[&str], name: &[&str]) -> bool {
    match (pattern.split_first(), name.split_first()) {
        (None, None) => true,
        (Some((&"**", rest)), Some((_, name_rest))) => {
            pattern_matches(rest, name_rest) || pattern_matches(pattern, name_rest)
        }
        (Some((&label, rest)), Some((&n, name_rest))) => {
            (label == "*" || label == n) && pattern_matches(rest, name_rest)
        }
        _ => false,
    }
}

/// Checks one endpoint host (an exact name, a host pattern or an IP
/// literal) against these rules. Case-insensitive; one trailing root dot
/// is ignored, as upstream ignores it when it compares a request with the
/// gateway aliases (`openshell-supervisor-network` `src/proxy.rs`
/// `normalize_host_lookup_key`).
///
/// Only this syntax is accepted; anything else is refused:
/// - an IP literal (IPv6 also in brackets) that is not loopback,
///   unspecified or link-local (including IPv4-mapped IPv6);
/// - a name of plain DNS labels (ASCII letters, digits, `-`, `_`) whose
///   last label is not numeric (`inet_aton` reads `127.1`, `2130706433` or
///   `0x7f.1` as an address), optionally after a first label `*` or `**`.
///
/// Upstream matches a host in two places, and both give other characters
/// glob meaning: the policy engine's `glob.match` (`data/sandbox-policy.rego`
/// `endpoint_allowed`, for a host containing `*`; regorus 0.9.1 over globset
/// 0.4 with `.` as the delimiter: `?`, `[...]`, `{a,b}` alternatives, `\`
/// escapes and `*` inside a label), and policy DNS for every host
/// (`src/policy_dns/mod.rs` `eligible_endpoints`, openshell-core
/// `host_pattern.rs` over glob 0.3.3: `?`, `[...]`, `*`). Refusing that
/// syntax leaves the one both matchers agree on: in globset `*` with a
/// literal separator stays within a label and a leading `**/` spans whole
/// labels, as `HostPattern` does label by label. `pattern_matches` models
/// it exactly, so no accepted host can match a name of
/// [`BLOCKED_HOST_NAMES`]. The accepted name or pattern must also not end in
/// the label `localhost`. The tests check this against upstream's own
/// supervisor: the policy vectors record the gateway aliases it admits for
/// each policy (`upstream_gateway_alias`).
pub fn check_host(host: &str) -> Result<(), String> {
    let shown = Q(host);
    let lower = host.to_ascii_lowercase();
    let normalized = lower.strip_suffix('.').unwrap_or(&lower);
    if normalized.is_empty() {
        return Err(format!("host {shown:?} is empty"));
    }
    let literal = normalized
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(normalized);
    if let Ok(ip) = literal.parse::<IpAddr>() {
        if blocked_ip(ip) {
            return Err(format!(
                "host {shown:?} is a loopback, unspecified or link-local address"
            ));
        }
        return Ok(());
    }
    if literal.contains(':') || normalized.starts_with('[') {
        return Err(format!(
            "host {shown:?} is not a valid IP literal or host name"
        ));
    }
    let labels: Vec<&str> = normalized.split('.').collect();
    for (i, label) in labels.iter().enumerate() {
        if label.is_empty() {
            return Err(format!("host {shown:?} has an empty DNS label"));
        }
        if i == 0 && (*label == "*" || *label == "**") {
            continue;
        }
        if !is_plain_label(label) {
            return Err(format!(
                "host {shown:?} uses syntax that is not supported in label {:?}: a host is an IP literal or plain DNS labels (letters, digits, '-', '_'), optionally after a first label '*' or '**'; upstream gives other characters (such as '?', '[', '{{', '\\' or a '*' inside a label) glob meaning, so the host could match a gateway alias",
                Q(label)
            ));
        }
    }
    let last = labels[labels.len() - 1];
    if !is_plain_label(last) {
        return Err(format!(
            "host {shown:?} is only a wildcard; name the domain after it"
        ));
    }
    if is_numeric_label(last) {
        return Err(format!(
            "host {shown:?} is numeric but not a canonical IPv4 address"
        ));
    }
    for name in BLOCKED_HOST_NAMES {
        let name_labels: Vec<&str> = name.split('.').collect();
        if pattern_matches(&labels, &name_labels) {
            return Err(format!(
                "host {shown:?} reaches the CVM itself ({name} resolves to the gateway's loopback address or this machine)"
            ));
        }
    }
    if last == "localhost" {
        return Err(format!(
            "host {shown:?} names a host under .localhost, which reaches this machine"
        ));
    }
    Ok(())
}

/// [`check_host`] for the host of an endpoint that a provider profile's rule
/// adds to the policy (`crate::composed_acceptance`). The profiles come
/// from the release image, and upstream's own use glob syntax that
/// [`check_host`] refuses in an authored policy (for example
/// `*.s3.*.amazonaws.com`, `inference.generativeai.*.oci.oraclecloud.com`,
/// `*-aiplatform.googleapis.com`). Such a host is accepted only when its
/// last label (after lowercasing and dropping one trailing dot) is a plain
/// label that is not numeric and is neither `internal` nor `localhost`, it
/// has no empty label and it is printable ASCII: whatever meaning either
/// upstream matcher gives the other characters, they cannot reach into the
/// last label, so every name the host matches ends with that label, and
/// every name of [`BLOCKED_HOST_NAMES`] and under `.localhost` ends with
/// `internal` or `localhost`. Every other host gets [`check_host`].
pub(crate) fn check_profile_host(host: &str) -> Result<(), String> {
    let lower = host.to_ascii_lowercase();
    let normalized = lower.strip_suffix('.').unwrap_or(&lower);
    let labels: Vec<&str> = normalized.split('.').collect();
    let last = labels[labels.len() - 1];
    if normalized.contains(['*', '?', '[', ']', '{', '}', '\\'])
        && normalized.bytes().all(|b| b.is_ascii_graphic())
        && labels.iter().all(|l| !l.is_empty())
        && is_plain_label(last)
        && !is_numeric_label(last)
        && !matches!(last, "internal" | "localhost")
    {
        return Ok(());
    }
    check_host(host)
}

/// The rules of [`check_policy`] for one endpoint of a provider rule,
/// with [`check_profile_host`] for its host; `at` names it in an error and
/// `request` is what [`check_tls_skip`] reads of it.
pub(crate) fn check_profile_endpoint(
    at: &str,
    host: &str,
    allowed_ips: &[String],
    request: &RequestChecks<'_>,
) -> Result<(), String> {
    if host.is_empty() {
        return Err(format!(
            "{at} has no host: an endpoint without a host matches every host name on its ports, the gateway aliases included, whatever its allowed_ips"
        ));
    }
    check_profile_host(host).map_err(|e| format!("{at}.host: {e}"))?;
    for entry in allowed_ips {
        check_allowed_ip(entry).map_err(|e| format!("{at}.allowed_ips: {e}"))?;
    }
    check_tls_skip(at, request)?;
    check_receiver_binding(at, host, request.tls_skip)
}

/// The forbidden ranges, including IPv4-mapped IPv6 aliases. Keep this
/// policy explicit; ipnet supplies only CIDR representation/containment.
const BLOCKED_NETWORKS: [&str; 9] = [
    "127.0.0.0/8",
    "169.254.0.0/16",
    "0.0.0.0/8",
    "::1/128",
    // The IPv4-compatible range (deprecated) holds ::/128 and ::1 too, and
    // ::7f00:1 means 127.0.0.1 to a stack that still maps it.
    "::/96",
    "fe80::/10",
    "::ffff:127.0.0.0/104",
    "::ffff:169.254.0.0/112",
    "::ffff:0.0.0.0/104",
];

/// Checks one `allowed_ips` entry: a CIDR (`addr/prefix`) or a bare IP, as
/// upstream accepts them, that does not overlap 127.0.0.0/8,
/// 169.254.0.0/16, 0.0.0.0/8, `::/96` or fe80::/10 (nor those IPv4
/// ranges as IPv4-mapped IPv6). An entry that does not parse is refused.
pub fn check_allowed_ip(entry: &str) -> Result<(), String> {
    let shown = Q(entry);
    let bad = || format!("{shown:?} is not a CIDR or IP address");
    let (addr, prefix) = match entry.split_once('/') {
        Some((a, p)) => {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) || p.len() > 3 {
                return Err(bad());
            }
            let p: u32 = p.parse().map_err(|_| bad())?;
            (a.parse::<IpAddr>().map_err(|_| bad())?, Some(p))
        }
        None => (entry.parse::<IpAddr>().map_err(|_| bad())?, None),
    };
    let prefix = prefix.unwrap_or(if addr.is_ipv4() { 32 } else { 128 });
    let network =
        ipnet::IpNet::new(addr, prefix.try_into().map_err(|_| bad())?).map_err(|_| bad())?;
    if BLOCKED_NETWORKS.into_iter().any(|blocked| {
        let blocked: ipnet::IpNet = blocked.parse().expect("constant CIDR");
        network.contains(&blocked.network()) || blocked.contains(&network.network())
    }) {
        return Err(format!(
            "{shown:?} overlaps a loopback, unspecified or link-local range (this machine, the gateway's loopback services or the cloud metadata server)"
        ));
    }
    Ok(())
}
