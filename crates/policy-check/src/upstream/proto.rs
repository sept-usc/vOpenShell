// SPDX-License-Identifier: Apache-2.0

//! The protobuf `SandboxPolicy` the CLI sends at `sandbox create`, modeled:
//! upstream's `to_proto` conversion of the parsed authored policy
//! (`openshell-policy` `src/lib.rs:475-617`) and the message's protobuf
//! encoded size (`prost` 0.14.3, the version upstream's lock file pins), for
//! the gateway's policy size limit.
//!
//! Only the subset of the authored schema that the rest of this crate
//! supports is converted: MCP endpoints, `tool`/`params` matchers and the
//! provider-dependent `credential_binding` and `credential_signing` fields
//! are refused by [`super::check`] before this conversion, and
//! `network_middlewares` entries by `crate::parse` (so the model has no
//! `network_middlewares` field, which an empty section leaves out of the
//! encoding anyway). Provider rules composed into the policy
//! ([`super::compose`]) use the same model and may set
//! `credential_signing`.

use std::collections::BTreeMap;

use openshell_policy_schema::{
    L7Allow as AllowDef, L7DenyRule as DenyDef, LandlockCompatibility, PolicyDocument,
    QueryMatcher as QueryMatcherDef,
};

use crate::diag::Q;

/// `NetworkTlsMode::Skip` (`proto/sandbox.proto`; unspecified is 0).
pub(crate) const TLS_SKIP: i32 = 1;
/// `NetworkTlsMode::Terminate` and `Passthrough` (deprecated values a
/// provider profile can still spell; validation refuses them).
pub(crate) const TLS_TERMINATE: i32 = 2;
pub(crate) const TLS_PASSTHROUGH: i32 = 3;
/// `NetworkEnforcementMode`.
pub(crate) const ENFORCEMENT_ENFORCE: i32 = 1;
pub(crate) const ENFORCEMENT_AUDIT: i32 = 2;

/// `SandboxPolicy`.
#[derive(Debug, Clone, Default)]
pub(crate) struct Policy {
    pub version: u32,
    pub filesystem: Option<Filesystem>,
    /// `LandlockPolicy.compatibility`, when the section is present.
    pub landlock: Option<String>,
    pub process: Option<Process>,
    pub network_policies: BTreeMap<String, Rule>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct Filesystem {
    pub include_workdir: bool,
    pub read_only: Vec<String>,
    pub read_write: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct Process {
    pub run_as_user: String,
    pub run_as_group: String,
}

/// `NetworkPolicyRule`; `binaries` holds each `NetworkBinary.path`.
#[derive(Debug, Clone, Default)]
pub(crate) struct Rule {
    pub name: String,
    pub endpoints: Vec<Endpoint>,
    pub binaries: Vec<String>,
}

/// `NetworkEndpoint`. `mcp`, `advisor_proposed` and
/// `provider_credentialed` are always unset at create here, and
/// `credential_binding` is refused before the conversion (and a provider
/// profile cannot set it), so they are not represented. `credential_signing`
/// is refused in an authored policy; only a composed provider rule sets it.
#[derive(Debug, Clone, Default)]
pub(crate) struct Endpoint {
    pub host: String,
    pub port: u32,
    pub protocol: String,
    pub tls: i32,
    pub enforcement: i32,
    pub access: i32,
    pub rules: Vec<L7Match>,
    pub allowed_ips: Vec<String>,
    pub ports: Vec<u32>,
    pub deny_rules: Vec<L7Match>,
    pub allow_encoded_slash: bool,
    pub persisted_queries: String,
    pub graphql_persisted_queries: BTreeMap<String, GraphqlOperation>,
    pub graphql_max_body_bytes: u32,
    pub path: String,
    pub websocket_credential_rewrite: bool,
    pub request_body_credential_rewrite: bool,
    pub signing_service: String,
    pub signing_region: String,
    pub json_rpc_max_body_bytes: u32,
    pub allow_uninspected_credentials: bool,
    pub credential_signing: String,
}

/// `L7Allow` (each `L7Rule.allow`, always present) or `L7DenyRule`: the
/// same fields with the same numbers. `params` is refused before the
/// conversion.
#[derive(Debug, Clone, Default)]
pub(crate) struct L7Match {
    pub method: String,
    pub path: String,
    pub command: String,
    pub query: BTreeMap<String, QueryMatcher>,
    pub operation_type: String,
    pub operation_name: String,
    pub fields: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct QueryMatcher {
    pub glob: String,
    pub any: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct GraphqlOperation {
    pub operation_type: String,
    pub operation_name: String,
    pub fields: Vec<String>,
}

/// `validate_endpoint_modes` (`openshell-policy` `src/l7_validate.rs:192-209`,
/// with `unknown_tls_value` at `:71-75`).
pub(crate) fn validate_endpoint_modes(tls: &str, enforcement: &str, access: &str) -> Vec<String> {
    let mut errors = Vec::new();
    if !matches!(tls, "" | "skip") {
        errors.push(format!(
            "unknown tls value '{}'; omit the field to keep automatic TLS termination",
            Q(tls)
        ));
    }
    if !matches!(enforcement, "" | "enforce" | "audit") {
        errors.push(format!(
            "unknown enforcement value '{}' (expected enforce or audit)",
            Q(enforcement)
        ));
    }
    if !matches!(access, "" | "read-only" | "read-write" | "full") {
        errors.push(format!(
            "unknown access value '{}' (expected read-only, read-write, or full)",
            Q(access)
        ));
    }
    errors
}

/// `network_tls_mode_from_str`, `network_enforcement_mode_from_str` and
/// `network_access_preset_from_str` (`l7_validate.rs:15-60`) as
/// `endpoint_to_proto` applies them to a provider profile endpoint
/// (`openshell-providers` `src/profiles.rs:1633-1680`): an unknown string
/// becomes -1, which validation refuses.
pub(crate) fn profile_mode_values(tls: &str, enforcement: &str, access: &str) -> (i32, i32, i32) {
    let tls = match tls {
        "" => 0,
        "skip" => TLS_SKIP,
        "terminate" => TLS_TERMINATE,
        "passthrough" => TLS_PASSTHROUGH,
        _ => -1,
    };
    let enforcement = match enforcement {
        "" => 0,
        "enforce" => ENFORCEMENT_ENFORCE,
        "audit" => ENFORCEMENT_AUDIT,
        _ => -1,
    };
    let access = match access {
        "" => 0,
        "read-only" => 1,
        "read-write" => 2,
        "full" => 3,
        _ => -1,
    };
    (tls, enforcement, access)
}

/// The enum values of strings [`validate_endpoint_modes`] accepted
/// (`l7_validate.rs:15-60`).
fn mode_values(tls: &str, enforcement: &str, access: &str) -> (i32, i32, i32) {
    let tls = i32::from(tls == "skip") * TLS_SKIP;
    let enforcement = match enforcement {
        "enforce" => ENFORCEMENT_ENFORCE,
        "audit" => ENFORCEMENT_AUDIT,
        _ => 0,
    };
    let access = match access {
        "read-only" => 1,
        "read-write" => 2,
        "full" => 3,
        _ => 0,
    };
    (tls, enforcement, access)
}

/// `to_proto` (`openshell-policy` `src/lib.rs:475-617`) for the supported
/// subset (see the module docs).
pub(crate) fn to_proto(doc: &PolicyDocument) -> Result<Policy, String> {
    for (policy_name, rule) in &doc.network_policies {
        for (endpoint_index, endpoint) in rule.endpoints.iter().enumerate() {
            let errors =
                validate_endpoint_modes(&endpoint.tls, &endpoint.enforcement, &endpoint.access);
            if !errors.is_empty() {
                return Err(format!(
                    "network policy '{}': endpoint {endpoint_index}: {}",
                    Q(policy_name),
                    errors.join("; ")
                ));
            }
        }
    }

    let mut network_policies = BTreeMap::new();
    for (key, rule) in &doc.network_policies {
        let mut endpoints = Vec::new();
        for e in &rule.endpoints {
            let ports: Vec<u32> = if !e.ports.is_empty() {
                e.ports.iter().copied().map(u32::from).collect()
            } else if e.port > 0 {
                vec![u32::from(e.port)]
            } else {
                vec![]
            };
            let (tls, enforcement, access) = mode_values(&e.tls, &e.enforcement, &e.access);
            endpoints.push(Endpoint {
                host: e.host.clone(),
                path: e.path.clone(),
                port: ports.first().copied().unwrap_or(0),
                ports,
                protocol: e.protocol.clone(),
                tls,
                enforcement,
                access,
                rules: e
                    .rules
                    .iter()
                    .map(|r| allow_to_proto(&r.allow))
                    .collect::<Result<_, _>>()?,
                allowed_ips: e.allowed_ips.clone(),
                deny_rules: e
                    .deny_rules
                    .iter()
                    .map(deny_to_proto)
                    .collect::<Result<_, _>>()?,
                allow_encoded_slash: e.allow_encoded_slash,
                websocket_credential_rewrite: e.websocket_credential_rewrite,
                request_body_credential_rewrite: e.request_body_credential_rewrite,
                allow_uninspected_credentials: e.allow_uninspected_credentials,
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
                signing_service: e.signing_service.clone(),
                signing_region: e.signing_region.clone(),
                // `json_rpc_max_body_bytes` (`src/lib.rs:324-331`) without an
                // `mcp` section.
                json_rpc_max_body_bytes: e.json_rpc.as_ref().map_or(0, |j| j.max_body_bytes),
                // Refused before the conversion (see the module docs).
                credential_signing: e.credential_signing.clone(),
            });
        }
        network_policies.insert(
            key.clone(),
            Rule {
                name: if rule.name.is_empty() {
                    key.clone()
                } else {
                    rule.name.clone()
                },
                endpoints,
                binaries: rule.binaries.iter().map(|b| b.path.clone()).collect(),
            },
        );
    }

    Ok(Policy {
        version: doc.version,
        filesystem: doc.filesystem_policy.as_ref().map(|fs| Filesystem {
            include_workdir: fs.include_workdir,
            read_only: fs.read_only.clone(),
            read_write: fs.read_write.clone(),
        }),
        landlock: doc.landlock.as_ref().map(|l| {
            match l.compatibility {
                LandlockCompatibility::BestEffort => "best_effort",
                LandlockCompatibility::HardRequirement => "hard_requirement",
            }
            .to_string()
        }),
        process: doc.process.as_ref().map(|p| Process {
            run_as_user: p.run_as_user.clone(),
            run_as_group: p.run_as_group.clone(),
        }),
        network_policies,
    })
}

fn matcher_to_proto(m: &QueryMatcherDef) -> QueryMatcher {
    match m {
        QueryMatcherDef::Glob(glob) => QueryMatcher {
            glob: glob.clone(),
            any: vec![],
        },
        QueryMatcherDef::Any(any) => QueryMatcher {
            glob: String::new(),
            any: any.any.clone(),
        },
    }
}

/// `allow_def_to_proto` (`src/lib.rs:282-301`) without `tool`/`params`.
fn allow_to_proto(a: &AllowDef) -> Result<L7Match, String> {
    if a.tool.is_some() || !a.params.is_empty() {
        return Err("tool or params matchers are not modeled".into());
    }
    Ok(L7Match {
        method: a.method.clone(),
        path: a.path.clone(),
        command: a.command.clone(),
        query: a
            .query
            .iter()
            .map(|(k, m)| (k.clone(), matcher_to_proto(m)))
            .collect(),
        operation_type: a.operation_type.clone(),
        operation_name: a.operation_name.clone(),
        fields: a.fields.clone(),
    })
}

/// `deny_def_to_proto` (`src/lib.rs:303-322`) without `tool`/`params`.
fn deny_to_proto(d: &DenyDef) -> Result<L7Match, String> {
    if d.tool.is_some() || !d.params.is_empty() {
        return Err("tool or params matchers are not modeled".into());
    }
    Ok(L7Match {
        method: d.method.clone(),
        path: d.path.clone(),
        command: d.command.clone(),
        query: d
            .query
            .iter()
            .map(|(k, m)| (k.clone(), matcher_to_proto(m)))
            .collect(),
        operation_type: d.operation_type.clone(),
        operation_name: d.operation_name.clone(),
        fields: d.fields.clone(),
    })
}

// Encoded size, as prost 0.14.3 computes it (`src/encoding.rs`): a field is
// skipped when it holds its default value (except a set message or oneof
// field), a map entry skips a default key or value, and a message value
// equals its default exactly when its encoded length is zero.

/// `encoded_len_varint` (`src/encoding/varint.rs:27-33`).
fn varint(value: u64) -> usize {
    let log2 = (value | 1).ilog2() as usize;
    (log2 * 9 + 73) / 64
}

/// `key_len` for a field number.
fn key(tag: u32) -> usize {
    varint(u64::from(tag) << 3)
}

fn delimited(tag: u32, len: usize) -> usize {
    key(tag) + varint(len as u64) + len
}

fn string(tag: u32, s: &str) -> usize {
    if s.is_empty() {
        0
    } else {
        delimited(tag, s.len())
    }
}

fn strings(tag: u32, v: &[String]) -> usize {
    v.iter().map(|s| delimited(tag, s.len())).sum()
}

fn uint32(tag: u32, v: u32) -> usize {
    if v == 0 {
        0
    } else {
        key(tag) + varint(u64::from(v))
    }
}

fn int32(tag: u32, v: i32) -> usize {
    // prost encodes `v as u64`: a negative value takes ten bytes.
    if v == 0 {
        0
    } else {
        key(tag) + varint(i64::from(v) as u64)
    }
}

fn boolean(tag: u32, v: bool) -> usize {
    if v { key(tag) + 1 } else { 0 }
}

fn packed_uint32(tag: u32, v: &[u32]) -> usize {
    if v.is_empty() {
        return 0;
    }
    let data: usize = v.iter().map(|x| varint(u64::from(*x))).sum();
    delimited(tag, data)
}

/// A `map<string, Message>` field from its entries' (key, value length).
fn message_map<'a>(tag: u32, entries: impl Iterator<Item = (&'a String, usize)>) -> usize {
    entries
        .map(|(k, value_len)| {
            let len = string(1, k)
                + if value_len == 0 {
                    0
                } else {
                    delimited(2, value_len)
                };
            key(tag) + varint(len as u64) + len
        })
        .sum()
}

impl Policy {
    /// `SandboxPolicy::encoded_len`.
    pub(crate) fn encoded_len(&self) -> usize {
        uint32(1, self.version)
            + self
                .filesystem
                .as_ref()
                .map_or(0, |f| delimited(2, f.encoded_len()))
            + self
                .landlock
                .as_ref()
                .map_or(0, |c| delimited(3, string(1, c)))
            + self.process.as_ref().map_or(0, |p| {
                delimited(4, string(1, &p.run_as_user) + string(2, &p.run_as_group))
            })
            + message_map(
                5,
                self.network_policies
                    .iter()
                    .map(|(k, r)| (k, r.encoded_len())),
            )
    }
}

impl Filesystem {
    fn encoded_len(&self) -> usize {
        boolean(1, self.include_workdir)
            + strings(2, &self.read_only)
            + strings(3, &self.read_write)
    }
}

impl Rule {
    fn encoded_len(&self) -> usize {
        string(1, &self.name)
            + self
                .endpoints
                .iter()
                .map(|e| delimited(2, e.encoded_len()))
                .sum::<usize>()
            + self
                .binaries
                .iter()
                .map(|p| delimited(3, string(1, p)))
                .sum::<usize>()
    }
}

impl Endpoint {
    fn encoded_len(&self) -> usize {
        string(1, &self.host)
            + uint32(2, self.port)
            + string(3, &self.protocol)
            + int32(4, self.tls)
            + int32(5, self.enforcement)
            + int32(6, self.access)
            + self
                .rules
                .iter()
                // `L7Rule { allow: Some(..) }`.
                .map(|r| delimited(7, delimited(1, r.encoded_len())))
                .sum::<usize>()
            + strings(8, &self.allowed_ips)
            + packed_uint32(9, &self.ports)
            + self
                .deny_rules
                .iter()
                .map(|d| delimited(10, d.encoded_len()))
                .sum::<usize>()
            + boolean(11, self.allow_encoded_slash)
            + string(12, &self.persisted_queries)
            + message_map(
                13,
                self.graphql_persisted_queries
                    .iter()
                    .map(|(k, op)| (k, op.encoded_len())),
            )
            + uint32(14, self.graphql_max_body_bytes)
            + string(15, &self.path)
            + boolean(16, self.websocket_credential_rewrite)
            + boolean(17, self.request_body_credential_rewrite)
            + string(19, &self.credential_signing)
            + string(20, &self.signing_service)
            + string(21, &self.signing_region)
            + uint32(22, self.json_rpc_max_body_bytes)
            + boolean(25, self.allow_uninspected_credentials)
    }
}

impl L7Match {
    fn encoded_len(&self) -> usize {
        string(1, &self.method)
            + string(2, &self.path)
            + string(3, &self.command)
            + message_map(4, self.query.iter().map(|(k, m)| (k, m.encoded_len())))
            + string(5, &self.operation_type)
            + string(6, &self.operation_name)
            + strings(7, &self.fields)
    }
}

impl QueryMatcher {
    fn encoded_len(&self) -> usize {
        string(1, &self.glob) + strings(2, &self.any)
    }
}

impl GraphqlOperation {
    fn encoded_len(&self) -> usize {
        string(1, &self.operation_type) + string(2, &self.operation_name) + strings(3, &self.fields)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_lengths() {
        for (v, n) in [
            (0u64, 1),
            (1, 1),
            (127, 1),
            (128, 2),
            (16_383, 2),
            (16_384, 3),
            (u64::from(u32::MAX), 5),
            (u64::MAX, 10),
        ] {
            assert_eq!(varint(v), n, "{v}");
        }
        assert_eq!(key(15), 1);
        assert_eq!(key(16), 2);
        assert_eq!(int32(6, -1), 11);
    }
}
