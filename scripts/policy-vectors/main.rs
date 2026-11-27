// SPDX-License-Identifier: Apache-2.0

//! Test-vector generator, built against upstream OpenShell at the pinned
//! commit by `scripts/gen-policy-vectors.sh` (never part of the vopenshell
//! workspace). For each `NAME=PATH` argument it runs what a deployment
//! applies to an authored policy and prints a JSON array with, per input:
//!
//! - `yaml`: the input;
//! - `upstream_policy_bytes`: the protobuf size of the policy the CLI's parse
//!   (`parse_sandbox_policy`) sends to the gateway, when it parses;
//! - `upstream_json`: the JSON rendering `openshell sandbox get` prints
//!   (`sandbox_policy_to_json_value`) after the gateway's canonicalization
//!   (`validate_and_canonicalize_sandbox_policy`), or `upstream_error` when
//!   the parse or the canonicalization refuses the policy;
//! - `upstream_create_error`: the first refusal of the gateway's other
//!   policy-only checks at `sandbox create` (policy size, reserved provider
//!   rule keys, endpoint ambiguity, whose message is made independent of
//!   map order), if any;
//! - `upstream_runtime_error`: the supervisor's refusal when it loads the
//!   policy (`OpaEngine::from_proto`), if any;
//! - `upstream_gateway_alias`: when the supervisor loads the policy, the
//!   gateway aliases its rules admit on their ports, by the supervisor's
//!   own policy engine (`opa host:port`) or its policy DNS (`dns
//!   host:port`). The supervisor dials the gateway's address for an
//!   admitted alias (`src/proxy/destination.rs` `build_validation_plan`).
//!
//! The checks that depend on the sandbox's providers need a running gateway
//! and are not part of the vectors. Neither are the gateway's checks of
//! `network_middlewares` configs: vOpenShell refuses every policy with
//! network middlewares before upstream sees it (`crates/policy-check`), so
//! upstream's verdict on their configs never decides a deployment.

use std::collections::BTreeSet;

use openshell_core::host_pattern::HostSelector;
use openshell_core::proto::SandboxPolicy;
use openshell_supervisor_network::opa::{NetworkInput, OpaEngine};
use prost::Message;

/// `MAX_POLICY_SIZE` (`openshell-server` `src/grpc/mod.rs`, private there).
const MAX_POLICY_SIZE: usize = 262_144;

fn canonical(parsed: SandboxPolicy) -> Result<(SandboxPolicy, serde_json::Value), String> {
    let canonical = openshell_policy::validate_and_canonicalize_sandbox_policy(parsed)
        .map_err(|e| format!("{e}"))?;
    let json =
        openshell_policy::sandbox_policy_to_json_value(&canonical).map_err(|e| format!("{e:?}"))?;
    Ok((canonical, json))
}

/// The gateway's create-time checks after canonicalization that depend only
/// on the policy (`openshell-server` `src/grpc/sandbox.rs`).
fn create_error(policy: &SandboxPolicy) -> Option<String> {
    let size = policy.encoded_len();
    if size > MAX_POLICY_SIZE {
        return Some(format!(
            "policy serialized size exceeds maximum ({size} > {MAX_POLICY_SIZE})"
        ));
    }
    if let Some(key) = policy
        .network_policies
        .keys()
        .find(|k| openshell_policy::is_provider_rule_name(k))
    {
        return Some(format!(
            "network_policies key '{key}' uses the reserved prefix"
        ));
    }
    first_ambiguity(policy).map(|first| format!("network endpoint ambiguity: {first}"))
}

/// Map orders tried by [`first_ambiguity`].
const AMBIGUITY_ORDERS: usize = 256;

/// The first ambiguity `find_endpoint_ambiguities` reports, made
/// independent of map order: it walks `network_policies`, a `HashMap` with
/// a random order per map, so which pair it names first, and which side of
/// the pair is "left", varies between runs. The generator rebuilds the map
/// (a fresh order each time) and keeps the smallest message, so that
/// regenerated vectors are byte-stable. Whether a policy has an ambiguity
/// does not depend on the order; the generator fails if it ever does.
fn first_ambiguity(policy: &SandboxPolicy) -> Option<String> {
    let mut policy = policy.clone();
    let mut found = Vec::with_capacity(AMBIGUITY_ORDERS);
    for _ in 0..AMBIGUITY_ORDERS {
        found.push(
            openshell_policy::find_endpoint_ambiguities(&policy)
                .first()
                .map(ToString::to_string),
        );
        policy.network_policies = std::mem::take(&mut policy.network_policies)
            .into_iter()
            .collect();
    }
    assert!(
        found.iter().all(Option::is_some) || found.iter().all(Option::is_none),
        "endpoint ambiguity depends on map order: {found:?}"
    );
    found.into_iter().flatten().min()
}

/// `HOST_GATEWAY_ALIASES` (`openshell-supervisor-network` `src/proxy.rs`,
/// private there).
const HOST_GATEWAY_ALIASES: [&str; 3] = [
    "host.openshell.internal",
    "host.containers.internal",
    "host.docker.internal",
];

/// The gateway aliases the loaded policy admits, on any port an endpoint
/// declares (`opa ...` and `dns ...` entries, sorted).
///
/// - The policy engine: `evaluate_network` for each alias, also with the
///   trailing dot `is_host_gateway_alias` ignores, from a binary no rule
///   names. An endpoint matched when the request is allowed or refused only
///   for its binary (`deny_reason` "binary ... not allowed in policy"), so
///   the result does not depend on the binaries.
/// - Policy DNS: `eligible_endpoints` (`src/policy_dns/mod.rs:355-399`) over
///   `policy_dns_eligibility_snapshot`, which upstream keeps private; a host
///   pattern that does not compile fails the whole query there, so then no
///   name is eligible.
fn gateway_alias_reach(policy: &SandboxPolicy, engine: &OpaEngine) -> Vec<String> {
    let ports: BTreeSet<u16> = policy
        .network_policies
        .values()
        .flat_map(|rule| &rule.endpoints)
        .flat_map(|ep| ep.ports.iter().copied().chain([ep.port]))
        .filter_map(|port| u16::try_from(port).ok().filter(|p| *p != 0))
        .collect();
    let mut out = BTreeSet::new();
    for alias in HOST_GATEWAY_ALIASES {
        for host in [alias.to_string(), format!("{alias}.")] {
            for &port in &ports {
                let decision = engine
                    .evaluate_network(&NetworkInput {
                        host: host.clone(),
                        port,
                        binary_path: "/vos-probe/no-such-binary".into(),
                        binary_sha256: String::new(),
                        ancestors: Vec::new(),
                        cmdline_paths: Vec::new(),
                    })
                    .expect("the policy engine evaluates a request");
                if decision.allowed || decision.reason.contains("not allowed in policy") {
                    out.insert(format!("opa {host}:{port}"));
                }
            }
        }
    }
    let snapshot = engine
        .policy_dns_eligibility_snapshot()
        .expect("the policy DNS snapshot");
    let mut selectors = Vec::new();
    for record in &snapshot.endpoints {
        let ep = serde_json::to_value(&record.endpoint).expect("an endpoint record serializes");
        let Some(pattern) = ep.get("host").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let pattern = pattern.trim_end_matches('.').to_ascii_lowercase();
        let Ok(selector) = HostSelector::new(std::slice::from_ref(&pattern), &[]) else {
            return out.into_iter().collect();
        };
        let ports: Vec<u64> = ep
            .get("ports")
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(serde_json::Value::as_u64)
            .filter(|p| (1..=u64::from(u16::MAX)).contains(p))
            .collect();
        selectors.push((selector, ports));
    }
    for alias in HOST_GATEWAY_ALIASES {
        for (selector, ports) in &selectors {
            if selector.matches(alias) {
                for port in ports {
                    out.insert(format!("dns {alias}:{port}"));
                }
            }
        }
    }
    out.into_iter().collect()
}

fn main() {
    let mut vectors = Vec::new();
    for arg in std::env::args().skip(1) {
        let (name, path) = arg.split_once('=').expect("arguments are NAME=PATH");
        let yaml = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"));
        let mut entry = serde_json::json!({ "name": name, "yaml": yaml });
        match openshell_policy::parse_sandbox_policy(&yaml) {
            Err(e) => entry["upstream_error"] = format!("{e:?}").into(),
            Ok(parsed) => {
                entry["upstream_policy_bytes"] = parsed.encoded_len().into();
                match canonical(parsed) {
                    Err(e) => entry["upstream_error"] = e.into(),
                    Ok((policy, json)) => {
                        entry["upstream_json"] = json;
                        if let Some(e) = create_error(&policy) {
                            entry["upstream_create_error"] = e.into();
                        }
                        match OpaEngine::from_proto(&policy) {
                            Err(e) => entry["upstream_runtime_error"] = format!("{e}").into(),
                            Ok(engine) => {
                                entry["upstream_gateway_alias"] =
                                    gateway_alias_reach(&policy, &engine).into();
                            }
                        }
                    }
                }
            }
        }
        vectors.push(entry);
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&vectors).expect("vectors serialize")
    );
}
