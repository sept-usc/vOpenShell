// SPDX-License-Identifier: Apache-2.0

use super::*;
use serde_json::json;

const VECTORS: &str = include_str!("../../../tests/fixtures/policy-vectors.json");
const MIDDLEWARE_YAML: &str = include_str!("../../../tests/fixtures/policy/middleware.yaml");
/// What the refusal of `network_middlewares` says.
const NO_MIDDLEWARES: &str = "vOpenShell runs no network middleware";

fn vectors() -> Vec<Value> {
    let file: Value = serde_json::from_str(VECTORS).unwrap();
    assert_eq!(
        file["openshell_commit"], "8719fc9f37a93dd96435cf6753ae53c8ee8809e6",
        "regenerate the vectors with scripts/gen-policy-vectors.sh after a commit bump"
    );
    file["vectors"].as_array().unwrap().clone()
}

fn vector(suffix: &str) -> Option<Value> {
    vectors()
        .into_iter()
        .find(|v| v["name"].as_str().unwrap().ends_with(suffix))
}

/// The private-agent example's policy (named `examples/*private-agent*` in
/// the vectors).
fn example_yaml() -> String {
    vector("private-agent/policy.yaml").expect("the private-agent example vector")["yaml"]
        .as_str()
        .unwrap()
        .to_string()
}

fn provider(name: &str, t: &str) -> ProviderRef {
    ProviderRef {
        name: name.into(),
        provider_type: t.into(),
    }
}

/// Whether the policy YAML has `network_middlewares` entries (which every
/// check refuses first).
fn has_middlewares(yaml: &str) -> bool {
    !openshell_policy_schema::parse_policy(yaml)
        .unwrap()
        .network_middlewares
        .is_empty()
}

/// `yaml` without its top-level `network_middlewares` section.
fn without_middlewares(yaml: &str) -> String {
    let mut out = String::new();
    let mut skipping = false;
    for line in yaml.lines() {
        if !line.is_empty() && !line.starts_with([' ', '#']) {
            skipping = line.starts_with("network_middlewares:");
        }
        if !skipping {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// The model of upstream's conversion equals upstream's own output for
/// every vector upstream converts and this crate supports; the examples and
/// synthetic cases are all supported, except that a policy with
/// `network_middlewares` (which upstream converts) is refused for them.
#[test]
fn model_matches_upstream_vectors() {
    let (mut compared, mut middlewares) = (0, 0);
    for v in vectors() {
        let name = v["name"].as_str().unwrap();
        let yaml = v["yaml"].as_str().unwrap();
        let Some(expected) = v.get("upstream_json") else {
            continue;
        };
        match model_conversion(yaml) {
            Ok(ours) => {
                let mut d = diag::Violations::new();
                diff("", expected, &ours, &mut d);
                assert_eq!(d.len(), 0, "{name}: model differs from upstream: {d:?}");
                assert_eq!(&ours, expected, "{name}");
                compared += 1;
            }
            Err(e) if has_middlewares(yaml) => {
                assert!(e.contains(NO_MIDDLEWARES), "{name}: unexpected error {e}");
                assert!(
                    expected.get("network_middlewares").is_some(),
                    "{name}: upstream renders no network_middlewares"
                );
                middlewares += 1;
            }
            Err(e) => {
                eprintln!("{name}: refused: {e}");
                assert!(
                    e.contains("cannot compare yet"),
                    "{name}: unexpected error {e}"
                );
                assert!(
                    !name.starts_with("vopenshell:examples/")
                        && !name.contains("minimal-network")
                        && !name.contains("rules-and-ports")
                        && !name.contains("empty-sections")
                        && !name.contains("graphql")
                        && !name.contains("audit-full")
                        && !name.contains("query-matchers")
                        && !name.contains("endpoint-flags")
                        && !name.contains("graphql-persisted"),
                    "{name} must be supported: {e}"
                );
            }
        }
    }
    eprintln!(
        "{compared} vectors equal upstream's conversion, {middlewares} refused for network_middlewares"
    );
    assert!(compared >= 10, "only {compared} vectors compared");
    // The `middleware` fixture and upstream's content-guard example.
    assert!(
        middlewares >= 2,
        "only {middlewares} vectors with network_middlewares"
    );
}

/// The vectors are current: every example policy (`examples/*/*.yaml`) and
/// synthetic case (`tests/fixtures/policy/*.yaml`) has a vector holding its
/// exact bytes, upstream converted every example, and no vector names a
/// local file that is gone. An added, edited or removed policy fails here
/// until `scripts/gen-policy-vectors.sh` runs again, so the model is never
/// compared with a stale conversion.
#[test]
fn local_vectors_are_current() {
    use std::path::{Path, PathBuf};

    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let yaml_files = |dir: &Path| -> Vec<PathBuf> {
        let mut out: Vec<PathBuf> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.is_file() && p.extension().is_some_and(|x| x == "yaml"))
            .collect();
        out.sort();
        out
    };
    let mut files = Vec::new();
    for dir in std::fs::read_dir(repo.join("examples")).unwrap() {
        let dir = dir.unwrap().path();
        if dir.is_dir() {
            files.extend(yaml_files(&dir));
        }
    }
    let examples = files.len();
    assert!(examples >= 5, "only {examples} example policies found");
    files.extend(yaml_files(&repo.join("tests/fixtures/policy")));
    let vectors = vectors();
    let rerun = "run scripts/gen-policy-vectors.sh";
    for f in &files {
        let rel = f.strip_prefix(&repo).unwrap().to_str().unwrap();
        let name = format!("vopenshell:{rel}");
        let v = vectors
            .iter()
            .find(|v| v["name"] == name.as_str())
            .unwrap_or_else(|| panic!("{name} has no vector; {rerun}"));
        assert_eq!(
            v["yaml"].as_str().unwrap(),
            std::fs::read_to_string(f).unwrap(),
            "{name} changed since the vectors were generated; {rerun}"
        );
        if rel.starts_with("examples/") {
            assert!(
                v.get("upstream_json").is_some(),
                "upstream refuses example {name}: {}",
                v["upstream_error"]
            );
        }
    }
    for v in &vectors {
        let name = v["name"].as_str().unwrap();
        if let Some(rel) = name.strip_prefix("vopenshell:") {
            assert!(
                repo.join(rel).is_file(),
                "{name}: the file is gone; {rerun}"
            );
        }
    }
}

/// Every function that takes a policy YAML refuses `network_middlewares`
/// first (the crate docs, "No network middlewares"), for an external
/// middleware and upstream's built-in `openshell/regex` alike; upstream
/// accepts both policies. Without the section, or with an empty one, the
/// same policies are admitted.
#[test]
fn network_middlewares_are_refused() {
    let fixture = vector("policy/middleware.yaml").expect("the middleware fixture vector");
    for k in [
        "upstream_error",
        "upstream_create_error",
        "upstream_runtime_error",
    ] {
        assert!(
            fixture.get(k).is_none(),
            "upstream refuses it: {}",
            fixture[k]
        );
    }
    assert_eq!(fixture["yaml"], MIDDLEWARE_YAML);
    let regex = "version: 1\nnetwork_middlewares:\n  redactor:\n    middleware: openshell/regex\n    endpoints:\n      include: [api.example.com]\nnetwork_policies:\n  api:\n    endpoints:\n      - host: api.example.com\n        port: 443\n";
    for (yaml, first) in [
        (MIDDLEWARE_YAML, "\"guard-requests\" and 1 more"),
        (regex, "\"redactor\""),
    ] {
        for (f, e) in [
            ("admitted_policy", admitted_policy(yaml).err()),
            ("model_conversion", model_conversion(yaml).err()),
            ("upstream_acceptance", upstream_acceptance(yaml).err()),
            ("composed_acceptance", composed_acceptance(yaml, &[]).err()),
            ("check_landlock", check_landlock(yaml, true, None).err()),
            (
                "include_workdir_effective",
                include_workdir_effective(yaml).err(),
            ),
            ("networked", networked(yaml, false).err()),
        ] {
            let e = e.unwrap_or_else(|| panic!("{f} accepts network_middlewares"));
            assert!(
                e.starts_with(&format!("network_middlewares has the entry {first}: "))
                    && e.contains(NO_MIDDLEWARES)
                    && e.contains("openshell/regex"),
                "{f}: {e}"
            );
        }
        let without = without_middlewares(yaml);
        assert!(!has_middlewares(&without), "{without}");
        admitted_policy(&without).unwrap();
        let empty = without.replace("version: 1\n", "version: 1\nnetwork_middlewares: {}\n");
        assert_ne!(empty, without);
        assert_eq!(
            admitted_policy(&empty).unwrap(),
            admitted_policy(&without).unwrap()
        );
    }
    // A long entry key is quoted within bounds.
    let long = "k".repeat(10_000);
    let e = upstream_acceptance(&format!(
        "version: 1\nnetwork_middlewares:\n  {long}:\n    middleware: x\n"
    ))
    .unwrap_err();
    assert!(e.contains("...(10000 bytes)") && e.len() < 1024, "{e}");
}

#[test]
fn host_rules() {
    for bad in [
        "host.openshell.internal",
        "HOST.OpenShell.Internal",
        "host.openshell.internal.",
        "host.docker.internal",
        "host.containers.internal",
        "localhost",
        "LOCALHOST.",
        "api.localhost",
        "a.b.localhost",
        "*.localhost",
        "*.openshell.internal",
        "host.*.internal",
        "*.*.internal",
        "**.internal",
        "**",
        "*",
        "api.*",
        "h?st.docker.internal",
        "127.0.0.1",
        "127.1.2.3",
        "0.0.0.0",
        "0.1.2.3",
        "169.254.169.254",
        "169.254.213.2",
        "::1",
        "[::1]",
        "::",
        "fe80::1",
        "[fe80::1]",
        "febf::1",
        "::ffff:127.0.0.1",
        "[::ffff:169.254.213.2]",
        "::ffff:0.0.0.0",
        "127.1",
        "2130706433",
        "0x7f000001",
        "0x7f.0.0.1",
        "010.0.0.1",
        "example.123",
        "fe80::1%eth0",
        "1.2.3.4:80",
        "[api.example.com]",
        ".",
        "",
        // Glob syntax upstream reads in at least one of its host matchers:
        // brace alternatives (the review examples), '?', classes, escapes,
        // a '*' inside a label or after the first label.
        "h*.{openshell,docker}.internal",
        "*.{openshell,docker}.internal",
        "{host,x}.openshell.internal",
        "h?st.openshell.internal",
        "H?ST.OPENSHELL.INTERNAL.",
        "*.[o]penshell.internal",
        "ho[s]t.openshell.internal",
        "*.openshell.interna\\l",
        "h\\ost.openshell.internal",
        "ho*t.openshell.internal",
        "api-*.example.com",
        "a*b.example.com",
        "api.*.example.com",
        "host.*.internal",
        "a**.example.com",
        "***.example.com",
        "*.*.example.com",
        // Anything else that is not a plain label.
        "api.example.com/x",
        "api example.com",
        " api.example.com",
        "b\u{e4}r.example.com",
        "api.example.com..",
        "host.openshell.internal..",
        "api..example.com",
        ".example.com",
        "*.",
        "**.",
        // Wildcards that match an alias or localhost, in any case.
        "*.OpenShell.Internal",
        "**.openshell.internal",
        "**.INTERNAL.",
        "**.localhost",
    ] {
        assert!(check_host(bad).is_err(), "{bad:?} accepted");
    }
    let e = check_host("h*.{openshell,docker}.internal").unwrap_err();
    assert!(e.contains("syntax that is not supported"), "{e}");
    let e = check_host("*").unwrap_err();
    assert!(e.contains("only a wildcard"), "{e}");
    for ok in [
        "api.github.com",
        "API.GitHub.com.",
        "*.example.com",
        "**.example.com",
        "foo.internal",
        "*.internal",
        "host.openshell.internal.example.com",
        "localhost.example.com",
        "10.213.0.2",
        "8.8.8.8",
        "2001:db8::1",
        "[2001:db8::1]",
        "fec0::1",
        "::ffff:8.8.8.8",
        "*.svc.internal",
        "**.example.com.",
        "*.openshell.internal.example.com",
        "openshell.internal",
        "api_v2.example.com",
        "xn--bcher-kva.example",
        "API-1.Example.COM",
    ] {
        check_host(ok).unwrap_or_else(|e| panic!("{ok:?} refused: {e}"));
    }
}

#[test]
fn allowed_ips_rules() {
    for bad in [
        "127.0.0.1",
        "127.0.0.0/8",
        "126.0.0.0/7",
        "0.0.0.0/0",
        "0.0.0.0",
        "0.1.0.0/16",
        "128.0.0.0/1",
        "128.0.0.0/2",
        "169.254.0.0/16",
        "169.254.213.0/29",
        "169.254.213.8/32",
        "169.0.0.0/8",
        "::1",
        "::1/128",
        "::",
        "::/0",
        "fe80::/10",
        "fe80::1/64",
        "fe00::/7",
        "::ffff:127.0.0.1",
        "::ffff:0:0/96",
        "::ffff:169.254.0.0/120",
        "::7f00:1/128",
        "::a9fe:a9fe",
        "::/96",
        "10.0.0.0/33",
        "::/129",
        "10.0.0.0/",
        "10.0.0.0/+8",
        "10.0.0.0/08x",
        "10.0.0.0/8/8",
        "not-an-ip",
        "010.0.0.0/8",
        "",
    ] {
        assert!(check_allowed_ip(bad).is_err(), "{bad:?} accepted");
    }
    for ok in [
        "10.0.0.0/8",
        "10.213.0.0/16",
        "192.168.1.5",
        "192.0.0.0/2",
        "170.0.0.0/8",
        "2001:db8::/32",
        "::ffff:10.0.0.0/104",
        "10.0.0.1/8",
    ] {
        check_allowed_ip(ok).unwrap_or_else(|e| panic!("{ok:?} refused: {e}"));
    }
}

#[test]
fn policy_hosts_and_allowed_ips_are_checked() {
    let policy = |endpoint: &str| {
        format!(
            "version: 1\nnetwork_policies:\n  r:\n    endpoints:\n      - {endpoint}\n    binaries:\n      - path: /usr/bin/curl\n"
        )
    };
    admitted_policy(&policy("host: api.example.com\n        port: 443")).unwrap();
    for (endpoint, want) in [
        (
            "host: host.openshell.internal\n        port: 17670",
            "network_policies.r.endpoints[0].host",
        ),
        ("host: 127.0.0.1\n        port: 17670", "loopback"),
        (
            "host: api.example.com\n        port: 443\n        allowed_ips: [10.0.0.0/8, 169.254.0.0/16]",
            "network_policies.r.endpoints[0].allowed_ips",
        ),
        (
            "host: api.example.com\n        port: 443\n        allowed_ips: [0.0.0.0/0]",
            "overlaps",
        ),
        (
            "port: 50051\n        allowed_ips: [0.0.0.0/0]",
            "has no host",
        ),
    ] {
        let e = admitted_policy(&policy(endpoint)).unwrap_err();
        assert!(e.contains(want), "want {want:?} in {e}");
    }
    // Upstream's content-guard example, which upstream accepts, attaches a
    // middleware and reaches its demo service through the gateway alias:
    // the deploy checks refuse it for the first, and without its
    // network_middlewares for the second.
    let v = vector("supervisor-middleware-content-guard/policy.yaml").unwrap();
    let yaml = v["yaml"].as_str().unwrap();
    assert!(
        v["upstream_gateway_alias"]
            .as_array()
            .is_some_and(|a| !a.is_empty())
    );
    let e = admitted_policy(yaml).unwrap_err();
    assert!(e.contains(NO_MIDDLEWARES), "{e}");
    let rules = without_middlewares(yaml);
    upstream_acceptance(&rules).unwrap();
    let e = admitted_policy(&rules).unwrap_err();
    assert!(
        e.contains("network_policies.guard-responses.endpoints[0].host")
            && e.contains("host.openshell.internal"),
        "{e}"
    );
}

/// The review examples: upstream accepts each policy (so only the deploy
/// checks stand between it and the gateway), and the deploy checks refuse
/// it. Brace alternatives and hostless endpoints reach the gateway alias in
/// upstream's own policy engine (the `cvm-alias-*` vectors).
#[test]
fn gateway_alias_bypasses_are_refused() {
    let policy = |endpoint: &str| {
        format!(
            "version: 1\nnetwork_policies:\n  r:\n    endpoints:\n      - {endpoint}\n    binaries:\n      - path: /usr/bin/curl\n"
        )
    };
    for (endpoint, want) in [
        (
            "{host: \"h*.{openshell,docker}.internal\", port: 17670, tls: skip}",
            "syntax that is not supported",
        ),
        (
            "{host: \"*.{openshell,docker}.internal\", port: 17670}",
            "syntax that is not supported",
        ),
        (
            "{port: 17670, tls: skip, allowed_ips: [\"10.0.0.0/8\"]}",
            "has no host",
        ),
        ("{allowed_ips: [\"8.8.8.8\"], port: 17670}", "has no host"),
        (
            "{host: \"\", allowed_ips: [\"8.8.8.8\"], port: 17670, protocol: rest, access: full}",
            "has no host",
        ),
        (
            "{host: host.openshell.internal, port: 17670, allowed_ips: [\"10.0.0.0/8\"]}",
            "reaches the CVM itself",
        ),
        (
            "{host: \"h?st.openshell.internal\", port: 17670}",
            "syntax that is not supported",
        ),
        (
            "{host: '*.openshell.interna\\l', port: 17670}",
            "syntax that is not supported",
        ),
        (
            "{host: HOST.OpenShell.Internal., port: 17670}",
            "reaches the CVM itself",
        ),
    ] {
        let yaml = policy(endpoint);
        upstream_acceptance(&yaml).unwrap_or_else(|e| panic!("{endpoint}: upstream refuses: {e}"));
        let e = admitted_policy(&yaml).unwrap_err();
        assert!(e.contains(want), "{endpoint}: want {want:?} in {e}");
        assert!(e.contains("network_policies.r.endpoints[0]"), "{e}");
    }
    // The accepted control: a named host with the same CIDR and port.
    admitted_policy(&policy(
        "{host: api.example.com, port: 17670, allowed_ips: [\"10.0.0.0/8\"]}",
    ))
    .unwrap();
}

/// Upstream accepts `tls: skip` on an endpoint that also asks for request
/// checks, and relays every CONNECT tunnel to it as raw bytes
/// (`checks::check_tls_skip`), so the deploy checks refuse each such field:
/// a protocol other than `tcp`, `access`, `rules`, `deny_rules` and
/// `enforcement`. The same endpoint without `tls: skip` is accepted, and so
/// is `tls: skip` alone or with `protocol: tcp`.
#[test]
fn tls_skip_with_request_checks_is_refused() {
    let policy = |fields: &str| {
        format!(
            "version: 1\nnetwork_policies:\n  r:\n    endpoints:\n      - {{host: api.example.com, port: 443, tls: skip{fields}}}\n    binaries:\n      - path: /usr/bin/curl\n"
        )
    };
    for (fields, want) in [
        (
            ", protocol: rest, enforcement: enforce, access: read-only",
            "protocol \"rest\", access, enforcement:",
        ),
        (
            ", protocol: REST, access: full",
            "protocol \"REST\", access:",
        ),
        (
            ", protocol: websocket, rules: [{allow: {method: GET, path: /ws}}]",
            "protocol \"websocket\", rules:",
        ),
        (
            ", protocol: graphql, rules: [{allow: {operation_type: query, fields: [viewer]}}]",
            "protocol \"graphql\", rules:",
        ),
        (
            ", protocol: rest, access: read-write, deny_rules: [{method: DELETE, path: \"/**\"}]",
            "protocol \"rest\", access, deny_rules:",
        ),
        (", enforcement: enforce", "together with enforcement:"),
        (", access: read-only", "together with access:"),
    ] {
        let yaml = policy(fields);
        upstream_acceptance(&yaml).unwrap_or_else(|e| panic!("{fields}: upstream refuses: {e}"));
        let e = admitted_policy(&yaml).unwrap_err();
        assert!(
            e.starts_with("network_policies.r.endpoints[0] sets tls: skip together with "),
            "{fields}: {e}"
        );
        assert!(e.contains(want), "{fields}: want {want:?} in {e}");
        assert!(e.contains("would not apply to HTTPS traffic"), "{e}");
        admitted_policy(&yaml.replace(", tls: skip", ""))
            .unwrap_or_else(|e| panic!("{fields} without tls: skip: {e}"));
    }
    // tls: skip alone or with protocol: tcp passes this check, and is then
    // refused by receiver binding (checks::check_receiver_binding).
    for fields in [
        "",
        ", protocol: tcp",
        ", protocol: Tcp",
        ", allowed_ips: [\"10.0.0.0/8\"]",
    ] {
        let e = admitted_policy(&policy(fields)).unwrap_err();
        assert!(e.contains("(receiver binding)"), "{fields}: {e}");
    }
    // On a rendered policy, a request field of another type counts as set,
    // and a protocol that is not a string is refused.
    let rendered = |ep: Value| json!({"network_policies": {"r": {"endpoints": [ep]}}});
    let e = check_policy(&rendered(
        json!({"host": "api.example.com", "port": 443, "tls": "skip", "rules": {}}),
    ))
    .unwrap_err();
    assert!(e.contains("sets tls: skip together with rules"), "{e}");
    let e = check_policy(&rendered(
        json!({"host": "api.example.com", "port": 443, "tls": "skip", "protocol": 1}),
    ))
    .unwrap_err();
    assert!(e.contains("protocol is not a string"), "{e}");
    // Empty request fields do not count; receiver binding refuses it.
    let e = check_policy(&rendered(
        json!({"host": "api.example.com", "port": 443, "tls": "skip", "rules": [], "access": ""}),
    ))
    .unwrap_err();
    assert!(e.contains("(receiver binding)"), "{e}");
}

/// Upstream's own code accepts the `tls-skip-request-checks` fixture, whose
/// `tls: skip` endpoints each set request checks; the deploy checks refuse
/// every one of its endpoints, and accept each without `tls: skip`.
#[test]
fn tls_skip_request_checks_vector() {
    let v = vector("policy/tls-skip-request-checks.yaml")
        .expect("the tls-skip-request-checks vector; run scripts/gen-policy-vectors.sh");
    for k in [
        "upstream_error",
        "upstream_create_error",
        "upstream_runtime_error",
    ] {
        assert!(v.get(k).is_none(), "upstream refuses it: {}", v[k]);
    }
    let yaml = v["yaml"].as_str().unwrap();
    upstream_acceptance(yaml).unwrap();
    let e = admitted_policy(yaml).unwrap_err();
    assert!(e.contains("sets tls: skip together with"), "{e}");
    let rendered = model_conversion(yaml).unwrap();
    let endpoints = rendered["network_policies"]["skipped"]["endpoints"]
        .as_array()
        .unwrap();
    assert!(endpoints.len() >= 5, "{endpoints:?}");
    for ep in endpoints {
        let only = |ep: &Value| json!({"network_policies": {"skipped": {"endpoints": [ep]}}});
        let e = check_policy(&only(ep)).unwrap_err();
        assert!(e.contains("sets tls: skip together with"), "{ep}: {e}");
        let mut inspected = ep.clone();
        inspected.as_object_mut().unwrap().remove("tls");
        check_policy(&only(&inspected)).unwrap_or_else(|e| panic!("{ep}: {e}"));
    }
}

/// Upstream's own supervisor decides which gateway aliases each vector's
/// rules admit (`upstream_gateway_alias`: its policy engine and its policy
/// DNS). Every vector it lets reach an alias is refused by the endpoint
/// checks, so every policy they accept reaches none; each `cvm-alias-*`
/// fixture is such a bypass, and `cvm-hosts-allowed` is accepted.
#[test]
fn gateway_alias_reach_matches_vectors() {
    let (mut reaching, mut clean) = (0, 0);
    for v in vectors() {
        let name = v["name"].as_str().unwrap();
        let yaml = v["yaml"].as_str().unwrap();
        let Some(reach) = v.get("upstream_gateway_alias") else {
            assert!(
                !name.contains("/cvm-"),
                "{name}: upstream did not load the policy"
            );
            continue;
        };
        let reach = reach.as_array().unwrap();
        // A policy with network_middlewares is refused for them first; its
        // rules are checked without them.
        let rules = if has_middlewares(yaml) {
            without_middlewares(yaml)
        } else {
            yaml.to_string()
        };
        let ours = model_conversion(&rules).map(|r| check_policy(&r));
        if reach.is_empty() {
            clean += 1;
        } else {
            reaching += 1;
            match ours {
                Ok(Ok(())) => {
                    panic!("{name}: upstream admits {reach:?}, the endpoint checks accept it")
                }
                Ok(Err(e)) => eprintln!("{name}: {reach:?} refused: {e}"),
                Err(e) => eprintln!("{name}: {reach:?} not converted: {e}"),
            }
        }
        if name.contains("/cvm-alias-") {
            assert!(
                !reach.is_empty(),
                "{name}: upstream admits no gateway alias, so the fixture shows no bypass"
            );
            assert!(
                matches!(model_conversion(yaml).map(|r| check_policy(&r)), Ok(Err(_))),
                "{name}: not refused by the endpoint checks"
            );
        }
        if name.ends_with("/cvm-hosts-allowed.yaml") {
            assert!(reach.is_empty(), "{name}: {reach:?}");
            admitted_policy(yaml).unwrap();
        }
    }
    eprintln!("{reaching} vectors reach a gateway alias, {clean} reach none");
    assert!(
        reaching >= 14,
        "only {reaching} vectors reach a gateway alias"
    );
    assert!(
        clean >= 20,
        "only {clean} vectors were probed without a reach"
    );
}

#[test]
fn rendered_size_is_bounded() {
    // YAML aliases expand: the rendered policy outgrows the READBACK
    // reservation and is refused before ADMIT (or the parser refuses
    // aliases outright).
    let mut yaml = String::from(
        "version: 1\nnetwork_policies:\n  a: &r\n    endpoints:\n      - host: api.example.com\n        port: 443\n        protocol: rest\n        access: read-only\n    binaries:\n      - path: /usr/bin/curl\n",
    );
    for i in 0..40 {
        yaml.push_str(&format!("  b{i}: *r\n"));
    }
    let e = admitted_policy(&yaml).unwrap_err();
    assert!(
        e.contains("more than 2 times") || e.contains("does not parse"),
        "{e}"
    );
    // The example stays well within the bound.
    let example = example_yaml();
    let rendered = admitted_policy(&example).unwrap();
    assert!(canonical_bytes(&rendered).unwrap().len() <= example.len());
}

#[test]
fn mcp_is_refused() {
    let v = vector("policy/mcp.yaml").unwrap();
    let e = admitted_policy(v["yaml"].as_str().unwrap()).unwrap_err();
    assert!(e.contains("MCP endpoints"), "{e}");
}

/// The effective policy read back on GCE N2D SEV-SNP for the private-agent
/// example (no provider): the admitted policy plus /var/log.
fn example_effective() -> Value {
    let mut v = admitted_policy(&example_yaml()).unwrap();
    v["filesystem_policy"]["read_only"]
        .as_array_mut()
        .unwrap()
        .push("/var/log".into());
    v
}

#[test]
fn real_readback_without_provider() {
    let admitted = admitted_policy(&example_yaml()).unwrap();
    let eff = effective_policy(&example_effective()).unwrap();
    let add = compare(&admitted, &eff, &[]).unwrap();
    assert_eq!(add.read_only, vec!["/var/log"]);
    assert!(add.read_write.is_empty() && add.provider_rules.is_empty());
    assert!(add.summary().contains("read-only /var/log"));
}

#[test]
fn real_readback_with_provider() {
    // The local run's effective policy with the `github` profile attached
    // as provider `gh`.
    let admitted = admitted_policy(&example_yaml()).unwrap();
    let mut eff = example_effective();
    eff["network_policies"]["_provider_gh"] = json!({
        "binaries": [{"path": "/usr/bin/gh"}, {"path": "/usr/bin/git"}],
        "endpoints": [
            {"access": "read-only", "enforcement": "enforce", "host": "api.github.com", "port": 443, "protocol": "rest"},
            {"enforcement": "enforce", "host": "github.com", "port": 443, "protocol": "rest",
             "rules": [{"allow": {"method": "GET", "path": "**"}}]}
        ],
        "name": "_provider_gh"
    });
    let eff = effective_policy(&eff).unwrap();
    let add = compare(&admitted, &eff, &[provider("gh", "github")]).unwrap();
    assert_eq!(add.provider_rules.len(), 1);
    let r = &add.provider_rules[0];
    assert_eq!(r.key, "_provider_gh");
    assert_eq!(r.rule["endpoints"][1]["host"], "github.com");
    assert!(
        add.summary()
            .contains("provider rule _provider_gh (provider gh, type github;")
    );
    // The same rule without the provider attached to this sandbox.
    let e = compare(&admitted, &eff, &[]).unwrap_err();
    assert!(e.contains("_provider_gh is not the rule key"), "{e}");
    // Another provider's name does not match.
    assert!(compare(&admitted, &eff, &[provider("gitlab", "gitlab")]).is_err());
}

#[test]
fn differences_fail() {
    let admitted = admitted_policy(&example_yaml()).unwrap();
    let check = |edit: &dyn Fn(&mut Value), want: &str| {
        let mut eff = example_effective();
        edit(&mut eff);
        let e = compare(&admitted, &eff, &[]).unwrap_err();
        assert!(e.contains(want), "want {want:?} in {e}");
    };
    check(
        &|v| v["network_policies"]["github_api"]["endpoints"][0]["host"] = "evil.example".into(),
        "network_policies.github_api.endpoints[0].host",
    );
    check(
        &|v| {
            v["network_policies"]["extra"] =
                json!({"name": "extra", "endpoints": [{"host": "example.com", "port": 443}]})
        },
        "network_policies.extra is added",
    );
    check(
        &|v| {
            v["network_policies"]["github_api"]["endpoints"][0]["access"] = "full".into();
        },
        "access",
    );
    check(
        &|v| {
            v["filesystem_policy"]["read_write"]
                .as_array_mut()
                .unwrap()
                .push("/".into())
        },
        "adds /, which is not a supervisor baseline path",
    );
    check(
        &|v| {
            v["filesystem_policy"]["read_only"]
                .as_array_mut()
                .unwrap()
                .remove(0);
        },
        "does not start with the admitted paths",
    );
    check(
        &|v| v["landlock"]["compatibility"] = "best_effort".into(),
        "landlock.compatibility",
    );
    check(
        &|v| v["process"]["run_as_user"] = "0".into(),
        "process.run_as_user",
    );
    check(
        &|v| v["filesystem_policy"]["include_workdir"] = false.into(),
        "include_workdir",
    );
    check(
        &|v| v["network_policies"]["github_api"]["binaries"] = json!([{"path": "/usr/bin/curl"}]),
        "binaries",
    );
    // A baseline path the admitted policy already lists cannot be "added"
    // again.
    check(
        &|v| {
            v["filesystem_policy"]["read_only"]
                .as_array_mut()
                .unwrap()
                .push("/usr".into())
        },
        "adds /usr",
    );
    // A middleware section that appears in the effective policy only.
    check(
        &|v| v["network_middlewares"] = json!({"m": {"name": "m", "middleware": "openshell/regex", "endpoints": {"include": ["*"]}}}),
        "network_middlewares is added",
    );
}

#[test]
fn created_filesystem_section() {
    let admitted = admitted_policy(
        "version: 1\nnetwork_policies:\n  a:\n    endpoints:\n      - host: example.com\n        port: 443\n",
    )
    .unwrap();
    let mut eff = admitted.clone();
    eff["filesystem_policy"] =
        json!({"include_workdir": true, "read_only": ["/usr", "/etc"], "read_write": ["/tmp"]});
    let add = compare(&admitted, &eff, &[]).unwrap();
    assert!(add.created_filesystem);
    assert_eq!(add.read_only, vec!["/usr", "/etc"]);
    assert_eq!(add.read_write, vec!["/tmp"]);
    eff["filesystem_policy"]["include_workdir"] = false.into();
    assert!(compare(&admitted, &eff, &[]).is_err());
    // Without network rules the supervisor adds nothing.
    let fs_only = admitted_policy("version: 1\nfilesystem_policy:\n  read_only: [/usr]\n").unwrap();
    let mut eff = fs_only.clone();
    eff["filesystem_policy"]["read_only"]
        .as_array_mut()
        .unwrap()
        .push("/var/log".into());
    assert!(compare(&fs_only, &eff, &[]).is_err());
}

/// Each attached provider owns exactly one key, with no collision suffix;
/// a second rule for the same provider or a suffixed key fails.
#[test]
fn provider_keys_are_exact() {
    assert_eq!(provider_rule_key("Work GitHub!"), "_provider_work_github");
    let admitted = admitted_policy(&example_yaml()).unwrap();
    let rule = json!({"name": "x", "endpoints": [{"host": "api.github.com", "port": 443}]});
    let with = |keys: &[&str]| {
        let mut eff = example_effective();
        for k in keys {
            eff["network_policies"][*k] = rule.clone();
        }
        eff
    };
    let gh = [provider("gh", "github")];
    assert!(compare(&admitted, &with(&["_provider_gh"]), &gh).is_ok());
    for keys in [
        &["_provider_gh", "_provider_gh_2"][..],
        &["_provider_gh_2"][..],
        &["_provider_gh_999"][..],
        &["_provider_ghx"][..],
    ] {
        let e = compare(&admitted, &with(keys), &gh).unwrap_err();
        assert!(
            e.contains("is not the rule key of any provider"),
            "{keys:?}: {e}"
        );
    }
    // Two providers, each with its own rule, attributed by key.
    let two = [provider("gh", "github"), provider("gh-2", "gitlab")];
    let add = compare(&admitted, &with(&["_provider_gh", "_provider_gh_2"]), &two).unwrap();
    let by_key: Vec<(&str, &str)> = add
        .provider_rules
        .iter()
        .map(|r| (r.key.as_str(), r.provider_type.as_str()))
        .collect();
    assert_eq!(
        by_key,
        vec![("_provider_gh", "github"), ("_provider_gh_2", "gitlab")]
    );
    // A provider whose profile adds no rule is fine.
    assert!(compare(&admitted, &with(&["_provider_gh"]), &two).is_ok());
}

/// The claim detail shows each provider rule in full: two rules for the
/// same host with different access are distinguishable.
#[test]
fn provider_rules_are_shown_in_full() {
    let admitted = admitted_policy(&example_yaml()).unwrap();
    let mut eff = example_effective();
    eff["network_policies"]["_provider_gh"] = json!({
        "name": "_provider_gh",
        "endpoints": [{"host": "api.github.com", "port": 443, "protocol": "rest", "access": "full", "tls": "skip"}]
    });
    let add = compare(&admitted, &eff, &[provider("gh", "github")]).unwrap();
    let s = add.summary();
    assert!(
        s.contains(r#""access":"full""#) && s.contains(r#""tls":"skip""#),
        "{s}"
    );
    assert!(s.contains("not checked"), "{s}");
}

#[test]
fn empty_query_alternatives_render_as_the_empty_glob() {
    let yaml = "version: 1\nnetwork_policies:\n  a:\n    endpoints:\n      - host: example.com\n        port: 443\n        protocol: rest\n        rules:\n          - allow:\n              method: GET\n              path: /x\n              query:\n                q: {any: []}\n                r: {}\n                s: {any: [\"a*\"]}\n";
    let v = model_conversion(yaml).unwrap();
    let q = &v["network_policies"]["a"]["endpoints"][0]["rules"][0]["allow"]["query"];
    assert_eq!(q, &json!({"q": "", "r": "", "s": {"any": ["a*"]}}));
    // The supervisor refuses a matcher without a glob or alternatives when
    // it loads the policy, so the sandbox would never start.
    let e = admitted_policy(yaml).unwrap_err();
    assert!(e.contains("query.q: unknown matcher keys"), "{e}");
    let ok = yaml.replace("q: {any: []}\n", "").replace("r: {}\n", "");
    admitted_policy(&ok).unwrap();
}

#[test]
fn effective_shape_is_checked() {
    let mut eff = example_effective();
    eff["network_policies"]["github_api"]["surprise"] = true.into();
    let e = effective_policy(&eff).unwrap_err();
    assert!(e.contains("not an OpenShell policy"), "{e}");
}

#[test]
fn reserved_prefix_is_refused() {
    let e = admitted_policy(
        "version: 1\nnetwork_policies:\n  _provider_x:\n    endpoints:\n      - host: example.com\n        port: 443\n",
    )
    .unwrap_err();
    assert!(e.contains("reserved rule prefix"), "{e}");
}

/// Upstream's own verdict on every vector is this crate's: a policy upstream
/// refuses (in the conversion, at `sandbox create`, or when the supervisor
/// loads it) is refused by [`upstream_acceptance`], and a policy upstream
/// accepts is accepted unless it uses a feature this crate does not model.
/// The protobuf size the gateway bounds is upstream's to the byte.
#[test]
fn upstream_verdicts_match_vectors() {
    let (mut refused, mut accepted, mut sized) = (0, 0, 0);
    for v in vectors() {
        let name = v["name"].as_str().unwrap();
        let yaml = v["yaml"].as_str().unwrap();
        let upstream = [
            "upstream_error",
            "upstream_create_error",
            "upstream_runtime_error",
        ]
        .iter()
        .find_map(|k| v.get(*k).map(|e| format!("{k}: {e}")));
        let ours = upstream_acceptance(yaml);
        match (&upstream, &ours) {
            (Some(_), Err(e)) => {
                eprintln!("{name}: refused: {e}");
                refused += 1;
            }
            (Some(u), Ok(())) => {
                panic!("{name}: upstream refuses ({u}), upstream_acceptance accepts")
            }
            (None, Ok(())) => accepted += 1,
            (None, Err(e)) => assert!(
                e.contains("does not model")
                    || (has_middlewares(yaml) && e.contains(NO_MIDDLEWARES)),
                "{name}: upstream accepts, upstream_acceptance refuses: {e}"
            ),
        }
        if let Some(bytes) = v.get("upstream_policy_bytes") {
            let doc = openshell_policy_schema::parse_policy(yaml).unwrap();
            if doc.network_middlewares.is_empty()
                && let Ok(ours) = upstream::policy_encoded_len(&doc)
            {
                assert_eq!(Some(ours as u64), bytes.as_u64(), "{name}: protobuf size");
                sized += 1;
            }
        }
    }
    eprintln!("{refused} refused and {accepted} accepted like upstream, {sized} sizes equal");
    assert!(refused >= 15, "only {refused} vectors refused by upstream");
    assert!(
        accepted >= 20,
        "only {accepted} vectors accepted by upstream"
    );
    assert!(sized >= 40, "only {sized} sizes compared");
}

/// `upstream_acceptance` on a one-endpoint policy (the endpoint lines
/// indented by 8 spaces).
fn endpoint_policy(endpoint: &str) -> String {
    format!("version: 1\nnetwork_policies:\n  r:\n    endpoints:\n      - {endpoint}\n")
}

/// Every policy-only refusal of upstream's `sandbox create` and of the
/// supervisor's policy load is made before ADMIT, each with an accepted
/// control.
#[test]
fn upstream_create_rules_are_refused_before_admit() {
    let refused = |yaml: &str, want: &str| {
        let e = upstream_acceptance(yaml).unwrap_err();
        assert!(e.contains(want), "want {want:?} in {e}\n{yaml}");
        // admitted_policy runs the same checks.
        assert!(admitted_policy(yaml).is_err(), "{yaml}");
    };
    let accepted = |yaml: &str| {
        upstream_acceptance(yaml).unwrap_or_else(|e| panic!("{e}\n{yaml}"));
    };

    // Process identity.
    for (user, ok) in [
        ("sandbox", true),
        ("\"1500\"", true),
        ("\"0\"", false),
        ("root", false),
        ("\"4294967295\"", false),
    ] {
        let yaml = format!("version: 1\nprocess:\n  run_as_user: {user}\n  run_as_group: {user}\n");
        if ok {
            accepted(&yaml);
        } else {
            refused(&yaml, "run_as_user must be 'sandbox' or a numeric UID/GID");
        }
    }
    // Filesystem paths.
    accepted("version: 1\nfilesystem_policy:\n  read_only: [/usr]\n  read_write: [/tmp]\n");
    for (fs, want) in [
        ("read_only: [usr]", "path must be absolute"),
        ("read_only: [/usr/../etc]", "'..' traversal"),
        ("read_write: [/]", "overly broad"),
        ("read_write: [//]", "overly broad"),
    ] {
        refused(&format!("version: 1\nfilesystem_policy:\n  {fs}\n"), want);
    }
    let long = format!(
        "version: 1\nfilesystem_policy:\n  read_only: [/{}]\n",
        "a".repeat(4096)
    );
    refused(&long, "maximum length");
    let many: Vec<String> = (0..257).map(|i| format!("/p{i}")).collect();
    refused(
        &format!(
            "version: 1\nfilesystem_policy:\n  read_only: [{}]\n",
            many.join(", ")
        ),
        "too many filesystem paths",
    );

    // Endpoint modes (the CLI's conversion).
    accepted(&endpoint_policy(
        "host: api.example.com\n        port: 443\n        tls: skip",
    ));
    for (field, want) in [
        ("tls: terminate", "unknown tls value 'terminate'"),
        ("tls: passthrough", "unknown tls value"),
        ("enforcement: block", "unknown enforcement value"),
        ("access: admin", "unknown access value"),
    ] {
        refused(
            &endpoint_policy(&format!(
                "host: api.example.com\n        port: 443\n        {field}"
            )),
            want,
        );
    }

    // Hosts and ports.
    accepted(&endpoint_policy(
        "host: \"*.example.com\"\n        port: 443",
    ));
    for (endpoint, want) in [
        ("host: api.example.com", "must declare at least one port"),
        ("port: 443", "endpoint host must not be empty"),
        ("host: \"*.com\"\n        port: 443", "TLD wildcard"),
        ("host: \"**.com\"\n        port: 443", "TLD wildcard"),
        ("host: \"*\"\n        port: 443", "invalid host wildcard"),
        (
            "host: \"api.*x.com\"\n        port: 443",
            "invalid host wildcard",
        ),
        (
            "host: \"a**.example.com\"\n        port: 443",
            "invalid host wildcard",
        ),
        (
            "host: \"api.**.com\"\n        port: 443",
            "invalid host wildcard",
        ),
        // Accepted by the gateway, refused by the supervisor's load.
        ("host: \"api.*\"\n        port: 443", "TLD wildcard 'api.*'"),
        (
            "host: \"a*b.com\"\n        port: 443",
            "TLD wildcard 'a*b.com'",
        ),
    ] {
        refused(&endpoint_policy(endpoint), want);
    }

    // Explicit TCP endpoints.
    accepted(&endpoint_policy(
        "host: redis.example.com\n        port: 6379\n        protocol: tcp",
    ));
    for (endpoint, want) in [
        (
            "host: 10.0.0.5\n        port: 6379\n        protocol: tcp",
            "not an IP literal",
        ),
        (
            "allowed_ips: [10.0.0.0/8]\n        port: 6379\n        protocol: tcp",
            "requires a DNS hostname",
        ),
        (
            "host: \"re?is.example.com\"\n        port: 6379\n        protocol: tcp",
            "invalid DNS host selector",
        ),
        (
            "host: \"-redis.example.com\"\n        port: 6379\n        protocol: tcp",
            "invalid DNS host selector",
        ),
        (
            "host: redis.example.com\n        port: 6379\n        protocol: tcp\n        access: full",
            "protocol tcp does not support access",
        ),
        (
            "host: redis.example.com\n        port: 6379\n        protocol: tcp\n        enforcement: audit",
            "L7-only fields: enforcement",
        ),
        // Only the supervisor refuses signing fields on a TCP endpoint.
        (
            "host: redis.example.com\n        port: 6379\n        protocol: tcp\n        signing_service: s3",
            "L7-only fields: signing_service",
        ),
    ] {
        refused(&endpoint_policy(endpoint), want);
    }

    // L7 rules.
    accepted(&endpoint_policy(
        "host: api.example.com\n        port: 443\n        protocol: rest\n        rules:\n          - allow: {method: GET, path: /x, query: {q: \"a*\"}}",
    ));
    for (endpoint, want) in [
        ("protocol: ftp", "unknown protocol 'ftp'"),
        ("protocol: rest", "requires rules or access"),
        (
            "protocol: rest\n        access: full\n        rules:\n          - allow: {method: GET}",
            "mutually exclusive",
        ),
        (
            "protocol: rest\n        rules:\n          - allow: {query: {q: x}}",
            "would deny all traffic",
        ),
        (
            "deny_rules:\n          - {method: GET}",
            "deny_rules require protocol",
        ),
        (
            "protocol: rest\n        deny_rules:\n          - {method: GET}",
            "deny_rules require rules or access",
        ),
        (
            "protocol: json-rpc\n        access: full",
            "does not support access presets",
        ),
        ("protocol: json-rpc", "requires explicit rules"),
        (
            "protocol: sql\n        enforcement: enforce\n        access: full",
            "SQL enforcement",
        ),
        (
            "protocol: SQL\n        enforcement: enforce\n        access: full",
            "SQL enforcement",
        ),
        (
            "protocol: rest\n        access: full\n        path: api",
            "path must start with '/'",
        ),
        (
            "protocol: graphql\n        access: full\n        persisted_queries: always",
            "persisted_queries must be",
        ),
        (
            "protocol: graphql\n        rules:\n          - allow: {operation_name: Q}",
            "operation_type must be query",
        ),
        // Accepted by the gateway, refused by the supervisor's load.
        (
            "protocol: rest\n        rules:\n          - allow: {fields: [a]}",
            "would deny all traffic",
        ),
        (
            "protocol: rest\n        rules:\n          - allow: {method: GET, query: {q: \"\"}}",
            "unknown matcher keys",
        ),
        (
            "protocol: rest\n        access: full\n        deny_rules:\n          - {method: GET, query: {q: {any: []}}}",
            "unknown matcher keys",
        ),
        (
            "protocol: graphql\n        rules:\n          - allow: {operation_type: query, fields: [\"\"]}",
            "field glob must not be empty",
        ),
        (
            "protocol: graphql\n        access: full\n        persisted_queries: allow_registered\n        graphql_persisted_queries:\n          abc: {operation_type: query}",
            "list must not be empty",
        ),
        (
            "protocol: websocket\n        rules:\n          - allow: {method: GET, operation_type: query}",
            "must not combine method/path/query",
        ),
        (
            "protocol: websocket\n        rules:\n          - allow: {method: WEBSOCKET_TEXT}\n          - allow: {operation_type: query}",
            "instead of WEBSOCKET_TEXT",
        ),
        (
            "protocol: json-rpc\n        rules:\n          - allow: {method: \"tools/*\"}",
            "do not support glob",
        ),
        (
            "protocol: json-rpc\n        rules:\n          - allow: {method: ping, path: /x}",
            "must use method, not path/query",
        ),
    ] {
        refused(
            &endpoint_policy(&format!(
                "host: api.example.com\n        port: 443\n        {endpoint}"
            )),
            want,
        );
    }

    // Endpoint ambiguity: two endpoints that can authorize one request
    // disagree on connection or request-pipeline metadata.
    let two = |a: &str, b: &str| {
        format!(
            "version: 1\nnetwork_policies:\n  one:\n    endpoints:\n      - host: api.example.com\n        port: 443\n{a}  two:\n    endpoints:\n      - host: \"*.example.com\"\n        port: 443\n{b}"
        )
    };
    accepted(&two("", ""));
    accepted(&two("        tls: skip\n", "        tls: skip\n"));
    // Different paths of equal specificity do not overlap.
    accepted(&two(
        "        protocol: rest\n        access: full\n        path: /a/**\n",
        "        protocol: websocket\n        access: full\n        path: /b/**\n",
    ));
    for (a, b, want) in [
        ("        tls: skip\n", "", "tls=1 vs 0"),
        ("        protocol: tcp\n", "", "transparent_tcp_eligible"),
        ("        allowed_ips: [10.0.0.0/8]\n", "", "allowed_ips"),
        (
            "        protocol: rest\n        access: full\n",
            "        protocol: websocket\n        access: full\n",
            "protocol=\"rest\" vs \"websocket\"",
        ),
        (
            "        protocol: rest\n        access: full\n        enforcement: enforce\n",
            "        protocol: rest\n        access: full\n",
            "enforcement",
        ),
    ] {
        refused(&two(a, b), want);
    }
    // Different ports never conflict.
    accepted(
        "version: 1\nnetwork_policies:\n  one:\n    endpoints:\n      - host: api.example.com\n        port: 443\n        tls: skip\n  two:\n    endpoints:\n      - host: api.example.com\n        port: 8443\n",
    );

    // Fields whose create-time validation needs the attached providers.
    for field in [
        "credential_binding: {provider: gh}",
        "credential_signing: sigv4\n        signing_service: s3",
    ] {
        refused(
            &endpoint_policy(&format!(
                "host: api.example.com\n        port: 443\n        protocol: rest\n        access: full\n        {field}"
            )),
            "does not model",
        );
    }
    // signing_service alone is accepted by upstream.
    accepted(&endpoint_policy(
        "host: api.example.com\n        port: 443\n        protocol: rest\n        access: full\n        signing_service: s3",
    ));
}

/// The gateway bounds the protobuf encoding of the policy
/// (`MAX_POLICY_SIZE`); rule keys are repeated as names in the encoding, so
/// a policy can be larger than its YAML.
#[test]
fn protobuf_size_limits() {
    // Each rule's 200-byte key is also its name.
    let rules = |n: usize| -> String {
        let mut yaml = String::from("version: 1\nnetwork_policies:\n");
        for i in 0..n {
            yaml.push_str(&format!(
                "  r{i:04}{}:\n    endpoints:\n      - {{host: h{i}.example.com, port: 443}}\n",
                "k".repeat(195)
            ));
        }
        yaml
    };
    let size = |yaml: &str| {
        upstream::policy_encoded_len(&openshell_policy_schema::parse_policy(yaml).unwrap()).unwrap()
    };
    // The largest rule count that fits.
    let (mut lo, mut hi) = (1, 2000);
    while lo + 1 < hi {
        let mid = (lo + hi) / 2;
        if size(&rules(mid)) <= MAX_POLICY_SIZE {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    let (under, over) = (rules(lo), rules(lo + 1));
    assert!(size(&under) <= MAX_POLICY_SIZE && size(&over) > MAX_POLICY_SIZE);
    assert!(
        over.len() < MAX_POLICY_SIZE,
        "the YAML itself is smaller than the limit"
    );
    upstream_acceptance(&under).unwrap();
    let e = upstream_acceptance(&over).unwrap_err();
    assert!(e.contains("policy serialized size exceeds maximum"), "{e}");
}

/// Two policies that fit the YAML limit but would exhaust memory or time
/// in the endpoint ambiguity search: a host of 50,000 `**` labels against
/// a `tls: skip` host of 50,000 labels on the same port (the search would
/// visit about 2.5 billion position pairs), and 3,000 endpoints against
/// 3,000 identical ones that differ in `tls` (nine million conflicting
/// pairs). Both are refused at once by the structural bounds.
#[test]
fn reviewed_expensive_policies_are_refused_quickly() {
    use std::time::{Duration, Instant};
    use vopenshell_protocol::deploy::MAX_POLICY_YAML_BYTES;

    let recursive = format!("{}example.com", "**.".repeat(50_000));
    let host = format!("{}example.com", "a.".repeat(50_000));
    let labels = format!(
        "version: 1\nnetwork_policies:\n  any:\n    endpoints:\n      - host: \"{recursive}\"\n        port: 443\n  raw:\n    endpoints:\n      - host: {host}\n        port: 443\n        tls: skip\n"
    );
    let mut endpoints = String::from("version: 1\nnetwork_policies:\n");
    for (key, tls) in [("a", ""), ("b", ", tls: skip")] {
        endpoints.push_str(&format!("  {key}:\n    endpoints:\n"));
        for _ in 0..3000 {
            endpoints.push_str(&format!("      - {{host: a.io, port: 1{tls}}}\n"));
        }
    }
    for (yaml, want) in [
        (&labels, "(150011 bytes) is longer than 512 bytes"),
        (&endpoints, "it has 6000 endpoints, more than 1024"),
    ] {
        assert!(yaml.len() <= MAX_POLICY_YAML_BYTES, "{}", yaml.len());
        let start = Instant::now();
        let e = admitted_policy(yaml).unwrap_err();
        let took = start.elapsed();
        assert!(took < Duration::from_secs(1), "took {took:?}: {e}");
        assert!(
            e.contains("exceeds the limits of vopenshell's policy checks") && e.contains(want),
            "want {want:?} in {e}"
        );
    }
}

/// The structural bounds on endpoints, hosts and paths, each with a
/// control at the limit.
#[test]
fn structural_bounds_are_enforced() {
    let refused = |yaml: &str, want: &str| {
        let e = upstream_acceptance(yaml).unwrap_err();
        assert!(
            e.contains("exceeds the limits of vopenshell's policy checks") && e.contains(want),
            "want {want:?} in {e}"
        );
    };
    let endpoints = |n: usize| {
        let mut yaml = String::from("version: 1\nnetwork_policies:\n");
        for (rule, count) in [("a", n / 2), ("b", n - n / 2)] {
            yaml.push_str(&format!("  {rule}:\n    endpoints:\n"));
            for i in 0..count {
                yaml.push_str(&format!(
                    "      - {{host: h{i}.{rule}.example.com, port: 443}}\n"
                ));
            }
        }
        yaml
    };
    upstream_acceptance(&endpoints(MAX_ENDPOINTS)).unwrap();
    refused(
        &endpoints(MAX_ENDPOINTS + 1),
        "it has 1025 endpoints, more than 1024",
    );

    let host = |host: &str| endpoint_policy(&format!("{{host: \"{host}\", port: 443}}"));
    let long = |n: usize| format!("{}.com", "a".repeat(n - 4));
    upstream_acceptance(&host(&long(MAX_HOST_PATTERN_BYTES))).unwrap();
    refused(
        &host(&long(MAX_HOST_PATTERN_BYTES + 1)),
        "network_policies.r.endpoints[0] host 'aaaa",
    );
    refused(
        &host(&long(MAX_HOST_PATTERN_BYTES + 1)),
        "(513 bytes) is longer than 512 bytes",
    );
    let labels = |n: usize| format!("{}com", "a.".repeat(n - 1));
    upstream_acceptance(&host(&labels(MAX_HOST_PATTERN_LABELS))).unwrap();
    refused(
        &host(&labels(MAX_HOST_PATTERN_LABELS + 1)),
        "has 129 labels, more than 128",
    );

    let path = |n: usize| {
        endpoint_policy(&format!(
            "{{host: api.example.com, port: 443, protocol: rest, access: full, path: \"/{}\"}}",
            "a".repeat(n - 1)
        ))
    };
    upstream_acceptance(&path(MAX_ENDPOINT_PATH_BYTES)).unwrap();
    refused(&path(MAX_ENDPOINT_PATH_BYTES + 1), "path '/aaa");

    // Upstream refuses `**` after the first label itself, so at the limit
    // its refusal comes first, and over it the bound's.
    let recursive = |n: usize| format!("{}example.com", "**.".repeat(n));
    let e = upstream_acceptance(&host(&recursive(MAX_RECURSIVE_LABELS))).unwrap_err();
    assert!(
        e.contains("invalid host wildcard") && !e.contains("exceeds the limits"),
        "{e}"
    );
    refused(
        &host(&recursive(MAX_RECURSIVE_LABELS + 1)),
        "has 9 '**' labels, more than 8",
    );
}

/// Policies within the structural bounds whose overlap searches would take
/// far more than [`MAX_SEARCH_STEPS`] are refused once the budget is spent:
/// the searches stop there. The budget makes the bound deterministic; the
/// time is a sanity check (about 0.03 s optimized and 0.3 s unoptimized
/// here).
#[test]
fn overlap_search_budget_is_enforced() {
    use std::time::{Duration, Instant};
    use vopenshell_protocol::deploy::MAX_POLICY_YAML_BYTES;

    // Endpoint ambiguity: the most endpoints, on one port, half of them
    // `tls: skip` (a conflict with the others, so every such pair is
    // searched). Their hosts never overlap (a different number of labels),
    // but long first labels of `*a` make each search large, and their
    // first and last characters agree, so no cheap test tells them apart.
    let first = "*a".repeat(90);
    let mut ambiguous = String::from("version: 1\nnetwork_policies:\n  r:\n    endpoints:\n");
    for i in 0..MAX_ENDPOINTS {
        let (host, tls) = if i % 2 == 0 {
            (format!("{first}.a.example.com"), "")
        } else {
            (format!("{first}.example.com"), ", tls: skip")
        };
        ambiguous.push_str(&format!("      - {{host: \"{host}\", port: 1{tls}}}\n"));
    }

    let limit = Duration::from_secs(if cfg!(debug_assertions) { 3 } else { 1 });
    assert!(
        ambiguous.len() <= MAX_POLICY_YAML_BYTES,
        "{}",
        ambiguous.len()
    );
    let start = Instant::now();
    let e = upstream_acceptance(&ambiguous).unwrap_err();
    let took = start.elapsed();
    assert!(took < limit, "took {took:?}: {e}");
    let want = format!("more than {MAX_SEARCH_STEPS} steps");
    assert!(e.contains(&want), "want {want:?} in {e}");
}

/// Large policies of ordinary shape stay well within the bounds: the most
/// endpoints, on one port, half of them `tls: skip` (so every pair of a
/// skip and an inspected endpoint is searched), with literal, wildcard and
/// recursive hosts.
#[test]
fn large_ordinary_policies_are_accepted() {
    for host in [
        "svc{i}.example.com",
        "*.svc{i}.example.com",
        "**.svc{i}.example.com",
        "api-{i}.us-east-1.amazonaws.com",
    ] {
        let mut yaml = String::from("version: 1\nnetwork_policies:\n  r:\n    endpoints:\n");
        for i in 0..MAX_ENDPOINTS {
            let h = host.replace("{i}", &i.to_string());
            let tls = if i % 2 == 1 { ", tls: skip" } else { "" };
            yaml.push_str(&format!(
                "      - {{host: \"{h}\", port: 443, protocol: rest, access: full{tls}}}\n"
            ));
        }
        upstream_acceptance(&yaml).unwrap_or_else(|e| panic!("{host}: {e}"));
    }
}

/// Ambiguity collection stops after 32 conflicting pairs, and the error
/// says there may be more; below that the count is exact.
#[test]
fn ambiguity_collection_is_capped() {
    let policy = |n: usize| {
        let mut yaml = String::from("version: 1\nnetwork_policies:\n");
        for (key, tls) in [("a", ""), ("b", ", tls: skip")] {
            yaml.push_str(&format!("  {key}:\n    endpoints:\n"));
            for _ in 0..n {
                yaml.push_str(&format!("      - {{host: a.io, port: 1{tls}}}\n"));
            }
        }
        yaml
    };
    // 100 conflicting pairs.
    let e = upstream_acceptance(&policy(10)).unwrap_err();
    assert!(
        e.contains("conflicting metadata: tls=0 vs 1") && e.ends_with("(and at least 29 more)"),
        "{e}"
    );
    // 25 conflicting pairs.
    let e = upstream_acceptance(&policy(5)).unwrap_err();
    assert!(e.ends_with(" (and 22 more)"), "{e}");
}

/// A refusal stays small, and is found quickly, however many violations a
/// policy holds and however long the names they quote, in every pass: a
/// rule name of 150,000 bytes quoted by each of 1,024 endpoint violations
/// (about 150 MB of messages if each were formatted) and by 32 endpoint
/// ambiguities, and a rule key of 100,000 bytes (the protobuf policy holds
/// it twice) quoted by 1,024 violations of the supervisor's L7 validation.
/// Each is refused with at most three violations of bounded size listed
/// and the rest counted.
#[test]
fn refusals_are_bounded_before_they_are_formatted() {
    use std::fmt::Write as _;
    use std::time::{Duration, Instant};
    use vopenshell_protocol::deploy::MAX_POLICY_YAML_BYTES;
    let long = "n".repeat(150_000);
    let long_key = "k".repeat(100_000);
    let rule = |name_line: &str, endpoint: &dyn Fn(usize) -> String| {
        let mut yaml = format!("version: 1\nnetwork_policies:\n{name_line}    endpoints:\n");
        for i in 0..MAX_ENDPOINTS {
            writeln!(yaml, "      - {}", endpoint(i)).unwrap();
        }
        yaml
    };
    let named = format!("  r:\n    name: {long}\n");
    // An explicit YAML key, which may be longer than an implicit one.
    let keyed = format!("  ? {long_key}\n  :\n");
    let cases = [
        (
            rule(&named, &|_| "{host: api.example.com}".to_string()),
            "endpoint 'api.example.com' must declare at least one port",
            MAX_ENDPOINTS,
            150_000,
        ),
        (
            rule(&named, &|i| {
                let tls = if i % 2 == 0 { "" } else { ", tls: skip" };
                format!("{{host: api.example.com, port: 443{tls}}}")
            }),
            "overlap on port(s) 443 with conflicting metadata: tls=0 vs 1",
            32,
            150_000,
        ),
        (
            rule(&keyed, &|_| "{host: \"api.*\", port: 443}".to_string()),
            "upstream OpenShell's supervisor would refuse this policy when the sandbox starts",
            MAX_ENDPOINTS,
            100_000,
        ),
    ];
    let limit = Duration::from_secs(if cfg!(debug_assertions) { 3 } else { 1 });
    for (yaml, want, found, name_bytes) in cases {
        assert!(yaml.len() <= MAX_POLICY_YAML_BYTES, "{}", yaml.len());
        let start = Instant::now();
        let e = upstream_acceptance(&yaml).unwrap_err();
        let took = start.elapsed();
        let shown = &e[..e.floor_char_boundary(600)];
        assert!(took < limit, "took {took:?}: {shown}");
        assert!(e.contains(want), "want {want:?} in {shown}");
        assert!(e.len() <= 4096, "{} bytes: {shown}", e.len());
        assert!(e.contains(&format!("...({name_bytes} bytes)")), "{shown}");
        assert!(e.ends_with(" more)"), "{shown}");
        assert!(
            e.contains(&format!("{} more)", found - 3)),
            "{found}: {shown}"
        );
    }
}

/// The effective-policy comparison bounds its differences the same way:
/// 1,000 differing endpoints under a 100,000-byte rule key, and an added
/// value of a megabyte, give a short refusal that counts the rest.
#[test]
fn effective_policy_differences_are_bounded() {
    let key = "k".repeat(100_000);
    let endpoints = |port: u32| -> Vec<Value> {
        (0..1000)
            .map(|_| json!({"host": "api.example.com", "port": port}))
            .collect()
    };
    let admitted = json!({"version": 1, "network_policies": {&key: {"name": &key, "endpoints": endpoints(1)}}});
    let mut effective = json!({"version": 1, "network_policies": {&key: {"name": &key, "endpoints": endpoints(2)}}});
    effective["huge"] = Value::String("x".repeat(1 << 20));
    let e = compare(&admitted, &effective, &[]).unwrap_err();
    let shown = &e[..e.floor_char_boundary(600)];
    assert!(e.len() <= 4096, "{} bytes: {shown}", e.len());
    assert!(
        e.starts_with(
            "the effective policy differs from the admitted policy: huge is added: \"xxx"
        ),
        "{shown}"
    );
    assert!(e.contains("...(100000 bytes)"), "{shown}");
    assert!(e.ends_with(" (and 998 more)"), "{shown}");
}
