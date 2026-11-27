// SPDX-License-Identifier: Apache-2.0

//! The checks of the policy a sandbox gets once its providers' rules are
//! composed in, made before ADMIT with the profiles imported at boot.
//!
//! At `sandbox create` the gateway composes the network rule of every
//! attached provider (every provider of the request) whose type has a
//! profile into the sandbox's policy
//! (`openshell-policy` `src/compose.rs`, under the reserved key
//! `_provider_<name>`; a profile without endpoints adds an empty rule,
//! which still makes the sandbox networked), and the gateway, the
//! sandbox's configuration and the supervisor check the composed policy:
//! credentialed endpoints must be inspected at L7, endpoints must not be
//! ambiguous, signing endpoints need
//! a credential source, and `validate_sandbox_policy` and the supervisor's
//! L7 validation apply to the provider rules too. The controller creates
//! the sandbox after ADMIT, where any of these refusals FAULTs the boot;
//! [`check`] makes them before ADMIT with
//! [`vopenshell_policy_check::composed_acceptance`], which also applies the
//! rules for destinations inside the CVM to the endpoints the provider rules
//! add. Two typical cases: a policy that allows `api.github.com:443` at L4
//! for a sandbox that attaches a `github` provider (uninspected credentials),
//! and one whose REST rule for `api.github.com:443` says `enforcement:
//! audit` where the `github` profile's says `enforce` (ambiguity).
//!
//! The provider layers are exactly upstream's: deploys pass no provider
//! config, so every profile's endpoints are active, and a provider whose
//! type has no profile adds nothing (the deploy rules refuse such a type
//! earlier).

use anyhow::anyhow;
use vopenshell_policy_check::ProviderLayer;
use vopenshell_protocol::DeployRequest;

use super::profiles::ProviderProfiles;

/// The layers upstream composes into the sandbox's policy: the providers
/// of `req` with a profile, in request order (upstream skips the layer of a
/// provider whose type has none).
fn layers(req: &DeployRequest, profiles: &ProviderProfiles) -> Vec<ProviderLayer> {
    req.providers
        .iter()
        .filter_map(|p| profiles.get(&p.provider_type).map(|pr| pr.layer(&p.name)))
        .collect()
}

/// Refuses the sandbox of `req` if its policy, with the rules of its
/// providers composed in, upstream would refuse after ADMIT, or its
/// providers' rules reach the CVM itself (see the module docs).
pub fn check(req: &DeployRequest, profiles: &ProviderProfiles) -> anyhow::Result<()> {
    vopenshell_policy_check::composed_acceptance(&req.sandbox.policy_yaml, &layers(req, profiles))
        .map_err(|e| anyhow!("sandbox {}: {e}", req.sandbox.name))?;
    Ok(())
}

/// Whether the providers of `req` add a network rule to the sandbox's
/// policy: upstream composes a rule for each layer, so the supervisor adds
/// its baseline paths even to a policy without network rules (as
/// `vopenshell_policy_check::compare` reads them back). The controller's
/// Landlock path rules take it as `networked_by_providers`.
pub fn networked_by_providers(req: &DeployRequest, profiles: &ProviderProfiles) -> bool {
    !layers(req, profiles).is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::controller::profiles::{
        ProviderProfile, load_dir, parse_profile,
        tests::{GITHUB_PROFILE, pinned_profiles_dir},
    };
    use crate::testing::sample_request;
    use vopenshell_protocol::AccessMode;

    fn github() -> ProviderProfiles {
        let mut p = ProviderProfiles::default();
        p.insert(parse_profile(GITHUB_PROFILE, "yaml").unwrap().unwrap())
            .unwrap();
        p
    }

    /// Sandbox `demo` with provider `gh` (github) and a policy with one
    /// endpoint.
    fn request(endpoint: &str) -> DeployRequest {
        let mut req = sample_request(AccessMode::Restricted);
        req.sandbox.policy_yaml = format!(
            "version: 1\nnetwork_policies:\n  r:\n    endpoints:\n{endpoint}    binaries:\n      - path: /usr/bin/curl\n"
        );
        req
    }

    fn checked(endpoint: &str) -> Result<(), String> {
        let req = request(endpoint);
        assert_eq!(req.providers[0].name, "gh");
        check(&req, &github()).map_err(|e| e.to_string())
    }

    #[test]
    fn credentialed_endpoints_need_inspection() {
        let l4 = "      - host: api.github.com\n        port: 443\n";
        let e = checked(l4).unwrap_err();
        assert!(e.starts_with("sandbox demo: "), "{e}");
        assert!(
            e.contains("credentialed endpoint 'api.github.com:443' in rule 'r' uses L4-only"),
            "{e}"
        );
        // Host patterns that overlap a credentialed host, any port list
        // that contains 443.
        for host in [
            "*.github.com",
            "**.github.com",
            "API.GITHUB.COM",
            "github.com",
        ] {
            let ep = format!("      - host: \"{host}\"\n        port: 443\n");
            assert!(checked(&ep).is_err(), "{host}");
        }
        assert!(checked("      - host: api.github.com\n        ports: [80, 443]\n").is_err());
        // `tls: skip` with request checks is refused as authored
        // (`admitted_policy`), so the case is an explicit TCP endpoint.
        let skip = "      - host: api.github.com\n        port: 443\n        protocol: tcp\n        tls: skip\n";
        assert!(checked(skip).unwrap_err().contains("uses tls: skip"));
        // Accepted: inspected, opted in, other ports or hosts, and a sandbox
        // without the provider.
        for ok in [
            "      - host: api.github.com\n        port: 443\n        protocol: rest\n        access: read-only\n        enforcement: enforce\n",
            "      - host: api.github.com\n        port: 443\n        allow_uninspected_credentials: true\n",
            "      - host: api.github.com\n        port: 8443\n",
            "      - host: example.com\n        port: 443\n",
            "      - host: \"*.example.com\"\n        port: 443\n",
        ] {
            checked(ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
        let mut req = request(l4);
        req.providers.clear();
        check(&req, &github()).unwrap();
        // A provider whose type has no profile adds no layer.
        check(&request(l4), &ProviderProfiles::default()).unwrap();
        // Without credentials or signing, a profile's endpoints are not
        // credentialed.
        let mut plain = ProviderProfiles::default();
        let mut p: ProviderProfile = parse_profile(GITHUB_PROFILE, "yaml").unwrap().unwrap();
        p.credentials.clear();
        plain.insert(p).unwrap();
        check(&request(l4), &plain).unwrap();
    }

    /// The review's example: a REST rule for `api.github.com:443` that
    /// audits where the `github` profile's rule enforces. Upstream accepts
    /// the policy as authored and refuses it with the profile's rule
    /// composed in (ambiguity), after ADMIT.
    #[test]
    fn ambiguity_with_the_profile_rules() {
        let audit = "      - host: api.github.com\n        port: 443\n        protocol: rest\n        access: read-only\n        enforcement: audit\n";
        let yaml = &request(audit).sandbox.policy_yaml;
        vopenshell_policy_check::admitted_policy(yaml).unwrap();
        let e = checked(audit).unwrap_err();
        assert!(
            e.contains("network policies '_provider_gh' endpoint[0] and 'r' endpoint[0] overlap on port(s) 443 with conflicting metadata: enforcement=1 vs 2"),
            "{e}"
        );
        // A rule with the profile's metadata, or with a more specific path,
        // composes without conflict.
        for ok in [
            "      - host: api.github.com\n        port: 443\n        protocol: rest\n        access: read-only\n        enforcement: enforce\n",
            "      - host: api.github.com\n        port: 443\n        path: /repos/**\n        protocol: rest\n        access: read-only\n        enforcement: audit\n",
        ] {
            checked(ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
    }

    /// A profile without endpoints (as the stock `aws`, `aws-bedrock` and
    /// `google-cloud` are) still gives a layer, which upstream composes
    /// as an empty `_provider_<name>` rule, so the sandbox is networked by
    /// its providers; a provider whose type has no profile gives none.
    #[test]
    fn profiles_without_endpoints_add_an_empty_rule() {
        let mut profiles = ProviderProfiles::default();
        profiles
            .insert(
                parse_profile("id: aws\ndisplay_name: AWS\n", "yaml")
                    .unwrap()
                    .unwrap(),
            )
            .unwrap();
        let mut req = sample_request(AccessMode::Restricted);
        req.providers[0].provider_type = "aws".into();
        req.sandbox.policy_yaml = "version: 1\n".into();
        let l = layers(&req, &profiles);
        assert_eq!(l.len(), 1);
        assert!(l[0].endpoints.is_empty());
        check(&req, &profiles).unwrap();
        assert!(networked_by_providers(&req, &profiles));
        assert!(!networked_by_providers(&req, &ProviderProfiles::default()));
    }

    /// The pinned upstream profiles (`third_party/openshell-providers`):
    /// each profile, attached alone to a sandbox whose policy allows nothing,
    /// passes; an L4 rule for a host of a profile is refused exactly when
    /// the profile is credentialed (unless the profile's endpoint opts out);
    /// and a REST rule that copies a profile's REST endpoint but flips its
    /// enforcement is ambiguous.
    #[test]
    fn upstream_example_profiles() {
        let dir = pinned_profiles_dir();
        let profiles = load_dir(&dir).unwrap();
        let mut ids: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| {
                let name = e.unwrap().file_name().into_string().unwrap();
                name.strip_suffix(".yaml").map(String::from)
            })
            .collect();
        ids.sort();
        assert!(ids.len() >= 6, "{ids:?}");
        let with_type = |id: &str, policy: &str| {
            let mut req = sample_request(AccessMode::Restricted);
            req.providers[0].provider_type = id.into();
            req.sandbox.policy_yaml = policy.into();
            check(&req, &profiles)
        };
        let (mut l4_checked, mut flipped_checked) = (0, 0);
        for id in &ids {
            let profile = profiles.get(id).unwrap();
            with_type(id, "version: 1\n").unwrap_or_else(|e| panic!("{id}: {e}"));
            for e in &profile.endpoints {
                // A host of the pattern (one label per wildcard).
                let host = e.host.replace("**", "x").replace('*', "x");
                let port = e.ports.first().copied().unwrap_or(e.port);
                if !e.allow_uninspected_credentials {
                    let l4 = format!(
                        "version: 1\nnetwork_policies:\n  r:\n    endpoints:\n      - host: \"{host}\"\n        port: {port}\n"
                    );
                    let refused = with_type(id, &l4).is_err();
                    assert_eq!(refused, profile.has_credentialed_endpoints(), "{id} {host}");
                    l4_checked += 1;
                }
                if e.protocol == "rest"
                    && e.path.is_empty()
                    && e.rules.is_empty()
                    && e.credential_signing.is_empty()
                {
                    let flipped = if e.enforcement == "enforce" {
                        "audit"
                    } else {
                        "enforce"
                    };
                    let rest = format!(
                        "version: 1\nnetwork_policies:\n  r:\n    endpoints:\n      - host: \"{host}\"\n        port: {port}\n        protocol: rest\n        access: read-only\n        enforcement: {flipped}\n"
                    );
                    let err = with_type(id, &rest).unwrap_err().to_string();
                    assert!(err.contains("enforcement="), "{id} {host}: {err}");
                    flipped_checked += 1;
                }
            }
        }
        assert!(
            l4_checked > 10 && flipped_checked > 10,
            "{l4_checked} {flipped_checked}"
        );
    }
}
