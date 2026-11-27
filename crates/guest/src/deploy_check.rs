// SPDX-License-Identifier: Apache-2.0

//! Authorization of a deploy request before anything is uploaded
//! or recorded, shared by the endpoint (before it reads the upload) and
//! the controller (again, right before ADMIT).
//!
//! [`verify_deploy`] runs, in this order:
//! - [`vopenshell_protocol::admit_check`] against the replayed ledger: deploy
//!   is open (the ledger is at GATEWAY_READY: one deployment per boot); the
//!   request is valid, for this boot and access mode, signed by the
//!   OWNER_KEY (`verify_strict`); the provisioning certificate is still
//!   valid (the guest clock is influenced by the host); the secrets fit the
//!   request;
//! - [`check_secrets`]: credential variable names must be safe to place in
//!   the environment of the `openshell` CLI child process, and values are
//!   non-blank and within the limits the gateway applies at `provider
//!   create`;
//! - [`check_sandbox_spec`]: the sandbox's environment and command pass the
//!   limits upstream's `openshell sandbox create` and gateway apply, where
//!   the request format allows more;
//! - [`check_policy`]: the sandbox policy passes
//!   `vopenshell_policy_check::admitted_policy` (the rules the verifier's
//!   `policy.effective` applies, `network_middlewares` refused among them),
//!   so a policy the verifier would refuse is refused before ADMIT instead
//!   of faulting the boot after it, and the Landlock path rules over the
//!   policy text (`vopenshell_policy_check::check_landlock`; the working
//!   directory is the image's, which only the controller reads, so the
//!   rules that need it run there).
//!
//! The controller also runs [`check_providers`] (the endpoint does not have
//! the provider profiles): every provider of the request must have a profile
//! the controller imported at boot, and its credentials must be the ones
//! that profile declares and requires, as upstream `provider create`
//! checks them.
//!
//! A refusal here records nothing and leaves deploy open. A failure after
//! ADMIT is a FAULT that ends the boot, so every check that can run before
//! ADMIT runs here.

use std::collections::BTreeMap;

use anyhow::{anyhow, bail};
use vopenshell_protocol::{AdmitPlan, DeployRequest, DeploySecrets, SignedDeployRequest};

use crate::controller::profiles::ProviderProfiles;
use crate::facts::LedgerFacts;

/// Maximum size of one credential value: the gateway's limit on a
/// provider's credential values (upstream `MAX_MAP_VALUE_LEN`).
pub const MAX_CREDENTIAL_BYTES: usize = 8192;
/// Maximum number of credentials of one provider (upstream
/// `MAX_PROVIDER_CREDENTIALS_ENTRIES`).
pub const MAX_CREDENTIALS_PER_PROVIDER: usize = 32;

/// Environment names the controller sets for the CLI or that change how a
/// process runs; credentials may not use them.
const RESERVED_NAMES: &[&str] = &[
    "HOME",
    "PATH",
    "USER",
    "LOGNAME",
    "SHELL",
    "TMPDIR",
    "TERM",
    "LANG",
    "LANGUAGE",
    "NO_COLOR",
    "PWD",
    "OLDPWD",
    "IFS",
    "ENV",
    "BASH_ENV",
    "TZ",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "ALL_PROXY",
    "FTP_PROXY",
];
const RESERVED_PREFIXES: &[&str] = &[
    "OPENSHELL_",
    "XDG_",
    "LD_",
    "LC_",
    "DOCKER_",
    "RUST_",
    "SSL_",
    "CARGO_",
    "GRPC_",
    "MALLOC_",
    "GLIBC_",
];

/// Checks that `name` is a portable, non-reserved environment variable name.
pub fn check_credential_name(name: &str) -> anyhow::Result<()> {
    let mut bytes = name.bytes();
    let first_ok = matches!(bytes.next(), Some(b) if b.is_ascii_alphabetic() || b == b'_');
    if !first_ok || !bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_') || name.len() > 128 {
        bail!("credential name {name:?} is not a valid environment variable name");
    }
    let upper = name.to_ascii_uppercase();
    if RESERVED_NAMES.contains(&upper.as_str())
        || RESERVED_PREFIXES.iter().any(|p| upper.starts_with(p))
    {
        bail!("credential name {name} is reserved");
    }
    Ok(())
}

/// Checks the provider credentials (names, number and values). The total
/// size is bounded by the canonical-size limit of the secrets
/// ([`DeploySecrets::validate_for`]). A value must not be blank: the
/// `openshell` CLI refuses `--credential NAME` when `NAME` is empty or only
/// whitespace.
pub fn check_secrets(secrets: &DeploySecrets) -> anyhow::Result<()> {
    for (provider, creds) in &secrets.provider_credentials {
        if creds.len() > MAX_CREDENTIALS_PER_PROVIDER {
            bail!("provider {provider}: more than {MAX_CREDENTIALS_PER_PROVIDER} credentials");
        }
        for (name, value) in creds {
            check_credential_name(name).map_err(|e| anyhow!("provider {provider}: {e}"))?;
            if value.trim().is_empty() {
                bail!("provider {provider}: credential {name} is empty or blank");
            }
            if value.contains('\0') {
                bail!("provider {provider}: credential {name} contains NUL");
            }
            if value.len() > MAX_CREDENTIAL_BYTES {
                bail!("provider {provider}: credential {name} is too large");
            }
        }
    }
    Ok(())
}

/// Checks every provider `request` creates against the provider profiles
/// the controller imported at boot, with the rules upstream `provider
/// create` applies (`resolve_provider_create_profile` and
/// `validate_provider_credentials`): the type is the id of an imported
/// profile (exactly; upstream would also accept other spellings, which are
/// refused here); the profile declares no provider files (they are
/// rendered from provider config, which deploys do not pass); every
/// supplied credential is one the profile declares; and every credential
/// the profile requires without resolving it at runtime has a non-blank
/// value under one of its keys. Values themselves are checked by
/// [`check_secrets`].
pub fn check_providers(
    request: &DeployRequest,
    secrets: &DeploySecrets,
    profiles: &ProviderProfiles,
) -> anyhow::Result<()> {
    let none = BTreeMap::new();
    for p in &request.providers {
        let profile = profiles.get(&p.provider_type).ok_or_else(|| {
            anyhow!(
                "provider {}: no provider profile {:?} was imported at boot",
                p.name,
                p.provider_type
            )
        })?;
        if profile.has_files {
            bail!(
                "provider {}: profile {} declares provider files, which deploys do not support",
                p.name,
                profile.id
            );
        }
        let creds = secrets.provider_credentials.get(&p.name).unwrap_or(&none);
        let declared = profile.declared_keys();
        for key in creds.keys() {
            if !declared.contains(key.as_str()) {
                bail!(
                    "provider {}: credential {key} is not declared by profile {}",
                    p.name,
                    profile.id
                );
            }
        }
        let missing: Vec<&str> = profile
            .required_static()
            .filter(|c| {
                !c.accepted_keys()
                    .iter()
                    .any(|k| creds.get(*k).is_some_and(|v| !v.trim().is_empty()))
            })
            .map(|c| {
                c.accepted_keys()
                    .first()
                    .copied()
                    .unwrap_or(c.name.as_str())
            })
            .collect();
        if !missing.is_empty() {
            bail!(
                "provider {}: profile {} requires the credentials {}",
                p.name,
                profile.id,
                missing.join(", ")
            );
        }
    }
    Ok(())
}

/// Upstream `MAX_MAP_KEY_LEN` (`openshell-server` `src/grpc/mod.rs:148`):
/// the longest key of `spec.environment`.
pub const MAX_SANDBOX_ENV_KEY_BYTES: usize = 256;
/// Upstream `MAX_ENV_SERIALIZED_SIZE` (`src/grpc/validation.rs:492`): the
/// most bytes of a sandbox's environment keys and values together.
pub const MAX_SANDBOX_ENV_BYTES: usize = 256 * 1024;
/// Upstream `MAX_MAIN_PROCESS_ARGV_SIZE` (`src/grpc/validation.rs:40`): the
/// most bytes of a sandbox command's arguments together.
pub const MAX_SANDBOX_COMMAND_BYTES: usize = 256 * 1024;
/// The environment key prefix upstream reserves (the CLI's
/// `parse_env_pairs` and the gateway's `validate_env_entries_inner`).
const RESERVED_SANDBOX_ENV_PREFIX: &str = "OPENSHELL_";

// The request format's own limits are within upstream's other limits on
// `spec.environment` (128 entries, values of at most 8192 bytes, keys
// `^[A-Za-z_][A-Za-z0-9_]*$`, no NUL) and `spec.command` (256 arguments of
// at most 32 KiB, a non-empty first one, no NUL), which
// `DeployRequest::validate` applies.
const _: () = assert!(
    vopenshell_protocol::deploy::MAX_ENV_ENTRIES <= 128
        && vopenshell_protocol::deploy::MAX_ENV_ENTRY_BYTES <= 8192
        && vopenshell_protocol::deploy::MAX_COMMAND_ARGS <= 256
        && vopenshell_protocol::deploy::MAX_COMMAND_ARG_BYTES <= 32 * 1024
);

/// Checks the sandbox's environment and command against the limits of
/// upstream's `sandbox create` that the request format does not imply
/// (the CLI's `parse_env_pairs`, and the gateway's `validate_sandbox_spec`:
/// `validate_string_map`, `validate_env_entries` and
/// `validate_main_process_command`, `openshell-server`
/// `src/grpc/validation.rs:169-311, 423-538`): an environment key of at
/// most [`MAX_SANDBOX_ENV_KEY_BYTES`] bytes, not starting with
/// `OPENSHELL_`; values without a newline or carriage return; at most
/// [`MAX_SANDBOX_ENV_BYTES`] of keys and values; at most
/// [`MAX_SANDBOX_COMMAND_BYTES`] of command arguments. The controller
/// creates the sandbox after ADMIT, where these refusals would FAULT the
/// boot.
pub fn check_sandbox_spec(request: &DeployRequest) -> anyhow::Result<()> {
    let s = &request.sandbox;
    let mut env_bytes = 0usize;
    for (k, v) in &s.env {
        if k.len() > MAX_SANDBOX_ENV_KEY_BYTES {
            bail!(
                "sandbox {}: environment variable name {}... is longer than {MAX_SANDBOX_ENV_KEY_BYTES} bytes",
                s.name,
                &k[..32]
            );
        }
        if k.starts_with(RESERVED_SANDBOX_ENV_PREFIX) {
            bail!(
                "sandbox {}: environment variable {k} uses the prefix {RESERVED_SANDBOX_ENV_PREFIX}, which OpenShell reserves",
                s.name
            );
        }
        if v.contains(['\n', '\r']) {
            bail!(
                "sandbox {}: the value of environment variable {k} contains a newline or carriage return",
                s.name
            );
        }
        env_bytes += k.len() + v.len();
    }
    if env_bytes > MAX_SANDBOX_ENV_BYTES {
        bail!(
            "sandbox {}: the environment has {env_bytes} bytes of names and values, more than {MAX_SANDBOX_ENV_BYTES}",
            s.name
        );
    }
    let argv: usize = s.command.iter().map(String::len).sum();
    if argv > MAX_SANDBOX_COMMAND_BYTES {
        bail!(
            "sandbox {}: the command has {argv} bytes of arguments, more than {MAX_SANDBOX_COMMAND_BYTES}",
            s.name
        );
    }
    Ok(())
}

/// Whether the sandbox is networked through its providers for the Landlock
/// path rules (`vopenshell_policy_check::networked`): upstream composes a
/// network rule for every attached provider whose type has a profile, every
/// provider of the request is attached to the sandbox, and every provider
/// a deploy creates must have a profile the controller imported
/// ([`check_providers`]), so any provider adds one. The controller decides
/// it from the profiles themselves (`provider_policy::networked_by_providers`).
pub fn networked_by_providers(request: &DeployRequest) -> bool {
    !request.providers.is_empty()
}

/// Checks the sandbox policy of `request` with
/// `vopenshell_policy_check::admitted_policy` (design section 5; any
/// `network_middlewares` is refused), and with
/// `vopenshell_policy_check::check_landlock`, without the working directory
/// (P1 to P6 of design D.11.1).
pub fn check_policy(request: &DeployRequest) -> anyhow::Result<()> {
    let s = &request.sandbox;
    vopenshell_policy_check::admitted_policy(&s.policy_yaml)
        .map_err(|e| anyhow!("policy of sandbox {}: {e}", s.name))?;
    vopenshell_policy_check::check_landlock(&s.policy_yaml, networked_by_providers(request), None)
        .map_err(|e| anyhow!("policy of sandbox {}: {e}", s.name))?;
    Ok(())
}

/// Authorizes a deploy request against the ledger facts (see the module
/// docs) and returns what it will upload.
pub fn verify_deploy(
    facts: &LedgerFacts,
    signed: &SignedDeployRequest,
    secrets: &DeploySecrets,
    now_unix_secs: u64,
) -> anyhow::Result<AdmitPlan> {
    let plan = vopenshell_protocol::admit_check(&facts.tracker, signed, secrets, now_unix_secs)
        .map_err(|e| anyhow!("deploy request refused: {e}"))?;
    check_secrets(secrets)?;
    check_sandbox_spec(&signed.request)?;
    check_policy(&signed.request)?;
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{LedgerBuilder, TEST_POLICY, other_key, owner_key, sample_request, sign};
    use std::collections::BTreeMap;
    use vopenshell_protocol::{AccessMode, Base64Bytes, BootId};

    const NOW: u64 = 1_760_000_000;

    fn facts(access: AccessMode) -> LedgerFacts {
        let mut l = LedgerBuilder::new(access);
        l.gateway_ready();
        l.facts()
    }

    fn secrets() -> DeploySecrets {
        let mut creds = BTreeMap::new();
        creds.insert("GITHUB_TOKEN".to_string(), "ghp_x".to_string());
        let mut s = DeploySecrets::default();
        s.provider_credentials.insert("gh".into(), creds);
        s
    }

    fn request() -> DeployRequest {
        sample_request(AccessMode::Restricted)
    }

    #[test]
    fn accepts_owner_signed_request() {
        let signed = sign(request(), &owner_key());
        let plan = verify_deploy(&facts(AccessMode::Restricted), &signed, &secrets(), NOW).unwrap();
        assert_eq!(plan.upload_len, 16);
    }

    #[test]
    fn rejects_wrong_key_boot_access_and_tampering() {
        let f = facts(AccessMode::Restricted);
        let refused = |signed: &SignedDeployRequest| {
            verify_deploy(&f, signed, &secrets(), NOW)
                .unwrap_err()
                .to_string()
        };
        assert!(refused(&sign(request(), &other_key())).contains("signature"));
        let mut req = request();
        req.boot_id = BootId([1; 16]);
        assert!(refused(&sign(req, &owner_key())).contains("boot"));
        let mut req = request();
        req.access = AccessMode::Public;
        assert!(refused(&sign(req, &owner_key())).contains("access mode"));
        let mut signed = sign(request(), &owner_key());
        signed.request.sandbox.services[0].port = 9090;
        assert!(refused(&signed).contains("signature"));
        let mut signed = sign(request(), &owner_key());
        signed.signature_b64 = Base64Bytes(vec![0; 64]);
        assert!(refused(&signed).contains("signature"));
        // Deploy is not open before GATEWAY_READY or after the boot's one
        // deployment.
        let mut l = LedgerBuilder::new(AccessMode::Restricted);
        let signed = sign(request(), &owner_key());
        let e = verify_deploy(&l.facts(), &signed, &secrets(), NOW).unwrap_err();
        assert!(e.to_string().contains("not open"), "{e}");
        l.gateway_ready();
        l.deploy(&request());
        let e = verify_deploy(&l.facts(), &signed, &secrets(), NOW).unwrap_err();
        assert!(e.to_string().contains("not open"), "{e}");
        // The provisioning certificate expired.
        let e = verify_deploy(&f, &signed, &secrets(), crate::testing::MOCK_NOT_AFTER).unwrap_err();
        assert!(e.to_string().contains("expired"), "{e}");
    }

    #[test]
    fn rejects_bad_secrets() {
        let f = facts(AccessMode::Restricted);
        let signed = sign(request(), &owner_key());
        for (name, value) in [
            ("PATH", "x".to_string()),
            ("XDG_CONFIG_HOME", "x".to_string()),
            ("OPENSHELL_GATEWAY", "x".to_string()),
            ("1BAD", "x".to_string()),
            ("OK", String::new()),
            ("OK", "a\0b".to_string()),
            ("ld_preload", "x".to_string()),
            ("BIG", "x".repeat(MAX_CREDENTIAL_BYTES + 1)),
        ] {
            let mut s = DeploySecrets::default();
            let mut creds = BTreeMap::new();
            creds.insert(name.to_string(), value.clone());
            s.provider_credentials.insert("gh".into(), creds);
            assert!(
                verify_deploy(&f, &signed, &s, NOW).is_err(),
                "{name}={value:?}"
            );
        }
        // Credentials for an undeclared provider.
        let mut s = secrets();
        s.provider_credentials
            .insert("other".into(), BTreeMap::new());
        assert!(verify_deploy(&f, &signed, &s, NOW).is_err());
    }

    /// Environments and commands the request format allows but upstream's
    /// `sandbox create` refuses are refused here; the boundaries pass.
    #[test]
    fn rejects_sandbox_specs_upstream_refuses() {
        let f = facts(AccessMode::Restricted);
        let with = |edit: &dyn Fn(&mut vopenshell_protocol::SandboxSpec)| {
            let mut req = request();
            edit(&mut req.sandbox);
            req.validate().unwrap();
            verify_deploy(&f, &sign(req, &owner_key()), &secrets(), NOW)
        };
        let entries = |n: usize, key_len: usize, value_len: usize| {
            (0..n)
                .map(|i| {
                    let k = format!("K{i:0>w$}", w = key_len - 1);
                    (k, "v".repeat(value_len))
                })
                .collect::<BTreeMap<_, _>>()
        };
        for (edit, why) in [
            (
                Box::new(|s: &mut vopenshell_protocol::SandboxSpec| {
                    s.env = entries(1, MAX_SANDBOX_ENV_KEY_BYTES + 1, 1);
                }) as Box<dyn Fn(&mut vopenshell_protocol::SandboxSpec)>,
                "is longer than 256 bytes",
            ),
            (
                Box::new(|s| {
                    s.env = BTreeMap::from([("OPENSHELL_SANDBOX".into(), "x".into())]);
                }),
                "uses the prefix OPENSHELL_",
            ),
            (
                Box::new(|s| s.env = BTreeMap::from([("A".into(), "x\ny".into())])),
                "newline or carriage return",
            ),
            (
                Box::new(|s| s.env = BTreeMap::from([("A".into(), "x\r".into())])),
                "newline or carriage return",
            ),
            (
                Box::new(|s| s.env = entries(33, 8, 8192 - 8)),
                "bytes of names and values, more than 262144",
            ),
            (
                Box::new(|s| s.command = vec!["a".repeat(8192); 33]),
                "bytes of arguments, more than 262144",
            ),
        ] {
            let e = with(&*edit).unwrap_err().to_string();
            assert!(
                e.starts_with("sandbox demo: ") && e.contains(why),
                "{why}: {e}"
            );
        }
        for edit in [
            Box::new(|s: &mut vopenshell_protocol::SandboxSpec| {
                s.env = entries(1, MAX_SANDBOX_ENV_KEY_BYTES, 1);
            }) as Box<dyn Fn(&mut vopenshell_protocol::SandboxSpec)>,
            Box::new(|s| s.env = BTreeMap::from([("OPENSHELL".into(), "x\ty".into())])),
            Box::new(|s| s.env = entries(32, 8, 8192 - 8)),
            Box::new(|s| s.command = vec!["a".repeat(8192); 32]),
        ] {
            with(&*edit).unwrap();
        }
    }

    #[test]
    fn rejects_policies_the_verifier_would_refuse() {
        let f = facts(AccessMode::Restricted);
        let with_policy = |yaml: &str| {
            let mut req = request();
            req.sandbox.policy_yaml = yaml.to_string();
            verify_deploy(&f, &sign(req, &owner_key()), &secrets(), NOW)
        };
        with_policy(TEST_POLICY).unwrap();
        // A host that reaches the CVM itself.
        let e = with_policy(&format!("{TEST_POLICY}network_policies:\n  local:\n    endpoints:\n      - host: localhost\n        port: 80\n    binaries:\n      - path: /usr/bin/curl\n"))
        .unwrap_err();
        assert!(e.to_string().contains("policy of sandbox demo"), "{e}");
        // Any network middleware, upstream's built-in one included.
        let mw = format!(
            "{TEST_POLICY}network_middlewares:\n  guard:\n    middleware: openshell/regex\n    endpoints:\n      include: [api.example.com]\n"
        );
        let e = with_policy(&mw).unwrap_err().to_string();
        assert!(
            e.contains("policy of sandbox demo") && e.contains("network_middlewares"),
            "{e}"
        );
        // Unparseable YAML.
        assert!(with_policy("version: [\n").is_err());
    }

    /// The Landlock path rules over the policy text (design D.11.1) are
    /// refused before ADMIT, at the endpoint and the controller; the
    /// sandbox's provider makes it networked (upstream's baseline paths).
    #[test]
    fn rejects_policies_the_landlock_rules_refuse() {
        let f = facts(AccessMode::Restricted);
        let with_policy = |yaml: &str| {
            let mut req = request();
            req.sandbox.policy_yaml = yaml.to_string();
            verify_deploy(&f, &sign(req, &owner_key()), &secrets(), NOW).map_err(|e| e.to_string())
        };
        let landlock = "landlock:\n  compatibility: hard_requirement\n";
        let fs = |ro: &str, rw: &str| {
            format!(
                "version: 1\nfilesystem_policy:\n  include_workdir: true\n  read_only: [{ro}]\n  read_write: [{rw}]\n{landlock}"
            )
        };
        for (yaml, why) in [
            (
                "version: 1\n".to_string(),
                "landlock.compatibility must be hard_requirement",
            ),
            (fs("/usr/", "/sandbox"), "is not normalized"),
            (
                fs("/usr", "/run"),
                "contains /run/openshell-supervisor-ca/material",
            ),
            (
                fs("/proc/self/root", "/sandbox"),
                "is beneath /proc or /sys",
            ),
            (
                fs("/run/openshell-supervisor-ca", "/sandbox"),
                "which the sandbox runtime manages",
            ),
            (
                fs("/usr, /etc/mtab", "/sandbox"),
                "\"/etc/mtab\" is at or beneath /etc/mtab, which Docker replaces with a link to \
                 /proc/mounts",
            ),
            (
                fs("/sandbox/ref", "/sandbox"),
                "is beneath \"/sandbox\", listed read-write",
            ),
            // The provider makes the sandbox networked: upstream adds
            // read-write /tmp and read-only /var/log.
            (
                fs("/tmp/cache", "/sandbox"),
                "added read-write by upstream for networked sandboxes",
            ),
            (
                fs("/usr", "/sandbox, /var"),
                "upstream adds /var/log read-only",
            ),
        ] {
            let e = with_policy(&yaml).unwrap_err();
            assert!(
                e.starts_with("policy of sandbox demo: ") && e.contains(why),
                "{why}: {e}"
            );
        }
        // Without the provider the sandbox is not networked.
        let mut req = request();
        req.providers.clear();
        req.sandbox.policy_yaml = fs("/tmp/cache", "/sandbox");
        verify_deploy(&f, &sign(req, &owner_key()), &DeploySecrets::default(), NOW).unwrap();
        assert!(networked_by_providers(&request()));
        // The working directory is not known here: a policy that does not
        // list it read-write passes until the controller reads the image.
        with_policy(&fs("/usr", "/data")).unwrap();
    }
}
