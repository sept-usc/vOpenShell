// SPDX-License-Identifier: Apache-2.0

//! Regression: an appraisal at stage pre-deploy ignored the expectations
//! about a deployment (`--expect-deploy`, `--expect-image`,
//! `--expect-policy`, `--expect-policy-hash`, `--expect-callers`) and
//! reported PASS for valid GATEWAY_READY evidence.
//! The `vopenshell` binary now refuses them as a usage error (exit 3, the
//! flag named) before appraising, keeps the plain pre-deploy PASS, and
//! refuses expectations given to `inspect-evidence` without an appraisal.
//! The evidence is the committed verifier vector `mock-restricted-predeploy`.

use std::path::{Path, PathBuf};
use std::process::Command;

/// The inputs of the `mock-restricted-predeploy` vector, written to `dir`.
struct Vector {
    bundle: PathBuf,
    owner_pub: String,
    appraisal: Vec<String>,
}

fn vector(dir: &Path) -> Vector {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../verifier/tests/fixtures/mock/mock-restricted-predeploy.json");
    let f: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).expect("read the vector")).unwrap();
    assert_eq!(f["request"]["stage"], "pre-deploy");
    assert_eq!(f["expected_verdict"], "PASS");
    let bundle = dir.join("bundle.json");
    let manifest = dir.join("manifest.json");
    std::fs::write(&bundle, f["bundle"].to_string()).unwrap();
    std::fs::write(&manifest, f["manifest"].to_string()).unwrap();
    let s = |v: &serde_json::Value| v.as_str().expect("string").to_string();
    let owner_pub = s(&f["request"]["expected_owner_pubkey_b64"]);
    let appraisal = vec![
        "--nonce".into(),
        s(&f["request"]["nonce_b64"]),
        "--owner-pub".into(),
        owner_pub.clone(),
        "--manifest".into(),
        manifest.display().to_string(),
        "--peer-spki".into(),
        s(&f["request"]["tls_peer_spki_sha256"]),
        "--allow-mock".into(),
        "--mock-signer".into(),
        s(&f["anchors"]["mock_signer_pubkeys_b64"][0]),
        "--stage".into(),
        "pre-deploy".into(),
    ];
    Vector {
        bundle,
        owner_pub,
        appraisal,
    }
}

fn run(home: &Path, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_vopenshell"))
        .args(args)
        .env("VOPENSHELL_HOME", home)
        .output()
        .expect("run vopenshell");
    (
        out.status.code().expect("exit code"),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn tmpdir() -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "vos-cli-predeploy-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn predeploy_refuses_deployment_expectations() {
    let dir = tmpdir();
    let home = dir.join("home");
    let v = vector(&dir);
    let policy = dir.join("policy.yaml");
    std::fs::write(&policy, "version: 1\nnetwork_policies: {}\n").unwrap();
    let inspect = |extra: &[&str]| {
        let mut args = vec!["inspect-evidence", v.bundle.to_str().unwrap()];
        args.extend(v.appraisal.iter().map(String::as_str));
        args.extend_from_slice(extra);
        run(&home, &args)
    };

    // Plain pre-deploy still passes; --access and an empty caller set
    // apply.
    for extra in [
        &[][..],
        &["--access", "restricted", "--expect-callers", ""][..],
    ] {
        let (code, out, err) = inspect(extra);
        assert_eq!(code, 0, "{extra:?}: {out}{err}");
        assert!(
            out.contains("Verdict: PASS") && out.contains("stage pre-deploy"),
            "{extra:?}: {out}"
        );
    }

    // Each expectation about a deployment is refused, naming the flag.
    let digest = "ab".repeat(32);
    let image = format!("sha256:{digest}");
    let cases: Vec<(&str, Vec<&str>)> = vec![
        ("--expect-deploy", vec!["--expect-deploy", &digest]),
        ("--expect-image", vec!["--expect-image", &image]),
        (
            "--expect-policy",
            vec!["--expect-policy", policy.to_str().unwrap()],
        ),
        ("--expect-policy-hash", vec!["--expect-policy-hash", "abcd"]),
        ("--expect-callers", vec!["--expect-callers", &v.owner_pub]),
    ];
    for (flag, extra) in &cases {
        let (code, out, err) = inspect(extra);
        assert_eq!(code, 3, "{flag}: {out}{err}");
        assert!(
            err.contains(flag) && err.contains("cannot hold at stage pre-deploy"),
            "{flag}: {err}"
        );
        assert!(!out.contains("Verdict: PASS"), "{flag}: {out}");
    }
    // Several are named together.
    let (code, _, err) = inspect(&["--expect-deploy", &digest, "--expect-image", &image]);
    assert_eq!(code, 3, "{err}");
    assert!(
        err.contains("--expect-deploy") && err.contains("--expect-image"),
        "{err}"
    );

    // `verify` refuses them before it connects (the endpoint is closed).
    let (code, _, err) = run(
        &home,
        &[
            "verify",
            "--endpoint",
            "127.0.0.1:1",
            "--owner-pub",
            &v.owner_pub,
            "--manifest",
            dir.join("manifest.json").to_str().unwrap(),
            "--allow-mock",
            "--stage",
            "pre-deploy",
            "--expect-image",
            &image,
        ],
    );
    assert_eq!(code, 3, "{err}");
    assert!(
        err.contains("--expect-image cannot hold at stage pre-deploy"),
        "{err}"
    );

    // Expectations without an appraisal are refused, not ignored.
    let (code, _, err) = run(
        &home,
        &[
            "inspect-evidence",
            v.bundle.to_str().unwrap(),
            "--expect-deploy",
            &digest,
        ],
    );
    assert_eq!(code, 3, "{err}");
    assert!(err.contains("need an offline appraisal"), "{err}");
    let (code, out, err) = run(&home, &["inspect-evidence", v.bundle.to_str().unwrap()]);
    assert_eq!(code, 0, "{out}{err}");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Regression: without `--nonce`, `inspect-evidence` ignored the appraisal
/// options `--stage`, `--min-tcb`, `--allow-mock` and `--mock-signer` and
/// exited 0, so `inspect-evidence b.json --min-tcb X` read like a passed
/// check. Each is now refused by the command line (exit 3, `--nonce` named)
/// before the bundle is printed.
#[test]
fn inspect_appraisal_options_need_nonce() {
    let dir = tmpdir();
    let home = dir.join("home");
    let v = vector(&dir);
    let signer = v.appraisal[10].clone();
    let flags: [&[&str]; 4] = [
        &["--stage", "pre-deploy"],
        &["--min-tcb", "4.0.0.255"],
        &["--allow-mock"],
        &["--mock-signer", &signer],
    ];
    for flag in flags {
        let mut args = vec!["inspect-evidence", v.bundle.to_str().unwrap()];
        args.extend_from_slice(flag);
        let (code, out, err) = run(&home, &args);
        assert_eq!(code, 3, "{flag:?}: {out}{err}");
        assert!(err.contains("--nonce"), "{flag:?}: {err}");
        assert!(out.is_empty(), "{flag:?}: {out}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
