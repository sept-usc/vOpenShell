// SPDX-License-Identifier: Apache-2.0

//! gcp-tdx on the command line: a TCB flag of another platform, and an
//! RTMR flag (`--tdx-anchor`, `--tdx-host-reference`,
//! `--expect-gce-instance`) without a manifest with RTMR references, is a
//! usage error (exit 3, the flag named) before anything is fetched or
//! appraised; `collect` takes the appraisal's manifest and TDX minimum and
//! refuses them for another platform; `inspect-evidence` prints the TDX
//! quote's fields and the CC event log. The evidence is the committed
//! verifier vectors `gcp-tdx-testpki-restricted-deployed`,
//! `gcp-tdx-testpki-td-private` and `mock-restricted-predeploy`.

use std::path::{Path, PathBuf};
use std::process::Command;

/// A vector's bundle and manifest written to `dir`, and the arguments of an
/// offline appraisal of it.
struct Vector {
    bundle: PathBuf,
    manifest: PathBuf,
    appraisal: Vec<String>,
}

fn vector(dir: &Path, name: &str) -> Vector {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../verifier/tests/fixtures/mock")
        .join(format!("{name}.json"));
    let f: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).expect("read the vector")).unwrap();
    let bundle = dir.join(format!("{name}-bundle.json"));
    let manifest = dir.join(format!("{name}-manifest.json"));
    std::fs::write(&bundle, f["bundle"].to_string()).unwrap();
    std::fs::write(&manifest, f["manifest"].to_string()).unwrap();
    let s = |v: &serde_json::Value| v.as_str().expect("string").to_string();
    Vector {
        bundle,
        manifest: manifest.clone(),
        appraisal: vec![
            "--nonce".into(),
            s(&f["request"]["nonce_b64"]),
            "--owner-pub".into(),
            s(&f["request"]["expected_owner_pubkey_b64"]),
            "--manifest".into(),
            manifest.display().to_string(),
        ],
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
        "vos-cli-tdx-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn tcb_flags_follow_the_manifest_platform() {
    let dir = tmpdir();
    let home = dir.join("home");
    let tdx = vector(&dir, "gcp-tdx-testpki-restricted-deployed");
    let mock = vector(&dir, "mock-restricted-predeploy");
    let inspect = |v: &Vector, extra: &[&str]| {
        let mut args = vec!["inspect-evidence", v.bundle.to_str().unwrap()];
        args.extend(v.appraisal.iter().map(String::as_str));
        args.extend_from_slice(extra);
        run(&home, &args)
    };

    // --min-tcb (SNP) with a gcp-tdx manifest.
    let (code, out, err) = inspect(&tdx, &["--min-tcb", "3.0.8.115"]);
    assert_eq!(code, 3, "{out}{err}");
    assert!(
        err.contains("--min-tcb is an AMD SEV-SNP TCB floor")
            && err.contains("gcp-tdx")
            && err.contains("--min-tdx-tcb-eval"),
        "{err}"
    );
    assert!(out.is_empty(), "{out}");
    // --min-tdx-tcb-eval with a mock manifest.
    let (code, out, err) = inspect(&mock, &["--min-tdx-tcb-eval", "20", "--allow-mock"]);
    assert_eq!(code, 3, "{out}{err}");
    assert!(
        err.contains("--min-tdx-tcb-eval applies to gcp-tdx manifests only")
            && err.contains("mock"),
        "{err}"
    );
    // The right flag for the platform is taken (the appraisal then runs:
    // with the built-in anchors and no cached Intel collateral this test
    // PKI vector cannot pass, but it is not a usage error).
    let (code, out, err) = inspect(&tdx, &["--min-tdx-tcb-eval", "20"]);
    assert!(code == 1 || code == 2, "{code}: {out}{err}");
    assert!(out.contains("platform.tdx"), "{out}");
    assert!(
        out.contains("TDX TCB info: not cached and downloads are disabled"),
        "{out}"
    );
    // Without an appraisal the flag is refused.
    let (code, _, err) = run(
        &home,
        &[
            "inspect-evidence",
            tdx.bundle.to_str().unwrap(),
            "--min-tdx-tcb-eval",
            "20",
        ],
    );
    assert_eq!(code, 3, "{err}");

    // verify: refused before connecting (port 9 on loopback would refuse
    // the connection; the error names the flag instead).
    let owner = &tdx.appraisal[3];
    let manifest = &tdx.appraisal[5];
    let (code, _, err) = run(
        &home,
        &[
            "verify",
            "--endpoint",
            "127.0.0.1:9",
            "--owner-pub",
            owner,
            "--manifest",
            manifest,
            "--min-tcb",
            "3.0.8.115",
        ],
    );
    assert_eq!(code, 3, "{err}");
    assert!(
        err.contains("--min-tcb is an AMD SEV-SNP TCB floor"),
        "{err}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `collect --manifest --min-tdx-tcb-eval`: the minimum of the appraisal
/// that will use the cache. A flag or manifest of another platform than
/// the evidence's is a usage error (exit 3) before anything is fetched or
/// collected; a manifest of the evidence's platform is taken (mock: no
/// collateral, nothing downloaded). The gcp-tdx minimum itself is covered
/// by the command's unit tests and the client's collection tests (a cached
/// TCB info or QE identity below it is downloaded again), which need no
/// network.
#[test]
fn collect_takes_the_appraisals_tdx_minimum() {
    let dir = tmpdir();
    let home = dir.join("home");
    let tdx = vector(&dir, "gcp-tdx-testpki-restricted-deployed");
    let mock = vector(&dir, "mock-restricted-predeploy");
    let collect = |v: &Vector, extra: &[&str]| {
        let mut args = vec!["collect", "--evidence", v.bundle.to_str().unwrap()];
        args.extend_from_slice(extra);
        run(&home, &args)
    };
    let mock_manifest = mock.manifest.to_str().unwrap();
    let tdx_manifest = tdx.manifest.to_str().unwrap();

    // The flag with mock evidence, without a manifest.
    let (code, out, err) = collect(&mock, &["--min-tdx-tcb-eval", "20"]);
    assert_eq!(code, 3, "{out}{err}");
    assert!(
        err.contains("--min-tdx-tcb-eval applies to gcp-tdx evidence only") && err.contains("mock"),
        "{err}"
    );
    assert!(out.is_empty(), "{out}");
    // The flag with a mock manifest: refused before the evidence is read.
    let (code, out, err) = collect(
        &tdx,
        &["--manifest", mock_manifest, "--min-tdx-tcb-eval", "20"],
    );
    assert_eq!(code, 3, "{out}{err}");
    assert!(
        err.contains("--min-tdx-tcb-eval applies to gcp-tdx manifests only")
            && err.contains("mock"),
        "{err}"
    );
    // ... and before connecting (port 9 on loopback would refuse the
    // connection; the error names the flag instead).
    let (code, _, err) = run(
        &home,
        &[
            "collect",
            "--endpoint",
            "127.0.0.1:9",
            "--manifest",
            mock_manifest,
            "--min-tdx-tcb-eval",
            "20",
        ],
    );
    assert_eq!(code, 3, "{err}");
    assert!(
        err.contains("--min-tdx-tcb-eval applies to gcp-tdx manifests only"),
        "{err}"
    );
    // A manifest of another platform than the evidence's.
    let (code, out, err) = collect(&tdx, &["--manifest", mock_manifest]);
    assert_eq!(code, 3, "{out}{err}");
    assert!(
        err.contains("the manifest is for mock, but the evidence is gcp-tdx"),
        "{err}"
    );
    let (code, out, err) = collect(&mock, &["--manifest", tdx_manifest]);
    assert_eq!(code, 3, "{out}{err}");
    assert!(
        err.contains("the manifest is for gcp-tdx, but the evidence is mock"),
        "{err}"
    );
    // A manifest that is not one.
    let (code, _, err) = collect(&mock, &["--manifest", mock.bundle.to_str().unwrap()]);
    assert_eq!(code, 3, "{err}");
    assert!(err.contains("invalid manifest"), "{err}");

    // The evidence's platform: taken.
    let (code, out, err) = collect(&mock, &["--manifest", mock_manifest, "--json"]);
    assert_eq!(code, 0, "{out}{err}");
    let doc: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(doc["platform"], "mock");
    assert_eq!(doc["complete"], true);
    assert!(doc.get("tdx").is_none(), "{doc}");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `inspect-evidence` prints the TDX quote's fields, unauthenticated.
#[test]
fn inspect_describes_the_tdx_quote() {
    let dir = tmpdir();
    let home = dir.join("home");
    let tdx = vector(&dir, "gcp-tdx-testpki-restricted-deployed");
    let (code, out, err) = run(&home, &["inspect-evidence", tdx.bundle.to_str().unwrap()]);
    assert_eq!(code, 0, "{out}{err}");
    for want in [
        "platform:   gcp-tdx",
        "tdx quote (unauthenticated here): version 4, ",
        "  TEE_TCB_SVN ",
        "  MRSEAM ",
        "  TD attributes 0x0000000010000000 (SEPT_VE_DISABLE) debug false",
        "  XFAM 0x",
        "  MRTD ",
        "  RTMR0 ",
        "  RTMR3 ",
        "  REPORTDATA ",
        "  REPORTDATA equals bundle rd: true",
        "  FMSPC 00806f050000, PCK certificate issued by Intel SGX PCK ",
        // The test PKI's names (subjects in RFC 4514 order).
        "  PCK chain [0] CN=Intel SGX PCK Certificate,O=vopenshell test Intel,",
        "  PCK chain [2] CN=Intel SGX Root CA,O=vopenshell test Intel,",
        "tpm:        AK public ",
    ] {
        assert!(out.contains(want), "{want:?}:\n{out}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `--tdx-anchor`, `--tdx-host-reference` and `--expect-gce-instance` need
/// a gcp-tdx manifest with RTMR references: with a Legacy gcp-tdx or a mock
/// manifest each is a usage error (exit 3, the flag and the reason named)
/// before anything is fetched or appraised, as the TCB flags of another
/// platform are; `inspect-evidence` takes them only with an appraisal.
#[test]
fn rtmr_flags_need_rtmr_references() {
    let dir = tmpdir();
    let home = dir.join("home");
    let legacy = vector(&dir, "gcp-tdx-testpki-restricted-deployed");
    let mock = vector(&dir, "mock-restricted-predeploy");
    let hosts = dir.join("hosts.json");
    std::fs::write(&hosts, "[]").unwrap();
    let inspect = |v: &Vector, extra: &[&str]| {
        let mut args = vec!["inspect-evidence", v.bundle.to_str().unwrap()];
        args.extend(v.appraisal.iter().map(String::as_str));
        args.extend_from_slice(extra);
        run(&home, &args)
    };
    let flags: [&[&str]; 3] = [
        &["--tdx-anchor", "td"],
        &["--tdx-host-reference", hosts.to_str().unwrap()],
        &[
            "--expect-gce-instance",
            "123456789012/us-central1-a/4242424242424242",
        ],
    ];
    for flag in flags {
        let (code, out, err) = inspect(&legacy, flag);
        assert_eq!(code, 3, "{flag:?}: {out}{err}");
        assert!(
            err.contains(&format!(
                "{} applies to gcp-tdx manifests with RTMR references only; this manifest has none",
                flag[0]
            )),
            "{err}"
        );
        assert!(out.is_empty(), "{out}");
        let mut with_mock = flag.to_vec();
        with_mock.push("--allow-mock");
        let (code, _, err) = inspect(&mock, &with_mock);
        assert_eq!(code, 3, "{err}");
        assert!(
            err.contains(&format!(
                "{} applies to gcp-tdx manifests with RTMR references only, not to the \
                 manifest's platform mock",
                flag[0]
            )),
            "{err}"
        );
        // verify: refused before connecting (port 9 on loopback would
        // refuse the connection).
        let mut args = vec![
            "verify",
            "--endpoint",
            "127.0.0.1:9",
            "--owner-pub",
            &legacy.appraisal[3],
            "--manifest",
            &legacy.appraisal[5],
        ];
        args.extend_from_slice(flag);
        let (code, _, err) = run(&home, &args);
        assert_eq!(code, 3, "{err}");
        assert!(
            err.contains(flag[0]) && err.contains("RTMR references only"),
            "{err}"
        );
        // Without an appraisal: refused by the command line.
        let mut args = vec!["inspect-evidence", legacy.bundle.to_str().unwrap()];
        args.extend_from_slice(flag);
        let (code, _, err) = run(&home, &args);
        assert_eq!(code, 3, "{err}");
        assert!(err.contains("--nonce"), "{err}");
    }
    // All three at once: one message naming them.
    let (code, _, err) = inspect(&legacy, &flags.concat());
    assert_eq!(code, 3, "{err}");
    assert!(
        err.contains(
            "--tdx-anchor, --tdx-host-reference, --expect-gce-instance apply to gcp-tdx manifests"
        ),
        "{err}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `inspect-evidence` of a bundle with a CC event log lists it per
/// register (MR index, type, digest prefix, description, whether the
/// digest covers the data) with its replay against the quote, and names
/// the instance MROWNER matches; with an appraisal against a manifest with
/// RTMR references, also the RTMR0 host, each RTMR0 event's template slot,
/// the TD configuration against the host and the TDX anchor. All of it is
/// local display: the appraisal decides.
#[test]
fn inspect_describes_the_cc_event_log() {
    let dir = tmpdir();
    let home = dir.join("home");
    let td = vector(&dir, "gcp-tdx-testpki-td-restricted");
    let (code, out, err) = run(&home, &["inspect-evidence", td.bundle.to_str().unwrap()]);
    assert_eq!(code, 0, "{out}{err}");
    for want in [
        "  MROWNER aa1e4a8b",
        "  MROWNER names: the AK certificate's instance (unverified here) 123456789012/us-central1-a/4242424242424242: equal\n",
        "cc event log (unauthenticated here):\n",
        "  2892 bytes, Spec ID PCR index 1, 28 events (RTMR0 15, RTMR1 6, RTMR2 6, RTMR3 0; 1 not extended)\n",
        "  replay RTMR0: equal to the quote\n",
        "  replay RTMR3: equal to the quote\n",
        "  MR1 RTMR0   3  2cded0c6f453d4c6..  EV_EFI_VARIABLE_DRIVER_CONFIG SecureBoot {8be4df61-93ca-11d2-aa0d-00e098032b8c}, 1 bytes: 01  (covers data: yes)\n",
        "  MR3 RTMR2   1  ",
    ] {
        assert!(out.contains(want), "{want:?}:\n{out}");
    }
    // Without a manifest: no template, no host.
    for absent in [
        "RTMR0 template",
        "RTMR0 matches",
        "slot ",
        "TD attributes and XFAM:",
        "TDX anchor",
    ] {
        assert!(!out.contains(absent), "{absent}:\n{out}");
    }

    // With an appraisal (the test PKI is not the built-in Intel root, so it
    // cannot pass; it is not a usage error either).
    let inspect = |extra: &[&str]| {
        let mut args = vec!["inspect-evidence", td.bundle.to_str().unwrap()];
        args.extend(td.appraisal.iter().map(String::as_str));
        args.extend_from_slice(extra);
        run(&home, &args)
    };
    let (code, out, err) = inspect(&["--tdx-anchor", "td"]);
    assert!(code == 1 || code == 2, "{code}: {out}{err}");
    for want in [
        "  RTMR0 matches host c3-test-4 (manifest), ACPI variant 0\n",
        "  TD attributes and XFAM: equal to host c3-test-4's\n",
        "  RTMR0 template: the quote's RTMR0 is host c3-test-4 (manifest), ACPI variant 0\n",
        "(covers data: no; slot TD HOB, host c3-test-4 (manifest): equal)\n",
        "(covers data: yes; slot db authority, release: equal)\n",
        "boot.tdx_rtmr0",
        "TDX anchor: TD quote only (td: the vTPM only corroborates and is not required; ledger history not extend-only)\n",
    ] {
        assert!(out.contains(want), "{want:?}:\n{out}");
    }
    // The default anchor, an expected instance MROWNER does not name, and
    // a local host entry.
    let hosts = dir.join("hosts.json");
    let entry = |label: &str| {
        serde_json::json!([{
            "label": label,
            "td_hob": "11".repeat(48),
            "acpi": [["22".repeat(48), "33".repeat(48), "44".repeat(48)]],
            "boot_variables": ["55".repeat(48)],
            "td_attributes": "0000000010000000",
            "xfam": "00000000000602e7",
        }])
        .to_string()
    };
    std::fs::write(&hosts, entry("c3-local")).unwrap();
    let (code, out, err) = inspect(&[
        "--expect-gce-instance",
        "1/us-central1-a/2",
        "--tdx-host-reference",
        hosts.to_str().unwrap(),
    ]);
    assert!(code == 1 || code == 2, "{code}: {out}{err}");
    assert!(
        out.contains(
            "  MROWNER names: expected instance 1/us-central1-a/2: DIFFERENT (its MROWNER is "
        ),
        "{out}"
    );
    assert!(
        out.contains("TDX anchor: TD quote and vTPM (td+vtpm)\n"),
        "{out}"
    );
    // A host label the manifest has: refused before appraising.
    std::fs::write(&hosts, entry("c3-test-4")).unwrap();
    let (code, out, err) = inspect(&["--tdx-host-reference", hosts.to_str().unwrap()]);
    assert_eq!(code, 3, "{out}{err}");
    assert!(
        err.contains("--tdx-host-reference") && err.contains("host c3-test-4 is listed twice"),
        "{err}"
    );
    // A file over 1 MiB: refused before it is parsed or anything is
    // appraised.
    let mut big = entry("c3-local").into_bytes();
    big.resize(1024 * 1024 + 1, b' ');
    std::fs::write(&hosts, big).unwrap();
    let (code, out, err) = inspect(&["--tdx-host-reference", hosts.to_str().unwrap()]);
    assert_eq!(code, 3, "{out}{err}");
    assert!(
        err.contains(&format!(
            "--tdx-host-reference: {} is larger than 1048576 bytes",
            hosts.display()
        )),
        "{err}"
    );
    assert!(out.is_empty(), "{out}");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `inspect-evidence --json` names the appraisal's TDX anchor
/// (`appraisal.tdx_anchor`, as `verify --json` names it) with a manifest
/// with RTMR references only.
#[test]
fn inspect_json_names_the_tdx_anchor() {
    let dir = tmpdir();
    let home = dir.join("home");
    let td = vector(&dir, "gcp-tdx-testpki-td-restricted");
    let legacy = vector(&dir, "gcp-tdx-testpki-restricted-deployed");
    let inspect = |v: &Vector, extra: &[&str]| -> serde_json::Value {
        let mut args = vec!["--json", "inspect-evidence", v.bundle.to_str().unwrap()];
        args.extend(v.appraisal.iter().map(String::as_str));
        args.extend_from_slice(extra);
        let (code, out, err) = run(&home, &args);
        // The test PKI is not the built-in Intel root: FAIL or NOT_READY.
        assert!(code == 1 || code == 2, "{code}: {out}{err}");
        serde_json::from_str(&out).unwrap()
    };
    let doc = inspect(&td, &["--tdx-anchor", "td"]);
    assert_eq!(doc["appraisal"]["tdx_anchor"], "td", "{doc}");
    let doc = inspect(&td, &[]);
    assert_eq!(doc["appraisal"]["tdx_anchor"], "td+vtpm", "{doc}");
    let doc = inspect(&legacy, &[]);
    assert!(doc["appraisal"]["tree"].is_object(), "{doc}");
    assert!(doc["appraisal"].get("tdx_anchor").is_none(), "{doc}");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `collect --with-ccel` needs `--endpoint`, and a gcp-tdx manifest if
/// one is given; both are refused before anything is fetched.
#[test]
fn collect_with_ccel_is_checked_before_fetching() {
    let dir = tmpdir();
    let home = dir.join("home");
    let td = vector(&dir, "gcp-tdx-testpki-td-restricted");
    let mock = vector(&dir, "mock-restricted-predeploy");
    let (code, _, err) = run(
        &home,
        &[
            "collect",
            "--evidence",
            td.bundle.to_str().unwrap(),
            "--with-ccel",
        ],
    );
    assert_eq!(code, 3, "{err}");
    assert!(
        err.contains("--with-ccel needs --endpoint: a saved bundle is used as it is"),
        "{err}"
    );
    let (code, _, err) = run(
        &home,
        &[
            "collect",
            "--endpoint",
            "127.0.0.1:9",
            "--manifest",
            mock.manifest.to_str().unwrap(),
            "--with-ccel",
        ],
    );
    assert_eq!(code, 3, "{err}");
    assert!(
        err.contains("--with-ccel applies to gcp-tdx only, not to the manifest's platform mock"),
        "{err}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The help of the appraising commands names the gcp-tdx RTMR flags, and
/// `collect`'s names `--with-ccel`.
#[test]
fn help_names_the_rtmr_flags() {
    let dir = tmpdir();
    for cmd in [
        "verify",
        "deploy",
        "call",
        "session",
        "term",
        "inspect-evidence",
    ] {
        let (code, out, _) = run(&dir, &[cmd, "--help"]);
        assert_eq!(code, 0, "{cmd}");
        for flag in [
            "--tdx-anchor <ANCHOR>",
            "--tdx-host-reference <FILE>",
            "--expect-gce-instance <PROJECT_NUMBER/ZONE/INSTANCE_ID>",
        ] {
            assert!(out.contains(flag), "{cmd}: {flag}\n{out}");
        }
        assert!(
            out.contains("[possible values: td+vtpm, td]"),
            "{cmd}\n{out}"
        );
    }
    let (code, out, _) = run(&dir, &["collect", "--help"]);
    assert_eq!(code, 0);
    assert!(out.contains("--with-ccel"), "{out}");
    std::fs::remove_dir_all(&dir).unwrap();
}
