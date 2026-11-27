// SPDX-License-Identifier: Apache-2.0

//! gcp-tdx appraisals with RTMR references: the modes `td+vtpm` (the
//! default) and `td`, on the synthetic TD boot of
//! [`crate::test_support::TdBoot`], and the platform evidence of the
//! committed real-hardware reports (`tests/fixtures/reports/gcp-tdx-*.md`)
//! appraised with in-memory manifest copies that carry RTMR references.

use std::path::PathBuf;

use vopenshell_protocol::binding::RdInput;
use vopenshell_protocol::canonical::canonical_bytes;
use vopenshell_protocol::claims::roots;
use vopenshell_protocol::ledger::event_digest_canonical;
use vopenshell_protocol::manifest::validate_tdx_hosts;
use vopenshell_protocol::{
    AccessMode, ClaimStatus, ClaimTree, Digest32, Digest48, Digest64, EvidenceBundle, GceInstance,
    LEDGER_PCR, LiveState, Platform, ReleaseManifest, Rtmr0Reference, TdxHostReference,
    TdxReference, Verdict, compute_rd, pcr_extend, sha256,
};

use super::{detail, every_claim, status};
use crate::TrustAnchors;
use crate::claim_ids::{self as ids, assumptions};
use crate::input::{Collateral, LocalPolicy, Stage, TdxAnchor, TdxMode};
use crate::profiles::{
    NOT_REQUIRED_IN_TD, PlatformClaims, PlatformInput, TdBinding, appraise_platform,
};
use crate::record::{AnchorsRecord, CollateralRecord, PolicyRecord};
use crate::test_support::{
    Fixture, FixtureFile, FixtureSpec, TD_HOST, TD_HOST_LOCAL, TdBoot, TdEvent, failing_checks,
    td_boot_host, td_boot_reference, values,
};

/// A gcp-tdx fixture with RTMR references, the standard boot and its CC
/// event log, and `anchor`.
fn rtmr_fixture(anchor: Option<TdxAnchor>) -> Fixture {
    let mut f = Fixture::build(&FixtureSpec::gcp_tdx(
        AccessMode::Restricted,
        Stage::Deployed,
    ));
    f.with_tdx_rtmrs(&TdBoot::standard(), true);
    f.policy.tdx_anchor = anchor;
    f
}

fn children(tree: &ClaimTree, id: &str) -> Vec<String> {
    tree.find(id)
        .unwrap_or_else(|| panic!("{id} missing\n{tree}"))
        .children
        .iter()
        .map(|c| c.id.clone())
        .collect()
}

/// The claims that read ledger content: none of them may pass unless the
/// ledger is anchored.
fn ledger_readers_pass(tree: &ClaimTree) -> Vec<String> {
    let mut v: Vec<String> = [ids::D1, ids::W1, ids::W2]
        .iter()
        .flat_map(|top| {
            let c = tree.find(top).unwrap();
            let mut out = Vec::new();
            fn walk(c: &vopenshell_protocol::Claim, out: &mut Vec<String>) {
                for ch in &c.children {
                    if ch.status == ClaimStatus::Pass {
                        out.push(ch.id.clone());
                    }
                    walk(ch, out);
                }
            }
            walk(c, &mut out);
            out
        })
        .collect();
    for id in [ids::BOOT_RELEASE, ids::CHANNEL_ENDPOINT_KEY] {
        if status(tree, id) == ClaimStatus::Pass {
            v.push(id.into());
        }
    }
    v
}

const RTMR_IDS: [&str; 6] = [
    ids::BOOT_TDX_RTMR0,
    ids::BOOT_TDX_RTMR1,
    ids::BOOT_TDX_RTMR2,
    ids::BOOT_TDX_RTMR3,
    ids::BOOT_TDX_CCEL,
    ids::PLATFORM_TDX_MROWNER,
];

/// The mode comes from the manifest and the policy, never from the
/// evidence: no RTMR reference is Legacy (on every platform), any
/// reference an RTMR mode (a partial set is then malformed), and `td`
/// only when asked for.
#[test]
fn tdx_mode_selection() {
    let f = rtmr_fixture(None);
    assert_eq!(f.manifest.tdx, Some(td_boot_reference()));
    f.manifest.validate().unwrap();
    let legacy = Fixture::build(&FixtureSpec::gcp_tdx(
        AccessMode::Restricted,
        Stage::Deployed,
    ));
    let p = LocalPolicy::default();
    let td = LocalPolicy {
        tdx_anchor: Some(TdxAnchor::Td),
        ..LocalPolicy::default()
    };
    let both = LocalPolicy {
        tdx_anchor: Some(TdxAnchor::TdAndVtpm),
        ..LocalPolicy::default()
    };
    assert_eq!(
        TdxMode::of(Platform::GcpTdx, &legacy.manifest, &p),
        TdxMode::Legacy
    );
    assert_eq!(
        TdxMode::of(Platform::GcpTdx, &legacy.manifest, &td),
        TdxMode::Legacy
    );
    assert_eq!(
        TdxMode::of(Platform::GcpTdx, &f.manifest, &p),
        TdxMode::TdAndVtpm
    );
    assert_eq!(
        TdxMode::of(Platform::GcpTdx, &f.manifest, &both),
        TdxMode::TdAndVtpm
    );
    assert_eq!(TdxMode::of(Platform::GcpTdx, &f.manifest, &td), TdxMode::Td);
    // Other platforms are Legacy whatever the manifest says.
    for platform in [Platform::GcpSnp, Platform::Mock] {
        assert_eq!(TdxMode::of(platform, &f.manifest, &td), TdxMode::Legacy);
    }
    // An all-zero prediction is malformed (a manifest a report checker
    // refuses too, so it is no fixture vector).
    let mut g = f.clone();
    g.manifest.tdx.as_mut().unwrap().rtmr1 = Some(Digest48::ZERO);
    let tree = g.appraise();
    assert_eq!(failing_checks(&tree), [ids::EVIDENCE_SHAPE], "{tree}");
    assert_eq!(
        detail(&tree, ids::EVIDENCE_SHAPE),
        "invalid release manifest: tdx.rtmr1 is all zero"
    );
    // One reference alone selects an RTMR mode, and the manifest is then
    // refused, never appraised as Legacy.
    let mut m = legacy.manifest.clone();
    m.tdx.as_mut().unwrap().rtmr1 = Some(Digest48([1; 48]));
    assert_eq!(TdxMode::of(Platform::GcpTdx, &m, &p), TdxMode::TdAndVtpm);
    let mut g = legacy.clone();
    g.manifest = m;
    let tree = g.appraise();
    assert_eq!(failing_checks(&tree), [ids::EVIDENCE_SHAPE], "{tree}");
    assert!(
        detail(&tree, ids::EVIDENCE_SHAPE).contains("all or none"),
        "{tree}"
    );
    // The default and an explicit td+vtpm give the same tree.
    let mut explicit = f.clone();
    explicit.policy.tdx_anchor = Some(TdxAnchor::TdAndVtpm);
    assert_eq!(explicit.appraise(), f.appraise());
}

/// The verifier's quote parser and the shared offsets agree, and the
/// test quotes carry the overridden TD report fields where both read them.
#[test]
fn quote_offsets_agree() {
    use crate::evidence::tdx;
    use vopenshell_protocol::ccel;
    assert_eq!(tdx::MRTD_OFFSET, ccel::MRTD_OFFSET);
    assert_eq!(tdx::TD_ATTRIBUTES_OFFSET, ccel::TD_ATTRIBUTES_OFFSET);
    assert_eq!(tdx::REPORT_DATA_OFFSET, ccel::REPORT_DATA_OFFSET);
    let mut f = rtmr_fixture(None);
    f.tdx_overrides.td_attributes = Some(0x5000_0000);
    f.tdx_overrides.xfam = Some(0x1234);
    f.resign();
    let quote = f.bundle.tdx.as_ref().unwrap().quote_b64.as_slice();
    let q = tdx::parse_quote(quote).unwrap();
    assert_eq!(q.body.rtmr, TdBoot::standard().rtmrs());
    assert_eq!(ccel::quote_rtmrs(quote), Some(q.body.rtmr));
    assert_eq!(q.body.rtmr[3], [0; 48]);
    let mrowner = values::gce_instance().mrowner().unwrap().0;
    assert_eq!(q.body.mr_owner, mrowner);
    assert_eq!(
        quote[ccel::MROWNER_OFFSET..ccel::MROWNER_OFFSET + 48],
        mrowner
    );
    assert_eq!(q.body.td_attributes, 0x5000_0000);
    assert_eq!(q.body.xfam, 0x1234);
    assert_eq!(q.body.mr_td, values::tdx_mrtd().0);
    // The synthetic log replays to the quote, through the shared parser.
    let log = ccel::parse(&TdBoot::standard().ccel()).unwrap();
    assert_eq!(log.replay(), q.body.rtmr);
    assert_eq!(log.spec_id_pcr_index(), 1);
    assert_eq!(log.events().len(), 28);
    // Without overrides the test quote is the Legacy one.
    let legacy = Fixture::build(&FixtureSpec::gcp_tdx(
        AccessMode::Restricted,
        Stage::Deployed,
    ));
    assert!(legacy.tdx_overrides == crate::test_support::TdxQuoteOverrides::default());
}

/// td+vtpm and td: every check passes on the synthetic boot; the claims,
/// their places, roots and assumptions are the mode's; nothing is
/// "reported, not appraised"; and what a PASS does not prove is the
/// mode's.
#[test]
fn rtmr_mode_trees() {
    for anchor in [None, Some(TdxAnchor::Td)] {
        let td = anchor.is_some();
        let tree = rtmr_fixture(anchor).appraise();
        assert_eq!(tree.verdict, Verdict::Pass, "{anchor:?}\n{tree}");
        assert!(failing_checks(&tree).is_empty());
        assert_eq!(tree.version, 4);
        assert_eq!(children(&tree, ids::P1), [ids::PLATFORM_TDX]);
        assert_eq!(
            children(&tree, ids::P2),
            [
                ids::PLATFORM_TDX_BINDING,
                ids::PLATFORM_QUOTE,
                ids::LEDGER_REPLAY
            ]
        );
        assert_eq!(
            children(&tree, ids::P3),
            [ids::PLATFORM_AK_CERT, ids::PLATFORM_TDX_MROWNER]
        );
        assert_eq!(
            children(&tree, ids::P4),
            [
                ids::BOOT_FIRMWARE,
                ids::BOOT_TDX_MRTD,
                ids::BOOT_TDX_RTMR0,
                ids::BOOT_TDX_CCEL
            ]
        );
        assert_eq!(
            children(&tree, ids::S1),
            [
                ids::BOOT_GOLDEN_PCRS,
                ids::BOOT_RELEASE,
                ids::BOOT_TDX_RTMR1,
                ids::BOOT_TDX_RTMR2,
                ids::BOOT_TDX_RTMR3
            ]
        );
        for id in RTMR_IDS.iter().chain(&[
            ids::BOOT_TDX_MRTD,
            ids::PLATFORM_AK_CERT,
            ids::PLATFORM_QUOTE,
            ids::BOOT_FIRMWARE,
            ids::BOOT_GOLDEN_PCRS,
            ids::LEDGER_REPLAY,
            ids::BOOT_RELEASE,
        ]) {
            assert_eq!(
                status(&tree, id),
                ClaimStatus::Pass,
                "{anchor:?} {id}\n{tree}"
            );
        }
        for c in every_claim(&tree) {
            assert!(
                !c.detail.contains("reported, not appraised"),
                "{}: {}",
                c.id,
                c.detail
            );
        }
        let d = detail(&tree, ids::BOOT_TDX_MRTD);
        assert_eq!(
            d,
            format!(
                "MRTD {} equals the manifest's (computed from Google's TDVF {})",
                values::tdx_mrtd(),
                crate::test_support::td_boot_firmware_sha384()
            )
        );
        let d = detail(&tree, ids::BOOT_TDX_RTMR0);
        assert!(
            d.contains(&format!(
                "is the template of host {TD_HOST} (manifest), ACPI variant 0"
            )),
            "{d}"
        );
        assert!(
            d.contains("TD attributes 0x0000000010000000 (SEPT_VE_DISABLE) and XFAM 0x00000000000602e7 are the host's"),
            "{d}"
        );
        assert_eq!(
            detail(&tree, ids::BOOT_TDX_CCEL),
            "28 events (15, 6, 6, 0 extending RTMR0 to RTMR3) replay to the quoted RTMR0 to RTMR3; the RTMR claims appraise the registers, the log only explains them"
        );
        assert_eq!(
            detail(&tree, ids::BOOT_TDX_RTMR3),
            "RTMR3 is all zero; the CC event log has no RTMR3 event"
        );
        let d = detail(&tree, ids::PLATFORM_TDX_MROWNER);
        assert!(
            d.ends_with(": the instance the AK certificate names 123456789012/us-central1-a/4242424242424242; Google's host sets it"),
            "{d}"
        );
        // Roots and assumptions.
        let p = |id: &str| tree.find(id).unwrap().clone();
        assert_eq!(p(ids::P4).roots, [roots::HW, roots::PUB]);
        assert_eq!(p(ids::S1).roots, [roots::HW, roots::PUB]);
        assert_eq!(p(ids::BOOT_TDX_RTMR1).roots, [roots::HW, roots::PUB]);
        assert_eq!(
            p(ids::BOOT_TDX_RTMR1).assumptions,
            [assumptions::RTMR_PREDICTED]
        );
        assert_eq!(
            p(ids::BOOT_TDX_RTMR0).assumptions,
            [
                assumptions::FIRMWARE_COMPUTED,
                assumptions::RTMR_PREDICTED,
                assumptions::RTMR0_HOSTS
            ]
        );
        assert_eq!(
            p(ids::BOOT_TDX_MRTD).assumptions,
            [assumptions::FIRMWARE_COMPUTED]
        );
        assert_eq!(
            p(ids::PLATFORM_TDX_MROWNER).assumptions,
            [assumptions::MROWNER_HOST]
        );
        assert!(
            p(ids::P4)
                .assumptions
                .iter()
                .all(|a| a != assumptions::MRTD_TOFU)
        );
        assert!(assumptions::RTMR0_HOSTS.contains("host-backed"));
        assert!(assumptions::RTMR_PREDICTED.contains("addons"));
        let np = tree.not_proven.join("\n");
        if td {
            assert_eq!(p(ids::P2).roots, [roots::HW]);
            assert_eq!(p(ids::P2).assumptions, [assumptions::TD_LEDGER]);
            assert_eq!(p(ids::LEDGER_REPLAY).roots, [roots::HW]);
            assert_eq!(p(ids::PLATFORM_TDX_BINDING).roots, [roots::HW]);
            assert_eq!(p(ids::F1).roots, [roots::LOC, roots::HW]);
            assert_eq!(
                p(ids::S1).assumptions,
                [assumptions::TD_LEDGER, assumptions::RTMR_PREDICTED]
            );
            for id in [ids::D1, ids::W2, ids::F1, ids::BOOT_RELEASE] {
                assert!(
                    p(id)
                        .assumptions
                        .iter()
                        .any(|a| a == assumptions::TD_LEDGER),
                    "{id}"
                );
                assert!(
                    p(id)
                        .assumptions
                        .iter()
                        .all(|a| a != assumptions::GOOGLE_HOST),
                    "{id}"
                );
            }
            // The vTPM claims keep their own (Google host) assumptions.
            for id in [ids::BOOT_FIRMWARE, ids::BOOT_GOLDEN_PCRS] {
                assert_eq!(p(id).assumptions[0], assumptions::GOOGLE_HOST, "{id}");
            }
            assert!(p(ids::P3).title.contains("MROWNER"));
            let d = detail(&tree, ids::LEDGER_REPLAY);
            assert!(d.starts_with("8 events replay to "), "{d}");
            assert!(
                d.ends_with(" (phase closed); REPORTDATA binds (len, head); vTPM PCR 8: equal"),
                "{d}"
            );
            for want in [
                "that earlier ledger events were not rewritten",
                "that this ledger is the first of the boot",
                "that the TD runs on Google Cloud, or which instance",
                "host-supplied inputs beyond digest equality",
                "Google's signed launch endorsement",
                "measurements that exist only in the vTPM",
                "how the RTMR reference values were obtained",
                "attacks that extract Intel attestation keys",
            ] {
                assert!(np.contains(want), "{want}\n{np}");
            }
            assert!(!np.contains("Google's host behaves honestly"), "{np}");
            assert!(!np.contains("revocation of Google certificates"), "{np}");
        } else {
            assert_eq!(p(ids::P2).roots, [roots::HW, roots::PRB]);
            assert_eq!(
                p(ids::P2).assumptions,
                [assumptions::GOOGLE_HOST, assumptions::TDX_GUEST_BINDING]
            );
            assert_eq!(p(ids::LEDGER_REPLAY).roots, [roots::PRB, roots::HW]);
            assert_eq!(p(ids::P3).roots, [roots::PRA]);
            assert_eq!(
                p(ids::S1).assumptions,
                [
                    assumptions::GOOGLE_HOST,
                    assumptions::GOLDEN_REFERENCES,
                    assumptions::RTMR_PREDICTED
                ]
            );
            assert_eq!(
                p(ids::P3).title,
                "P3 Machine identity: Google-endorsed vTPM of a named GCE instance"
            );
            assert!(
                detail(&tree, ids::LEDGER_REPLAY)
                    .ends_with("= quoted PCR 8 (phase closed); REPORTDATA binds (len, head)"),
                "{tree}"
            );
            for want in [
                "Google's host behaves honestly",
                "RTMR0's host-supplied TD HOB, ACPI tables and boot variables beyond equality with recorded digests",
                "that MROWNER's instance identity is genuine: Google's host sets it; it equals the AK certificate's",
                "revocation of Google certificates",
                "how the RTMR reference values were obtained",
            ] {
                assert!(np.contains(want), "{want}\n{np}");
            }
        }
        assert!(!np.contains("reported, not appraised"), "{np}");
        assert!(
            !np.contains("MROWNER and MROWNERCONFIG are not checked"),
            "{np}"
        );
        assert!(!np.contains("and the MRTD from a first boot"), "{np}");
        assert!(
            np.contains("takes PCRs 0, 4 and 11 from a first boot on trust (TOFU)"),
            "{np}"
        );
        // Deterministic, and it round-trips.
        let json = serde_json::to_string(&tree).unwrap();
        assert_eq!(serde_json::from_str::<ClaimTree>(&json).unwrap(), tree);
    }
}

/// Without RTMR references the gcp-tdx tree is today's: no new claim, the
/// RTMRs reported in MRTD's detail; a CC event log in the bundle changes
/// nothing (it explains registers that are not appraised).
#[test]
fn legacy_tree_is_unchanged() {
    let f = Fixture::build(&FixtureSpec::gcp_tdx(
        AccessMode::Restricted,
        Stage::Deployed,
    ));
    let tree = f.appraise();
    assert_eq!(tree.verdict, Verdict::Pass);
    for id in RTMR_IDS {
        assert!(tree.find(id).is_none(), "{id}");
    }
    assert!(detail(&tree, ids::BOOT_TDX_MRTD).contains("; reported, not appraised: RTMR0 "));
    assert!(
        tree.not_proven
            .iter()
            .any(|n| n.contains("they are reported, not appraised"))
    );
    let mut with_log = f.clone();
    with_log.bundle.tdx.as_mut().unwrap().ccel_b64 =
        Some(vopenshell_protocol::Base64Bytes(TdBoot::standard().ccel()));
    assert_eq!(with_log.appraise(), tree);
    // A log that does not even parse: still nothing.
    with_log.bundle.tdx.as_mut().unwrap().ccel_b64 =
        Some(vopenshell_protocol::Base64Bytes(vec![1, 2, 3]));
    assert_eq!(with_log.appraise(), tree);
}

/// In td the vTPM claims corroborate: PASS and FAIL stay, NOT CHECKED
/// becomes INFO saying why. In td+vtpm (and Legacy) the same inputs leave
/// the verdict NOT_READY.
#[test]
fn td_corroboration() {
    // No Google root pinned: the vTPM half cannot be checked.
    for anchor in [None, Some(TdxAnchor::Td)] {
        let mut f = rtmr_fixture(anchor);
        f.anchors.google_ak_roots_der.clear();
        let tree = f.appraise();
        assert!(failing_checks(&tree).is_empty(), "{tree}");
        if anchor.is_none() {
            assert_eq!(tree.verdict, Verdict::NotReady, "{tree}");
            assert_eq!(
                status(&tree, ids::PLATFORM_AK_CERT),
                ClaimStatus::NotChecked
            );
            assert_eq!(status(&tree, ids::LEDGER_REPLAY), ClaimStatus::NotChecked);
            continue;
        }
        assert_eq!(tree.verdict, Verdict::Pass, "{tree}");
        for id in [
            ids::PLATFORM_AK_CERT,
            ids::PLATFORM_QUOTE,
            ids::BOOT_FIRMWARE,
            ids::BOOT_GOLDEN_PCRS,
        ] {
            assert_eq!(status(&tree, id), ClaimStatus::Info, "{id}");
            assert!(
                detail(&tree, id).starts_with(&format!("{NOT_REQUIRED_IN_TD}: ")),
                "{id}: {}",
                detail(&tree, id)
            );
        }
        assert_eq!(
            detail(&tree, ids::PLATFORM_AK_CERT),
            "not required in a TD-anchored appraisal: missing collateral: no pinned Google EK/AK root"
        );
        // MROWNER has no expectation (no verified AK): INFO, and P3 is
        // INFO-only, saying so.
        assert_eq!(status(&tree, ids::PLATFORM_TDX_MROWNER), ClaimStatus::Info);
        let p3 = tree.find(ids::P3).unwrap();
        assert_eq!(p3.status, ClaimStatus::Info);
        assert!(
            p3.detail.contains("no machine identity is required"),
            "{}",
            p3.detail
        );
        assert!(
            detail(&tree, ids::LEDGER_REPLAY).ends_with("vTPM PCR 8: not verified"),
            "{tree}"
        );
        // A local expectation makes MROWNER a PASS again.
        f.policy.expected_gce_instance = Some(values::gce_instance());
        let tree = f.appraise();
        assert_eq!(status(&tree, ids::PLATFORM_TDX_MROWNER), ClaimStatus::Pass);
        assert_eq!(tree.find(ids::P3).unwrap().status, ClaimStatus::Pass);
    }
    // A vTPM check that ran and failed stays a FAIL in td.
    for (what, edit, want) in [
        (
            "vTPM quote signature",
            (|f: &mut Fixture| {
                f.bundle.tpm.as_mut().unwrap().quote_signature_b64.0[20] ^= 1;
            }) as fn(&mut Fixture),
            ids::PLATFORM_QUOTE,
        ),
        (
            "AK intermediates withheld",
            |f| f.anchors.google_ak_intermediates_der.clear(),
            ids::PLATFORM_AK_CERT,
        ),
        (
            "golden PCR",
            |f| {
                f.manifest.golden_pcrs.insert(7, Digest32([0x55; 32]));
            },
            ids::BOOT_GOLDEN_PCRS,
        ),
        (
            "firmware PCR",
            |f| {
                f.manifest.golden_pcrs.insert(0, Digest32([0x55; 32]));
            },
            ids::BOOT_FIRMWARE,
        ),
    ] {
        let mut f = rtmr_fixture(Some(TdxAnchor::Td));
        edit(&mut f);
        let tree = f.appraise();
        assert_eq!(tree.verdict, Verdict::Fail, "{what}\n{tree}");
        assert!(
            failing_checks(&tree).contains(&want.to_string()),
            "{what}\n{tree}"
        );
        // The TD-anchored ledger itself still passes.
        assert_eq!(
            status(&tree, ids::LEDGER_REPLAY),
            ClaimStatus::Pass,
            "{what}"
        );
    }
    // golden PCR 0 fails both claims; PCR 7 only the golden one.
    let mut f = rtmr_fixture(Some(TdxAnchor::Td));
    f.manifest.golden_pcrs.insert(0, Digest32([0x55; 32]));
    assert_eq!(
        failing_checks(&f.appraise()),
        [ids::BOOT_FIRMWARE, ids::BOOT_GOLDEN_PCRS]
    );
}

/// The committed vectors the checker and the client share pin the td
/// corroboration outcomes: with no Google root pinned the vTPM half is
/// INFO, and without an expected instance MROWNER and P3 are INFO too.
#[test]
fn td_corroboration_vectors() {
    let load = |name: &str| -> FixtureFile {
        let path = super::fixtures_dir().join(format!("{name}.json"));
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
    };
    for (name, instance) in [
        ("gcp-tdx-testpki-td-no-google-anchors-no-instance", false),
        ("gcp-tdx-testpki-td-no-google-anchors", true),
    ] {
        let file = load(name);
        assert_eq!(file.policy.tdx_anchor, Some(TdxAnchor::Td), "{name}");
        assert!(file.anchors.google_ak_roots_der_b64.is_empty(), "{name}");
        assert_eq!(
            file.policy.expected_gce_instance.is_some(),
            instance,
            "{name}"
        );
        let tree = file.appraise().unwrap();
        assert_eq!(tree.verdict, Verdict::Pass, "{name}\n{tree}");
        for id in [
            ids::PLATFORM_AK_CERT,
            ids::PLATFORM_QUOTE,
            ids::BOOT_FIRMWARE,
            ids::BOOT_GOLDEN_PCRS,
        ] {
            assert_eq!(status(&tree, id), ClaimStatus::Info, "{name}: {id}");
            assert!(
                detail(&tree, id).starts_with(&format!("{NOT_REQUIRED_IN_TD}: ")),
                "{name}: {id}"
            );
        }
        let p3 = tree.find(ids::P3).unwrap();
        if instance {
            assert_eq!(
                status(&tree, ids::PLATFORM_TDX_MROWNER),
                ClaimStatus::Pass,
                "{name}"
            );
            assert_eq!(p3.status, ClaimStatus::Pass, "{name}");
        } else {
            assert_eq!(
                status(&tree, ids::PLATFORM_TDX_MROWNER),
                ClaimStatus::Info,
                "{name}"
            );
            assert_eq!(p3.status, ClaimStatus::Info, "{name}");
            assert_eq!(
                p3.detail,
                "no machine identity is required in a TD-anchored appraisal: no instance is expected, and the vTPM's AK certificate only corroborates"
            );
        }
    }
}

/// The ledger's anchor per mode: Legacy, the verified PCR 8; td+vtpm, the
/// verified PCR 8 and REPORTDATA; td, REPORTDATA, with a contradicting
/// verified PCR 8 a FAIL. A ledger that is not anchored lets no claim that
/// reads it pass.
#[test]
fn ledger_anchor_per_mode() {
    let legacy = || {
        Fixture::build(&FixtureSpec::gcp_tdx(
            AccessMode::Restricted,
            Stage::Deployed,
        ))
    };
    type Build = fn() -> Fixture;
    let modes: [(&str, Build); 3] = [
        ("legacy", legacy),
        ("td+vtpm", || rtmr_fixture(None)),
        ("td", || rtmr_fixture(Some(TdxAnchor::Td))),
    ];
    for (mode, build) in modes {
        // PCR 8 is not the head (REPORTDATA still binds it).
        let mut f = build();
        f.resign_with_pcrs(|p| {
            p.insert(LEDGER_PCR, Digest32([0x88; 32]));
        });
        let tree = f.appraise();
        assert_eq!(
            failing_checks(&tree),
            [ids::LEDGER_REPLAY],
            "{mode}\n{tree}"
        );
        let d = detail(&tree, ids::LEDGER_REPLAY);
        if mode == "td" {
            assert!(
                d.starts_with("the vTPM contradicts the TD-bound ledger: replayed head "),
                "{d}"
            );
        } else {
            assert!(d.starts_with("replayed head "), "{d}");
        }
        assert!(ledger_readers_pass(&tree).is_empty(), "{mode}\n{tree}");

        // No Intel collateral: REPORTDATA matches but is not verified.
        let mut f = build();
        f.collateral.tdx = None;
        let tree = f.appraise();
        assert_eq!(tree.verdict, Verdict::NotReady, "{mode}\n{tree}");
        if mode == "legacy" {
            // The vTPM alone anchors the ledger.
            assert_eq!(status(&tree, ids::LEDGER_REPLAY), ClaimStatus::Pass);
        } else {
            assert_eq!(status(&tree, ids::LEDGER_REPLAY), ClaimStatus::NotChecked);
            assert!(
                detail(&tree, ids::LEDGER_REPLAY)
                    .ends_with("and REPORTDATA matches, but the TDX quote was not verified"),
                "{tree}"
            );
            assert!(ledger_readers_pass(&tree).is_empty(), "{mode}\n{tree}");
            assert_eq!(
                detail(&tree, ids::BOOT_RELEASE),
                "prerequisite failed: the TDX quote was not verified, so REPORTDATA does not anchor the ledger"
            );
        }

        // A signed REPORTDATA that is not rd (PCR 8 still the head).
        let mut f = build();
        f.resign_with_report_tweak(|q| q[vopenshell_protocol::ccel::REPORT_DATA_OFFSET] ^= 1);
        let tree = f.appraise();
        let mut want = vec![ids::PLATFORM_TDX_BINDING.to_string()];
        if mode != "legacy" {
            want.insert(0, ids::LEDGER_REPLAY.to_string());
            assert!(ledger_readers_pass(&tree).is_empty(), "{mode}\n{tree}");
            assert!(
                detail(&tree, ids::LEDGER_REPLAY)
                    .starts_with("REPORTDATA does not equal rd recomputed from your nonce and the replayed ledger (8 events, head "),
                "{tree}"
            );
        }
        assert_eq!(failing_checks(&tree), want, "{mode}\n{tree}");

        // The ledger edited after attestation, digests recomputed.
        let mut f = build();
        f.edit_event(vopenshell_protocol::EventKind::GatewayReady, |b| {
            b["provision_cert_not_after"] = serde_json::json!(1);
        });
        let tree = f.appraise();
        assert_eq!(tree.verdict, Verdict::Fail, "{mode}");
        assert_eq!(status(&tree, ids::PLATFORM_TDX_BINDING), ClaimStatus::Fail);
        assert!(ledger_readers_pass(&tree).is_empty(), "{mode}\n{tree}");
        if mode == "td" {
            assert_eq!(status(&tree, ids::LEDGER_REPLAY), ClaimStatus::Fail);
        }
    }
    // td: a quote that does not parse binds nothing.
    let mut f = rtmr_fixture(Some(TdxAnchor::Td));
    f.bundle.tdx.as_mut().unwrap().quote_b64.0.truncate(700);
    let tree = f.appraise();
    assert_eq!(status(&tree, ids::PLATFORM_TDX), ClaimStatus::Fail);
    assert_eq!(status(&tree, ids::LEDGER_REPLAY), ClaimStatus::NotChecked);
    assert!(
        detail(&tree, ids::LEDGER_REPLAY).ends_with("but no TDX quote that parses binds them"),
        "{tree}"
    );
    for id in [ids::BOOT_TDX_RTMR0, ids::BOOT_TDX_RTMR1, ids::BOOT_TDX_MRTD] {
        assert_eq!(status(&tree, id), ClaimStatus::NotChecked, "{id}");
    }
    assert!(ledger_readers_pass(&tree).is_empty());
}

/// RTMR failures: each names what differs; a CC event log that replays
/// lists the register's events or locates RTMR0's difference; the host
/// entry it prints, once reviewed, is a valid local host reference.
#[test]
fn rtmr_failure_details() {
    let boot = |edit: fn(&mut TdBoot)| {
        let mut b = TdBoot::standard();
        edit(&mut b);
        let mut f = rtmr_fixture(None);
        f.with_tdx_rtmrs(&b, true);
        f
    };
    // RTMR1: the manifest's prediction differs; the log's events listed.
    let mut f = rtmr_fixture(None);
    f.manifest.tdx.as_mut().unwrap().rtmr1 = Some(Digest48([7; 48]));
    let tree = f.appraise();
    assert_eq!(failing_checks(&tree), [ids::BOOT_TDX_RTMR1]);
    let d = detail(&tree, ids::BOOT_TDX_RTMR1);
    assert!(
        d.contains(&format!(
            "differs from the manifest's predicted {}",
            Digest48([7; 48])
        )),
        "{d}"
    );
    assert!(d.contains("; the CC event log replays to the quoted RTMR1 (its event data is unauthenticated, shown only); its 6 RTMR1 event(s): 1. EV_EFI_ACTION \"Calling EFI Application from Boot Option\" "), "{d}");
    assert!(
        d.contains("6. EV_EFI_ACTION \"Exit Boot Services Returned with Success\" "),
        "{d}"
    );
    // Without a log: the values only.
    f.bundle.tdx.as_mut().unwrap().ccel_b64 = None;
    let d = detail(&f.appraise(), ids::BOOT_TDX_RTMR1);
    assert!(!d.contains("CC event log"), "{d}");
    // A log that does not replay says its events prove nothing.
    f.bundle.tdx.as_mut().unwrap().ccel_b64 = Some(vopenshell_protocol::Base64Bytes({
        let mut b = TdBoot::standard();
        b.event_mut(1, 0).digest[0] ^= 1;
        b.ccel()
    }));
    let tree = f.appraise();
    assert_eq!(
        failing_checks(&tree),
        [ids::BOOT_TDX_CCEL, ids::BOOT_TDX_RTMR1]
    );
    assert!(
        detail(&tree, ids::BOOT_TDX_RTMR1)
            .contains("the CC event log does not replay to the quoted RTMR1, so its 6 RTMR1 event(s) prove nothing (shown only)"),
        "{tree}"
    );

    // RTMR0: another CFV (another firmware build).
    let f = boot(|b| b.event_mut(0, 1).digest = [9; 48]);
    let tree = f.appraise();
    assert_eq!(failing_checks(&tree), [ids::BOOT_TDX_RTMR0]);
    let d = detail(&tree, ids::BOOT_TDX_RTMR0);
    assert!(
        d.ends_with(&format!(
            "the CC event log locates the difference in the release's events: the CFV (RTMR0 event 2) differs: not the TDVF {}",
            crate::test_support::td_boot_firmware_sha384()
        )),
        "{d}"
    );
    assert!(d.contains("matches none of the 3 candidate(s) of the recorded hosts c3-test-4 (manifest), c3-test-8 (manifest)"), "{d}");
    // Secure Boot off.
    let tree = boot(TdBoot::secure_boot_off).appraise();
    let d = detail(&tree, ids::BOOT_TDX_RTMR0);
    assert!(d.ends_with("Secure Boot state or databases differ from the release: SecureBoot (RTMR0 event 3), the db authority (RTMR0 event 14, the last)"), "{d}");
    // Another db (the release's databases differ).
    let tree = boot(|b| b.event_mut(0, 5).digest = [3; 48]).appraise();
    assert!(
        detail(&tree, ids::BOOT_TDX_RTMR0).ends_with(
            "Secure Boot state or databases differ from the release: db (RTMR0 event 6)"
        ),
        "{tree}"
    );
    // An extra boot variable (a second disk): a host slot.
    let tree = boot(|b| {
        let mut extra = b.event_mut(0, 12).clone();
        extra.digest = [4; 48];
        let at = b
            .events
            .iter()
            .position(|e| e.event_type == vopenshell_protocol::ccel::EV_EFI_VARIABLE_AUTHORITY)
            .unwrap();
        b.events.insert(at, extra);
    })
    .appraise();
    let d = detail(&tree, ids::BOOT_TDX_RTMR0);
    assert!(
        d.contains("host c3-test-4 (manifest): the boot variables differ"),
        "{d}"
    );
    // Without a log: nothing locates the difference.
    let mut f = rtmr_fixture(None);
    f.with_tdx_rtmrs(&TdBoot::on(TD_HOST, 2), false);
    let d = detail(&f.appraise(), ids::BOOT_TDX_RTMR0);
    assert!(
        d.ends_with("; no CC event log in the evidence to locate the difference"),
        "{d}"
    );

    // An unknown ACPI variant: the host entry to review is a valid local
    // host reference; under a reviewed label it makes the boot pass.
    let mut f = rtmr_fixture(None);
    f.with_tdx_rtmrs(&TdBoot::on(TD_HOST, 2), true);
    let tree = f.appraise();
    assert_eq!(failing_checks(&tree), [ids::BOOT_TDX_RTMR0]);
    let d = detail(&tree, ids::BOOT_TDX_RTMR0);
    assert!(
        d.contains("host c3-test-4 (manifest): the ACPI tables (no recorded variant) differ; host c3-test-8 (manifest): the TD HOB, the ACPI tables (no recorded variant) differ"),
        "{d}"
    );
    let marker = "as a host entry to review (unauthenticated beyond the replay): ";
    let json = &d[d.find(marker).unwrap() + marker.len()..];
    let mut entry: TdxHostReference = serde_json::from_str(json).unwrap();
    assert_eq!(entry.label, "unreviewed");
    assert_eq!(entry.td_hob, td_boot_host(TD_HOST, 1).td_hob);
    entry.label = "c3-test-4-acpi-c".into();
    f.policy.tdx_host_references = vec![entry];
    let tree = f.appraise();
    assert_eq!(tree.verdict, Verdict::Pass, "{tree}");
    assert!(
        detail(&tree, ids::BOOT_TDX_RTMR0)
            .contains("is the template of host c3-test-4-acpi-c (local), ACPI variant 0"),
        "{tree}"
    );

    // TD attributes and XFAM both differ from the matched host's.
    let mut f = rtmr_fixture(None);
    f.tdx_overrides.td_attributes = Some(0x5000_0000);
    f.tdx_overrides.xfam = Some(0xe7);
    f.resign();
    let tree = f.appraise();
    assert_eq!(failing_checks(&tree), [ids::BOOT_TDX_RTMR0]);
    assert!(
        detail(&tree, ids::BOOT_TDX_RTMR0).ends_with("but the TD configuration the host chose is not the recorded one: TD attributes 0x0000000050000000 (SEPT_VE_DISABLE, PKS) (the host's 0x0000000010000000 (SEPT_VE_DISABLE)); XFAM 0x00000000000000e7 (the host's 0x00000000000602e7)"),
        "{tree}"
    );
    // ... but another host entry with the same RTMR0 inputs and this
    // configuration passes.
    let mut local = td_boot_host(TD_HOST, 1);
    local.label = "c3-test-4-pks".into();
    local.td_attributes = 0x5000_0000.into();
    local.xfam = 0xe7.into();
    f.policy.tdx_host_references = vec![local];
    let tree = f.appraise();
    assert_eq!(tree.verdict, Verdict::Pass, "{tree}");
    assert!(detail(&tree, ids::BOOT_TDX_RTMR0).contains("host c3-test-4-pks (local)"));

    // RTMR3: a log with an RTMR3 event the quote's zero RTMR3 cannot hold.
    let mut f = rtmr_fixture(None);
    let mut b = TdBoot::standard();
    b.events.push(TdEvent::measured(4, 6, b"later".to_vec()));
    f.bundle.tdx.as_mut().unwrap().ccel_b64 = Some(vopenshell_protocol::Base64Bytes(b.ccel()));
    let tree = f.appraise();
    assert_eq!(
        failing_checks(&tree),
        [ids::BOOT_TDX_CCEL, ids::BOOT_TDX_RTMR3]
    );
    assert!(
        detail(&tree, ids::BOOT_TDX_RTMR3).starts_with(
            "RTMR3 is zero, but the CC event log has 1 RTMR3 event(s), which no zero RTMR3 can hold"
        ),
        "{tree}"
    );

    // A failure the quote shows outranks missing collateral.
    let mut f = rtmr_fixture(Some(TdxAnchor::Td));
    f.collateral.tdx.as_mut().unwrap().root_ca_crl_der = None;
    f.manifest.tdx.as_mut().unwrap().rtmr2 = Some(Digest48([7; 48]));
    let tree = f.appraise();
    assert_eq!(tree.verdict, Verdict::Fail, "{tree}");
    assert_eq!(failing_checks(&tree), [ids::BOOT_TDX_RTMR2]);
    assert!(
        detail(&tree, ids::BOOT_TDX_RTMR2)
            .contains("(the quote itself was not verified: missing collateral: "),
        "{tree}"
    );
}

/// MROWNER: the local expectation and the AK certificate's instance must
/// both hold; td+vtpm always has the AK's.
#[test]
fn mrowner_expectations() {
    let other = GceInstance {
        instance_id: 77,
        ..values::gce_instance()
    };
    for anchor in [None, Some(TdxAnchor::Td)] {
        // Both expectations.
        let mut f = rtmr_fixture(anchor);
        f.policy.expected_gce_instance = Some(values::gce_instance());
        let tree = f.appraise();
        assert_eq!(tree.verdict, Verdict::Pass);
        let d = detail(&tree, ids::PLATFORM_TDX_MROWNER);
        assert!(
            d.contains(": your expected instance 123456789012/us-central1-a/4242424242424242 and the instance the AK certificate names 123456789012/us-central1-a/4242424242424242; Google's host sets it"),
            "{d}"
        );
        assert!(
            d.contains(r#"= SHA-384 of {"instanceId":4242424242424242,"numericalProjectId":123456789012,"zone":"us-central1-a"}"#),
            "{d}"
        );
        // The local expectation differs.
        f.policy.expected_gce_instance = Some(other.clone());
        let tree = f.appraise();
        assert_eq!(failing_checks(&tree), [ids::PLATFORM_TDX_MROWNER]);
        assert!(
            detail(&tree, ids::PLATFORM_TDX_MROWNER)
                .contains("does not name your expected instance 123456789012/us-central1-a/77, whose MROWNER is "),
            "{tree}"
        );
        // The quote names another instance than the AK certificate.
        let mut f = rtmr_fixture(anchor);
        f.tdx_overrides.mrowner = Some(other.mrowner().unwrap().0);
        f.resign();
        let tree = f.appraise();
        assert_eq!(failing_checks(&tree), [ids::PLATFORM_TDX_MROWNER]);
        assert!(
            detail(&tree, ids::PLATFORM_TDX_MROWNER)
                .contains("does not name the instance the AK certificate names 123456789012/us-central1-a/4242424242424242"),
            "{tree}"
        );
        // ... and the caller expects the quote's: still a FAIL.
        f.policy.expected_gce_instance = Some(other.clone());
        let tree = f.appraise();
        assert_eq!(failing_checks(&tree), [ids::PLATFORM_TDX_MROWNER]);
    }
}

/// The local policy's RTMR settings fail `evidence.shape` where they
/// cannot apply, and when they do not form a valid set with the manifest.
#[test]
fn misapplied_tdx_policy_fails_the_shape() {
    let tdx_legacy = || {
        Fixture::build(&FixtureSpec::gcp_tdx(
            AccessMode::Restricted,
            Stage::Deployed,
        ))
    };
    let snp = || Fixture::build(&FixtureSpec::gcp(AccessMode::Restricted, Stage::Deployed));
    let mock = || Fixture::build(&FixtureSpec::mock(AccessMode::Restricted, Stage::Deployed));
    type Edit = fn(&mut LocalPolicy);
    let edits: [(Edit, &str); 4] = [
        (
            |p| p.tdx_anchor = Some(TdxAnchor::Td),
            "the local policy sets the TDX anchor td, which needs a gcp-tdx release manifest with RTMR references",
        ),
        (
            |p| p.tdx_anchor = Some(TdxAnchor::TdAndVtpm),
            "the local policy sets the TDX anchor td+vtpm, which needs a gcp-tdx release manifest with RTMR references",
        ),
        (
            |p| p.tdx_host_references = vec![td_boot_host(TD_HOST_LOCAL, 1)],
            "the local policy adds TDX host references (1), which need a gcp-tdx release manifest with RTMR references",
        ),
        (
            |p| p.expected_gce_instance = Some(values::gce_instance()),
            "the local policy expects the GCE instance 123456789012/us-central1-a/4242424242424242, which needs a gcp-tdx release manifest with RTMR references",
        ),
    ];
    for build in [tdx_legacy, snp, mock] {
        for (edit, want) in &edits {
            let mut f = build();
            edit(&mut f.policy);
            let tree = f.appraise();
            assert_eq!(failing_checks(&tree), [ids::EVIDENCE_SHAPE], "{tree}");
            assert_eq!(detail(&tree, ids::EVIDENCE_SHAPE), *want);
        }
    }
    // With RTMR references: a set with the manifest's hosts that is not
    // valid, or an invalid expected instance.
    let bad_host = |edit: fn(&mut TdxHostReference)| {
        let mut h = td_boot_host(TD_HOST_LOCAL, 1);
        edit(&mut h);
        h
    };
    for (hosts, want) in [
        (
            vec![td_boot_host(TD_HOST, 1)],
            "the local TDX host references with the manifest's hosts: invalid TDX host reference: host c3-test-4 is listed twice",
        ),
        (
            vec![bad_host(|h| h.td_hob = Digest48::ZERO)],
            "the local TDX host references with the manifest's hosts: invalid TDX host reference: host c3-test-local: td_hob is all zero",
        ),
        (
            vec![bad_host(|h| h.td_attributes = 0x1000_0001.into())],
            "the local TDX host references with the manifest's hosts: invalid TDX host reference: host c3-test-local: td_attributes: TD_ATTRIBUTES 0x0000000010000001: the TD is debuggable (DEBUG bit 0 set)",
        ),
        (
            vec![bad_host(|h| h.acpi = vec![h.acpi[0]; 62])],
            "the local TDX host references with the manifest's hosts: invalid TDX host reference: more than 64 RTMR0 candidates (ACPI triples over all hosts)",
        ),
    ] {
        let mut f = rtmr_fixture(Some(TdxAnchor::Td));
        f.policy.tdx_host_references = hosts;
        let tree = f.appraise();
        assert_eq!(failing_checks(&tree), [ids::EVIDENCE_SHAPE], "{tree}");
        assert_eq!(detail(&tree, ids::EVIDENCE_SHAPE), want);
    }
    // 61 more triples (64 in all) are still accepted.
    let mut f = rtmr_fixture(None);
    let mut h = td_boot_host(TD_HOST_LOCAL, 1);
    h.acpi = vec![h.acpi[0]; 61];
    f.policy.tdx_host_references = vec![h];
    assert_eq!(f.appraise().verdict, Verdict::Pass);
    // An expected instance built in code that fails the rules.
    let mut f = rtmr_fixture(None);
    f.policy.expected_gce_instance = Some(GceInstance {
        zone: "US-central1".into(),
        ..values::gce_instance()
    });
    let tree = f.appraise();
    assert_eq!(failing_checks(&tree), [ids::EVIDENCE_SHAPE]);
    assert!(
        detail(&tree, ids::EVIDENCE_SHAPE)
            .starts_with("the expected GCE instance: invalid GCE instance: zone \"US-central1\""),
        "{tree}"
    );
}

/// An appraisal with RTMR references written down as records and
/// repeated: the anchor, host references and expected instance survive.
#[test]
fn rtmr_records_round_trip() {
    let mut f = rtmr_fixture(Some(TdxAnchor::Td));
    f.with_tdx_rtmrs(&TdBoot::on(TD_HOST_LOCAL, 0), true);
    f.policy.tdx_host_references = vec![td_boot_host(TD_HOST_LOCAL, 1)];
    f.policy.expected_gce_instance = Some(values::gce_instance());
    let file = FixtureFile::from_fixture("td", "round trip", &f, Verdict::Pass, &[]);
    let json = serde_json::to_string_pretty(&file).unwrap();
    for want in [
        "\"tdx_anchor\": \"td\"",
        "\"tdx_host_references\": [",
        "\"label\": \"c3-test-local\"",
        "\"expected_gce_instance\": {",
        "\"ccel_b64\": ",
        "\"rtmr0\": {",
        "\"firmware_sha384\": ",
    ] {
        assert!(json.contains(want), "{want}");
    }
    let back: FixtureFile = serde_json::from_str(&json).unwrap();
    assert!(back == file);
    let tree = back.appraise().unwrap();
    assert_eq!(tree, f.appraise());
    assert_eq!(tree.verdict, Verdict::Pass, "{tree}");
    // The policy record of an appraisal without these settings has none
    // of the members.
    let plain = PolicyRecord::from_policy(&rtmr_fixture(None).policy);
    let json = serde_json::to_string(&plain).unwrap();
    for absent in ["tdx_anchor", "tdx_host_references", "expected_gce_instance"] {
        assert!(!json.contains(absent), "{json}");
    }
}

// ---------------------------------------------------------------------------
// The committed real-hardware gcp-tdx reports of format v1, as platform
// measurements.
//
// Their ledgers have event kinds and a deploy request format that this
// build refuses at parse, so they are never replayed here. Only their platform evidence is appraised: the TDX quote with its
// Intel collateral, the vTPM quote and AK chain, MRTD, the RTMRs and
// MROWNER, against rd recomputed from the report's nonce and the
// evidence's own parts. rd binds the ledger's length and head, which are
// the event digests chained from zero (the digest formula is unchanged),
// without the ledger's phase or body rules.

/// The platform parts of one committed gcp-tdx report's primary appraisal.
struct RealTdx {
    name: String,
    manifest: ReleaseManifest,
    anchors: TrustAnchors,
    collateral: Collateral,
    /// The bundle's platform sections, without its ledger and `live`.
    evidence: EvidenceBundle,
    /// rd recomputed from the report's nonce and the evidence.
    rd: Digest64,
    /// The head of the report's ledger, chained from zero.
    ledger_head: Digest32,
    now_unix: u64,
    /// The claim tree the report recorded.
    recorded: ClaimTree,
}

impl RealTdx {
    fn appraise(&self, manifest: &ReleaseManifest, policy: &LocalPolicy) -> PlatformClaims {
        self.appraise_with(manifest, policy, &self.anchors)
    }

    fn appraise_with(
        &self,
        manifest: &ReleaseManifest,
        policy: &LocalPolicy,
        anchors: &TrustAnchors,
    ) -> PlatformClaims {
        appraise_platform(&PlatformInput {
            evidence: &self.evidence,
            expected_rd: &self.rd,
            collateral: &self.collateral,
            reference: manifest,
            policy,
            anchors,
            now_unix: self.now_unix,
            tdx_mode: TdxMode::of(Platform::GcpTdx, manifest, policy),
        })
    }
}

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The platform parts of every committed gcp-tdx report's primary
/// appraisal, from the report's embedded JSON
/// (`<!-- vopenshell-report-json:begin -->`). The ledger is read as raw
/// events: each recorded digest must be the digest of its body, and their
/// chain from zero gives the head; `live` only gives its hash.
fn real_tdx_reports() -> Vec<RealTdx> {
    let dir = repo().join("tests/fixtures/reports");
    let mut names: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("gcp-tdx-") && n.ends_with(".md"))
        .collect();
    names.sort();
    names
        .into_iter()
        .map(|name| {
            let text = std::fs::read_to_string(dir.join(&name)).unwrap();
            let lines: Vec<&str> = text.split('\n').collect();
            let b = lines
                .iter()
                .position(|l| *l == "<!-- vopenshell-report-json:begin -->")
                .unwrap();
            let e = lines
                .iter()
                .position(|l| *l == "<!-- vopenshell-report-json:end -->")
                .unwrap();
            let doc: serde_json::Value = serde_json::from_str(&lines[b + 2..e - 1].join("\n"))
                .unwrap_or_else(|err| panic!("{name}: {err}"));
            let a = doc["appraisals"]
                .as_array()
                .unwrap()
                .iter()
                .find(|a| a["role"] == "primary")
                .unwrap();
            let inputs = &a["inputs"];
            let ev = &a["evidence"];
            let from = |v: &serde_json::Value| v.clone();
            let b64 = |v: &serde_json::Value| {
                vopenshell_protocol::Base64Bytes::from_b64(v.as_str().unwrap())
                    .unwrap()
                    .0
            };
            let evidence = EvidenceBundle {
                version: vopenshell_protocol::common::EVIDENCE_VERSION,
                platform: Platform::GcpTdx,
                nonce_b64: serde_json::from_value(from(&ev["nonce_b64"])).unwrap(),
                boot_id: serde_json::from_value(from(&ev["boot_id"])).unwrap(),
                endpoint_spki_sha256: serde_json::from_value(from(&ev["endpoint_spki_sha256"]))
                    .unwrap(),
                live: LiveState {
                    containers: Vec::new(),
                    units: values::units(),
                },
                ledger: Vec::new(),
                rd: serde_json::from_value(from(&ev["rd"])).unwrap(),
                tpm: serde_json::from_value(from(&ev["tpm"])).unwrap(),
                snp: None,
                tdx: serde_json::from_value(from(&ev["tdx"])).unwrap(),
                mock: None,
            };
            let mut ledger_head = Digest32::ZERO;
            let events = ev["ledger"].as_array().unwrap();
            for (seq, event) in events.iter().enumerate() {
                assert_eq!(event["seq"], seq, "{name}");
                let digest = event_digest_canonical(
                    seq as u64,
                    event["kind"].as_str().unwrap(),
                    &canonical_bytes(&event["body"]).unwrap(),
                )
                .unwrap();
                assert_eq!(event["digest"], digest.to_hex(), "{name}: event {seq}");
                ledger_head = pcr_extend(&ledger_head, &digest);
            }
            let rd = compute_rd(&RdInput {
                nonce: &b64(&inputs["nonce_b64"]),
                boot_id: evidence.boot_id,
                ak_public_sha256: sha256(evidence.tpm.as_ref().unwrap().ak_public_b64.as_slice()),
                endpoint_spki_sha256: evidence.endpoint_spki_sha256,
                live_hash: sha256(&canonical_bytes(&ev["live"]).unwrap()),
                ledger_len: events.len() as u64,
                ledger_head,
            })
            .unwrap();
            RealTdx {
                manifest: serde_json::from_value(from(&doc["manifest"])).unwrap(),
                anchors: serde_json::from_value::<AnchorsRecord>(from(&doc["anchors"]))
                    .unwrap()
                    .to_anchors()
                    .unwrap(),
                collateral: serde_json::from_value::<CollateralRecord>(from(&inputs["collateral"]))
                    .unwrap()
                    .to_collateral(),
                evidence,
                rd,
                ledger_head,
                now_unix: inputs["appraised_at_unix"].as_u64().unwrap(),
                // The recorded tree is from a format-4 boot (access mode
                // `private`, which format 5 does not read); only its
                // platform claims are compared, so its access mode is
                // dropped.
                recorded: {
                    let mut result = from(&a["result"]);
                    result["access"] = serde_json::Value::Null;
                    serde_json::from_value(result).unwrap()
                },
                name,
            }
        })
        .collect()
}

/// The ids of a profile's claims that failed, sorted.
fn failing(claims: &PlatformClaims) -> Vec<&str> {
    let mut v: Vec<&str> = claims
        .claims
        .iter()
        .filter(|c| c.status == ClaimStatus::Fail)
        .map(|c| c.id.as_str())
        .collect();
    v.sort();
    v
}

/// The profile's claim `id`.
fn profile_claim<'a>(claims: &'a PlatformClaims, id: &str) -> &'a vopenshell_protocol::Claim {
    claims
        .claims
        .iter()
        .find(|c| c.id == id)
        .unwrap_or_else(|| panic!("{id} missing: {:?}", claims.claims))
}

fn hex48(s: &str) -> Digest48 {
    Digest48::from_hex(s).unwrap()
}

/// The release's RTMR references: RTMR1, RTMR2, RTMR0's five Secure Boot
/// events and the db authority. They are the values
/// `scripts/lib/secureboot.py` computes from each report's vTPM event log
/// (`rtmr1_tdx` from the GPT event and the UKI's Authenticode SHA-384,
/// RTMR2 from the PCR 11 EV_IPL digests, `rtmr0_release` from the PCR 7
/// variables), as `scripts/lib/test_secureboot.py` RtmrModel does; each
/// equals the quote there.
fn release_rtmrs(release_id: &str) -> (Digest48, Digest48, [Digest48; 5], Digest48) {
    match &release_id[..8] {
        "420486dd" => (
            hex48("a9dcca8d9c11b9017ba8fda79cf99df01b71dc9b2f875263e152b8e6ee6e001579722893871e61a2927214e1cc2578b8"),
            hex48("3861fd96a0e7aeb9bcf08b2187223edb1a82e7734c07754070ee048f9d58a72be9612b499780d087076bcf543ace5fac"),
            [
                "2cded0c6f453d4c6f59c5e14ec61abc6b018314540a2367cba326a52aa2b315ccc08ce68a816ce09c6ef2ac7e514ae1f",
                "1de5ddf6372a610f9e998f3331dde75133c3cf9030e082fc1de70d8c62da133c2cc08465aa6f164448f68bb34f33d82a",
                "2af063cdead2fefee8af0f7067c882fae5358f6218a3c83ca2f96e11482011cfa96381c1955925c46280621414273874",
                "927732d542d6281d8bf125fd76f58ca74a8ad34b3c07dab3d68964e6ab2cfb495419a7600fff40fc013616a1df4b7f6a",
                "4285252d954a0241a9788ee5c54ea6e0f1e0df7ff39c7c1ea81888cfd2d37a4b7888f38a2c0e0b6336df972ed6cbadd9",
            ]
            .map(hex48),
            hex48("a75aba42fde9de6d47a109ddfea4836ea8dc9f999c5d8a5a7a239a4183b6a6c6b952e37783769d146d71a826c77dc347"),
        ),
        "a2d4c34f" => (
            hex48("199421f9ebd1f552a80734b80e81096b5491c5a133c03d9e8c3308df6c8a7806619153603827813c04e2d47bdae41741"),
            hex48("17a72dc3a78d6e40046abdf26e7e22df2ef05447961b3491dc7233fa3b3c7c42cf8449cd3ed57ecd84059b7aa0bc5968"),
            [
                "2cded0c6f453d4c6f59c5e14ec61abc6b018314540a2367cba326a52aa2b315ccc08ce68a816ce09c6ef2ac7e514ae1f",
                "c3935b2f46aa02780d6ced83790bcddf9e535eb335508c7198da86fb6eabbf1ad8212bcf247b39f5bed0d630d626867d",
                "8ab0b7c3a1c2cf007c28863f261496e498106de1d60f0aa4692055051bdcc784d0dbaa9c5fbd25e81c8ad7e28573f90c",
                "c073ee14c14351adcf205ec2f0f7522f14c09ad39a349af0a19c403adc66aa174da7db0811b2d781f1810796e5832c3f",
                "4285252d954a0241a9788ee5c54ea6e0f1e0df7ff39c7c1ea81888cfd2d37a4b7888f38a2c0e0b6336df972ed6cbadd9",
            ]
            .map(hex48),
            hex48("abdc3db1613047e949a8df28e34d6913b73603a753b26395a794bc15af97800dbd5969c63153c7426b5a8c9b91c9341c"),
        ),
        other => panic!("no RTMR references recorded for release {other}"),
    }
}

/// The committed `platforms/gcp-tdx/rtmr0-hosts.json` entries, without
/// their `observed` notes, as host references.
fn committed_hosts() -> Vec<TdxHostReference> {
    let text = std::fs::read_to_string(repo().join("platforms/gcp-tdx/rtmr0-hosts.json")).unwrap();
    let mut hosts: Vec<serde_json::Value> = serde_json::from_str(&text).unwrap();
    hosts
        .iter_mut()
        .map(|h| {
            h.as_object_mut().unwrap().remove("observed");
            serde_json::from_value(h.clone()).unwrap()
        })
        .collect()
}

/// A copy of a real manifest with RTMR references: the firmware these
/// reports booted (Google's TDVF pinned on 2026-10-14, kept in
/// `tests/data/gcp-tdx-firmware-20261014.json` after GCE moved to newer
/// firmware and `platforms/gcp-tdx/firmware.json` followed), the release's
/// predicted RTMRs and the committed host entries.
fn with_references(real: &RealTdx, hosts: Vec<TdxHostReference>) -> ReleaseManifest {
    let text = std::fs::read_to_string(
        repo().join("crates/verifier/tests/data/gcp-tdx-firmware-20261014.json"),
    )
    .unwrap();
    let fw: serde_json::Value = serde_json::from_str(&text).unwrap();
    let fw = &fw.as_array().unwrap()[0];
    let (rtmr1, rtmr2, secure_boot, db_authority) = release_rtmrs(&real.manifest.release_id);
    let mut m = real.manifest.clone();
    let old = m.tdx.clone().unwrap();
    assert_eq!(
        old.mrtd,
        hex48(fw["mrtd"].as_str().unwrap()),
        "{}",
        real.name
    );
    m.tdx = Some(TdxReference {
        firmware_sha384: Some(hex48(fw["sha384"].as_str().unwrap())),
        rtmr1: Some(rtmr1),
        rtmr2: Some(rtmr2),
        rtmr0: Some(Rtmr0Reference {
            cfv: hex48(fw["cfv"].as_str().unwrap()),
            secure_boot,
            db_authority,
            hosts,
        }),
        ..old
    });
    m.validate().unwrap();
    m
}

/// The six committed gcp-tdx reports' platform evidence. As recorded
/// (Legacy): rd recomputed from the nonce is REPORTDATA, every platform
/// claim passes and is the recorded one, the verified PCR 8 is the head of
/// the report's ledger and the other PCRs are the manifest's golden values.
/// With in-memory manifest copies that carry RTMR references, in td+vtpm
/// and td: RTMR0 to RTMR3 pass (the recorded c3-standard-4 host, ACPI
/// variant 0) and MROWNER names the AK certificate's instance. td without
/// the Google roots reports the vTPM claims as INFO; withheld AK
/// intermediates stay a FAIL. A host list with only the second ACPI variant
/// FAILs RTMR0, and another release's predictions RTMR1 and RTMR2.
#[test]
fn real_gcp_tdx_reports_in_rtmr_modes() {
    let reports = real_tdx_reports();
    assert_eq!(
        reports.len(),
        6,
        "{:?}",
        reports.iter().map(|r| &r.name).collect::<Vec<_>>()
    );
    let hosts = committed_hosts();
    validate_tdx_hosts(&hosts).unwrap();
    assert_eq!(hosts[0].label, "c3-standard-4");
    let legacy_policy = LocalPolicy::default();
    for real in &reports {
        let name = &real.name;
        assert_eq!(real.rd, real.evidence.rd, "{name}: rd is not recomputed");
        // Legacy: the recorded platform claims.
        let legacy = real.appraise(&real.manifest, &legacy_policy);
        assert!(failing(&legacy).is_empty(), "{name}: {:?}", legacy.claims);
        assert_eq!(legacy.td_report_data, Some(TdBinding::Bound), "{name}");
        for c in &legacy.claims {
            assert_eq!(c.status, ClaimStatus::Pass, "{name}: {}", c.id);
            let recorded = real
                .recorded
                .find(&c.id)
                .unwrap_or_else(|| panic!("{name}: {} not recorded", c.id));
            assert_eq!(
                (&c.title, c.status, &c.detail),
                (&recorded.title, recorded.status, &recorded.detail),
                "{name}: {}",
                c.id
            );
        }
        let pcrs = legacy.verified_pcrs.as_ref().unwrap();
        assert_eq!(pcrs[&LEDGER_PCR], real.ledger_head, "{name}");
        for (i, golden) in &real.manifest.golden_pcrs {
            assert_eq!(pcrs.get(i), Some(golden), "{name}: PCR {i}");
        }
        let manifest = with_references(real, hosts.clone());
        for anchor in [None, Some(TdxAnchor::Td)] {
            let policy = LocalPolicy {
                tdx_anchor: anchor,
                ..LocalPolicy::default()
            };
            let claims = real.appraise(&manifest, &policy);
            assert!(failing(&claims).is_empty(), "{name} {anchor:?}");
            assert_eq!(claims.td_report_data, Some(TdBinding::Bound), "{name}");
            for id in RTMR_IDS {
                let want = if id == ids::BOOT_TDX_CCEL {
                    ClaimStatus::Info
                } else {
                    ClaimStatus::Pass
                };
                assert_eq!(
                    profile_claim(&claims, id).status,
                    want,
                    "{name} {anchor:?} {id}"
                );
            }
            assert!(
                profile_claim(&claims, ids::BOOT_TDX_RTMR0)
                    .detail
                    .contains("is the template of host c3-standard-4 (manifest), ACPI variant 0"),
                "{name}"
            );
            assert!(
                profile_claim(&claims, ids::PLATFORM_TDX_MROWNER)
                    .detail
                    .contains(": the instance the AK certificate names "),
                "{name}"
            );
            assert!(
                profile_claim(&claims, ids::BOOT_TDX_MRTD).detail.contains(
                    "(computed from Google's TDVF 53c558fe06714203d7428484c46ee7c0b9df748a9789e173421c28d097115b30efb8476304617532488ab40c3122db88)"
                ),
                "{name}"
            );
        }
        // td without the Google roots: the vTPM half is INFO.
        let td = LocalPolicy {
            tdx_anchor: Some(TdxAnchor::Td),
            ..LocalPolicy::default()
        };
        let mut unpinned = real.anchors.clone();
        unpinned.google_ak_roots_der.clear();
        let claims = real.appraise_with(&manifest, &td, &unpinned);
        assert!(failing(&claims).is_empty(), "{name}");
        for id in [ids::PLATFORM_AK_CERT, ids::PLATFORM_QUOTE] {
            assert_eq!(
                profile_claim(&claims, id).status,
                ClaimStatus::Info,
                "{name} {id}"
            );
        }
        // td+vtpm without them: NOT CHECKED, never PASS.
        let both = real.appraise_with(&manifest, &legacy_policy, &unpinned);
        assert_eq!(
            profile_claim(&both, ids::PLATFORM_AK_CERT).status,
            ClaimStatus::NotChecked,
            "{name}"
        );
        // Withheld AK intermediates: the chain fails, a FAIL in td too.
        let mut withheld = real.anchors.clone();
        withheld.google_ak_intermediates_der.clear();
        let mut r = RealTdx {
            name: real.name.clone(),
            manifest: real.manifest.clone(),
            anchors: withheld,
            collateral: Collateral {
                ak_intermediates_der: Vec::new(),
                ..real.collateral.clone()
            },
            evidence: real.evidence.clone(),
            rd: real.rd,
            ledger_head: real.ledger_head,
            now_unix: real.now_unix,
            recorded: real.recorded.clone(),
        };
        r.evidence
            .tpm
            .as_mut()
            .unwrap()
            .ak_intermediates_der_b64
            .clear();
        assert_eq!(
            failing(&r.appraise(&manifest, &td)),
            [ids::PLATFORM_AK_CERT],
            "{name}"
        );
        // Only the second ACPI variant recorded: RTMR0 fails, in both modes.
        let mut only_b = hosts.clone();
        only_b[0].acpi.remove(0);
        let manifest_b = with_references(real, only_b);
        for policy in [&legacy_policy, &td] {
            let claims = real.appraise(&manifest_b, policy);
            assert_eq!(failing(&claims), [ids::BOOT_TDX_RTMR0], "{name}");
            assert!(
                profile_claim(&claims, ids::BOOT_TDX_RTMR0)
                    .detail
                    .ends_with("; no CC event log in the evidence to locate the difference"),
                "{name}"
            );
        }
        // Another release's predictions: RTMR1 and RTMR2 fail.
        let mut swapped = manifest.clone();
        let other = if real.manifest.release_id.starts_with("420486dd") {
            "a2d4c34f"
        } else {
            "420486dd"
        };
        let (r1, r2, _, _) = release_rtmrs(other);
        let t = swapped.tdx.as_mut().unwrap();
        t.rtmr1 = Some(r1);
        t.rtmr2 = Some(r2);
        assert_eq!(
            failing(&real.appraise(&swapped, &td)),
            [ids::BOOT_TDX_RTMR1, ids::BOOT_TDX_RTMR2],
            "{name}"
        );
    }
    // The two releases are both covered.
    let releases: std::collections::BTreeSet<&str> = reports
        .iter()
        .map(|r| &r.manifest.release_id[..8])
        .collect();
    assert_eq!(releases, ["420486dd", "a2d4c34f"].into());
}
