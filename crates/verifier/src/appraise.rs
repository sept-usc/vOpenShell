// SPDX-License-Identifier: Apache-2.0

//! The core: input shape, ledger replay, rd recomputation, the platform
//! profile, the runtime module, and the claim tree.
//!
//! Order:
//! 1. `evidence.check_shape()`, `reference.validate()`, manifest platform
//!    equals the evidence platform; mock evidence without `allow_mock` is
//!    refused outright.
//! 2. Ledger: `evidence::ledger::replay_and_parse` (from zero, phase rules,
//!    typed bodies, every rule of `LedgerTracker`, GENESIS boot ID).
//! 3. rd from the caller's nonce (never the bundle's echo), the bundle boot
//!    ID, `SHA-256(AK public)`, the endpoint SPKI hash, `live_hash`, and the
//!    replayed (len, head); it must equal `evidence.rd`.
//! 4. Platform profile with that rd; PCR 8 from the verified quote must
//!    equal the replayed head; golden PCRs equal the manifest; GENESIS
//!    `release_id` equals the manifest's.
//! 5. Owner key, access mode and callers, channel binding, stage, runtime
//!    module. These read ledger content, so they are checked only once the
//!    ledger is anchored: it replays and its head equals PCR 8 from a
//!    verified quote. On gcp-tdx with RTMR references ([`TdxMode`]) the
//!    verified TD quote's REPORTDATA, which binds rd and so the ledger's
//!    length and head, must anchor it too (`td+vtpm`), or instead (`td`,
//!    where a verified PCR 8 that differs from the head FAILs). An
//!    internally consistent but unanchored ledger proves nothing about the
//!    machine.
//! 6. The claim tree: top-level claims P1, P2, P3, P4, S1, D1, W1, W2, F1,
//!    each with its checks as children, roots and assumptions; the
//!    `not_proven` list; `ClaimTree::finalize`.
//!
//! Claims are placed by position, never matched or dropped by id alone:
//! each group takes every produced claim of its ids, a claim no group took
//! is kept as its own top-level claim, and a tree in which an id occurs
//! twice gets a FAIL `tree.unique_ids`.
//!
//! A failed prerequisite turns its dependants into NOT CHECKED claims next
//! to the FAIL that caused it; nothing is skipped silently.
//!
//! What differs between platforms (which profile claims each of P1 to P4
//! and S1 takes, their placeholders, roots and assumptions) is one
//! exhaustive `PlatformShape` per platform and gcp-tdx mode, so a new
//! platform cannot inherit another platform's ids or texts. In the
//! TD-anchored mode the vTPM claims corroborate
//! ([`crate::profiles::corroboration`]). A profile that ran but produced no claim for an
//! id its platform requires gets a NOT CHECKED placeholder for it, and one
//! that reported a required id only as INFO gets a NOT CHECKED
//! `<id>/required` claim (ids INFO by design, `boot.snp_measurement` and
//! `platform.mock.identity`, are exempt), so a group can never be INFO-only
//! on a real platform because a check is missing or was not appraised.

use std::collections::{BTreeMap, BTreeSet};

use subtle::ConstantTimeEq;
use vopenshell_protocol::binding::RdInput;
use vopenshell_protocol::bytes::b64_encode;
use vopenshell_protocol::claims::roots;
use vopenshell_protocol::manifest::validate_tdx_hosts;
use vopenshell_protocol::{
    AccessMode, Claim, ClaimStatus, ClaimTree, Digest32, Digest64, EvidenceBundle, GOLDEN_PCRS,
    LEDGER_PCR, LedgerTracker, Platform, ReleaseManifest, compute_rd,
};

use crate::claim_ids::{self as ids, assumptions};
use crate::error::VerifyError;
use crate::evidence::ledger::{LedgerView, StageStatus, check_stage, replay_and_parse};
use crate::input::{AppraisalInput, LocalPolicy, RequestContext, Stage, TdxMode};
use crate::profiles::{PlatformClaims, PlatformInput, TdBinding, appraise_platform, corroboration};
use crate::runtimes::openshell::{self, RuntimeInput};

/// PCRs that measure the launch firmware (P4).
const FIRMWARE_PCRS: [u8; 2] = [0, 2];

/// Recomputes rd from the caller's nonce and the replayed ledger. The AK
/// public hash comes from `evidence.tpm.ak_public_b64` (gcp-snp and
/// gcp-tdx: the vTPM AK) or `evidence.mock.signer_pubkey_b64` (mock).
pub fn expected_rd(
    evidence: &EvidenceBundle,
    nonce: &[u8],
    view: &LedgerView,
) -> Result<Digest64, VerifyError> {
    let ak_public_sha256 = match evidence.platform {
        Platform::GcpSnp | Platform::GcpTdx => evidence
            .tpm
            .as_ref()
            .map(|t| vopenshell_protocol::sha256(t.ak_public_b64.as_slice())),
        Platform::Mock => evidence
            .mock
            .as_ref()
            .map(|m| vopenshell_protocol::sha256(m.signer_pubkey_b64.as_slice())),
    }
    .ok_or_else(|| VerifyError::Ledger("the bundle lacks its platform section".into()))?;
    Ok(compute_rd(&RdInput {
        nonce,
        boot_id: evidence.boot_id,
        ak_public_sha256,
        endpoint_spki_sha256: evidence.endpoint_spki_sha256,
        live_hash: evidence.live.live_hash()?,
        ledger_len: view.outcome.len,
        ledger_head: view.outcome.head,
    })?)
}

/// What a PASS does not prove on this platform (design section 7).
///
/// It says what the verifier can know about the golden PCRs: it compares
/// the release manifest's values and cannot tell how they were obtained. It
/// also says which of them the documented recording
/// (`platforms/gcp-snp/deploy/record-golden.sh`) records only if they equal
/// the values computed from the build (`scripts/lib/secureboot.py predict`)
/// and which it takes from a first boot.
///
/// On gcp-tdx the RTMR modes ([`TdxMode::TdAndVtpm`], [`TdxMode::Td`])
/// have their own items.
pub fn not_proven(platform: Platform, mode: TdxMode) -> Vec<String> {
    let mut v: Vec<&str> = Vec::new();
    match (platform, mode) {
        (Platform::Mock, _) => v.push(
            "anything about hardware, firmware or boot: this is mock evidence from a software signer",
        ),
        (Platform::GcpSnp, _) => {
            v.push("Google's host behaves honestly: the vTPM (boot PCRs, ledger PCR 8, quote) is host-managed (assumption)");
            v.push("that the SNP report and the vTPM quote come from the same VM by hardware: the binding is made by guest code");
            v.push("the launch firmware against Google's signed endorsement: the documented recording takes the PCR 0 and 2 reference values from a first boot");
            v.push("revocation of AMD or Google certificates (no CRL is checked)");
        }
        (Platform::GcpTdx, TdxMode::Legacy) => {
            v.push("Google's host behaves honestly: the vTPM (boot PCRs, ledger PCR 8, quote) is host-managed (assumption); the ledger is kept in the vTPM, not in a TDX RTMR");
            v.push("that the TDX quote and the vTPM quote come from the same VM by hardware: the binding is made by guest code");
            v.push("the launch firmware against Google's signed endorsement: the documented recording takes the MRTD and PCR 0 reference values from a first boot");
            v.push("the TDX runtime measurement registers RTMR0 to RTMR3: they are reported, not appraised (RTMR0 holds ACPI tables the host supplies)");
            v.push("that the TDX quote comes from the GCE instance the AK certificate names: the quote carries no instance identity, and MRCONFIGID, MROWNER and MROWNERCONFIG are not checked");
            v.push("revocation of Google certificates (no CRL is checked for the vTPM AK chain)");
        }
        (Platform::GcpTdx, TdxMode::TdAndVtpm) => {
            v.push("Google's host behaves honestly: the vTPM (boot PCRs, ledger PCR 8, quote) is host-managed (assumption); the ledger is kept in the vTPM, not in a TDX RTMR");
            v.push("that the TDX quote and the vTPM quote come from the same VM by hardware: the binding is made by guest code");
            v.push(TDX_ENDORSEMENT);
            v.push("RTMR0's host-supplied TD HOB, ACPI tables and boot variables beyond equality with recorded digests (the ACPI AML is not inspected)");
            v.push("that MROWNER's instance identity is genuine: Google's host sets it; it equals the AK certificate's");
            v.push("revocation of Google certificates (no CRL is checked for the vTPM AK chain)");
            v.push(RTMR_PROVENANCE);
        }
        (Platform::GcpTdx, TdxMode::Td) => {
            v.push("that earlier ledger events were not rewritten: the ledger is bound by REPORTDATA at evidence time, not by an extend-only register (RTMR3 needs Linux 6.16 or later), and on Linux 6.12 any guest root process can request a quote with any REPORTDATA");
            v.push("that this ledger is the first of the boot: boot_id is attestd's random value, and the vTPM PCR 8 start check is not relied on");
            v.push("that the TD runs on Google Cloud, or which instance: MROWNER is host-set, and Google's TDVF and its host inputs can be reproduced on other TDX hardware");
            v.push("host-supplied inputs beyond digest equality: RTMR0's TD HOB, ACPI tables and boot variables, the TD attributes and XFAM are compared with recorded values (the ACPI AML is not inspected), and the UEFI variable store is host-backed");
            v.push(TDX_ENDORSEMENT);
            v.push("measurements that exist only in the vTPM: the PCR 11 boot phases (systemd-pcrphase 'ready'), the PCR 12 and 13 addon events, and PCR 9");
            v.push(RTMR_PROVENANCE);
            v.push("attacks that extract Intel attestation keys: a TD-anchored appraisal has no second root");
        }
    }
    let golden: Vec<String> = GOLDEN_PCRS.iter().map(u8::to_string).collect();
    let golden = golden.join(", ");
    let recording = match (platform, mode) {
        (Platform::GcpSnp, _) => {
            "; the documented recording (record-golden.sh) records PCRs 4, 7, 12 and 13 only if they equal the values computed from the build, and takes PCRs 0, 2 and 11 from a first boot on trust (TOFU)"
        }
        (Platform::GcpTdx, TdxMode::Legacy) => {
            "; the documented recording (record-golden.sh) records PCRs 2 (the GPT and the UKI), 7, 12 and 13 only if they equal the values computed from the build, and takes PCRs 0, 4 and 11 and the MRTD from a first boot on trust (TOFU)"
        }
        (Platform::GcpTdx, TdxMode::TdAndVtpm | TdxMode::Td) => {
            "; the documented recording (record-golden.sh) records PCRs 2 (the GPT and the UKI), 7, 12 and 13 only if they equal the values computed from the build, and takes PCRs 0, 4 and 11 from a first boot on trust (TOFU)"
        }
        (Platform::Mock, _) => "",
    };
    let provenance = format!(
        "how the golden PCR values ({golden}) were obtained: the verifier compares the release manifest's values and does not verify their provenance{recording}"
    );
    v.push(&provenance);
    v.extend([
        "the agent's behavior, and what it does with data sent to it, including data sent through allowed egress",
        "that the policy is in force inside the agent process: the verifier compares the effective policy OpenShell reports with the owner-admitted one, but cannot observe the supervisor's enforcement (the policy hash is reported, not recomputed)",
        "the content of network rules that providers add: they come from the release's provider profiles and are listed, not checked",
        "who answers for a destination written as an IP address: a destination named by host name is reached only through TLS that validates the server against the web roots (receiver binding), but one written as an IP address is bound to no receiver, so whoever controls routing may answer for it",
        "credential use: credentials are not read back before release, and OpenShell's credential injection over plaintext HTTP to a destination written as an IP address is not fixed",
        "the closing step against TCB bugs: OpenShell has no single-deployment mode, and root-level bugs in the kernel, Docker, OpenShell or vopenshell break it",
        "the endpoint process holds the TLS private key (network-facing)",
        "an AppArmor profile for the workload: the appliance runs it AppArmor-unconfined (Docker's default seccomp profile, no-new-privileges, no capabilities and no network still apply)",
        "physical attacks, side channels and availability",
        "anything after evidence time",
    ]);
    v.into_iter().map(String::from).collect()
}

/// gcp-tdx with RTMR references: the launch firmware item of
/// [`not_proven`].
const TDX_ENDORSEMENT: &str = "Google's signed launch endorsement: MRTD and RTMR0's CFV are computed from Google's published TDVF binary, whose endorsement is not checked, and the documented recording takes the PCR 0 reference value from a first boot";

/// gcp-tdx with RTMR references: the provenance item of [`not_proven`].
const RTMR_PROVENANCE: &str = "how the RTMR reference values were obtained: RTMR1, RTMR2 and RTMR0's Secure Boot events are predicted by the documented build, MRTD and the CFV computed from Google's binary, and RTMR0's host entries recorded; the verifier compares them and does not verify their provenance";

/// How the core places the claims of one platform group (P1 to P4, and
/// the profile's S1 claims).
#[derive(Debug, Clone, Copy)]
struct GroupShape {
    /// Base ids of the profile claims the group takes.
    take: &'static [&'static str],
    /// The NOT CHECKED claim added when the profile did not run (rd could
    /// not be recomputed), if any.
    placeholder: Option<&'static str>,
    /// Ids the profile must produce when it runs; each one missing gets a
    /// NOT CHECKED claim, and so does each one produced only as INFO
    /// (unless listed in `info_ok`).
    required: &'static [&'static str],
    /// Required ids that are INFO by design (reported, never appraised).
    info_ok: &'static [&'static str],
    /// Title of a NOT CHECKED placeholder.
    title: &'static str,
    /// Roots of the group claim.
    roots: &'static [&'static str],
    /// Assumptions of the group claim (on P2 also those of the ledger
    /// anchor claim; on S1 also those of `boot.release_id`).
    assume: &'static [&'static str],
}

/// What the claim tree looks like on one platform. Built only by
/// [`shape`], an exhaustive match, so a new platform (or gcp-tdx mode) must
/// state its own.
#[derive(Debug, Clone, Copy)]
struct PlatformShape {
    /// The mock platform (refused without `--allow-mock`).
    mock: bool,
    p1: GroupShape,
    p2: GroupShape,
    p3: GroupShape,
    p4: GroupShape,
    /// S1: the profile's claims (the RTMRs of gcp-tdx with RTMR
    /// references), after `boot.golden_pcrs` and `boot.release_id`.
    s1: GroupShape,
    /// Title of P3.
    p3_title: &'static str,
    /// Assumptions of the claims that depend on the verified PCRs and the
    /// anchored ledger (P4, S1, D1, W1, W2, F1).
    dep_assume: &'static [&'static str],
    /// Roots of F1.
    f1_roots: &'static [&'static str],
}

const P1_TITLE: &str = "Hardware evidence";
const P2_TITLE: &str = "Hardware evidence binds rd";
const P3_TITLE: &str = "Machine identity";
const P4_TITLE: &str = "Launch measurement";
const S1_TITLE: &str = "System image";

/// The title of P3 on every platform but a TD-anchored gcp-tdx appraisal.
const P3_TOP_TITLE: &str = "P3 Machine identity: Google-endorsed vTPM of a named GCE instance";

/// The title of P3 in a TD-anchored appraisal ([`TdxMode::Td`]).
const P3_TOP_TITLE_TD: &str = "P3 Machine identity: the GCE instance the TD quote's MROWNER names (set by the host), with the vTPM's AK certificate as corroboration";

/// The detail of an INFO-only P3 in a TD-anchored appraisal.
const P3_INFO_TD: &str = "no machine identity is required in a TD-anchored appraisal: no instance is expected, and the vTPM's AK certificate only corroborates";

/// S1 without profile claims (every platform but gcp-tdx with RTMR
/// references), with its assumptions.
const fn s1_plain(assume: &'static [&'static str]) -> GroupShape {
    GroupShape {
        take: &[],
        placeholder: None,
        required: &[],
        info_ok: &[],
        title: S1_TITLE,
        roots: &[roots::PUB],
        assume,
    }
}

/// gcp-tdx P1 (every mode).
const TDX_P1: GroupShape = GroupShape {
    take: &[ids::PLATFORM_TDX],
    placeholder: Some(ids::PLATFORM_TDX),
    required: &[ids::PLATFORM_TDX],
    info_ok: &[],
    title: P1_TITLE,
    roots: &[roots::HW, roots::LOC],
    assume: &[],
};

/// gcp-tdx P2 with both anchors ([`TdxMode::Legacy`] and
/// [`TdxMode::TdAndVtpm`]).
const TDX_P2: GroupShape = GroupShape {
    take: &[ids::PLATFORM_TDX_BINDING, ids::PLATFORM_QUOTE],
    placeholder: Some(ids::PLATFORM_QUOTE),
    required: &[ids::PLATFORM_TDX_BINDING, ids::PLATFORM_QUOTE],
    info_ok: &[],
    title: P2_TITLE,
    roots: &[roots::HW, roots::PRB],
    assume: &[assumptions::GOOGLE_HOST, assumptions::TDX_GUEST_BINDING],
};

/// gcp-tdx S1 profile claims (the RTMR modes).
const TDX_RTMR_S1_TAKE: &[&str] = &[
    ids::BOOT_TDX_RTMR1,
    ids::BOOT_TDX_RTMR2,
    ids::BOOT_TDX_RTMR3,
];

/// gcp-tdx P4 profile claims (the RTMR modes).
const TDX_RTMR_P4_TAKE: &[&str] = &[ids::BOOT_TDX_MRTD, ids::BOOT_TDX_RTMR0, ids::BOOT_TDX_CCEL];

/// The shape of the claim tree on `platform` in gcp-tdx `mode` (always
/// [`TdxMode::Legacy`] on the other platforms).
fn shape(platform: Platform, mode: TdxMode) -> PlatformShape {
    match (platform, mode) {
        (Platform::Mock, _) => PlatformShape {
            mock: true,
            p1: GroupShape {
                take: &[ids::PLATFORM_MOCK],
                placeholder: Some(ids::PLATFORM_MOCK),
                required: &[ids::PLATFORM_MOCK],
                info_ok: &[],
                title: P1_TITLE,
                roots: &[roots::LOC],
                assume: &[assumptions::MOCK],
            },
            p2: GroupShape {
                take: &[ids::PLATFORM_MOCK_REPORT_DATA, ids::PLATFORM_MOCK_QUOTE],
                placeholder: Some(ids::PLATFORM_MOCK_QUOTE),
                required: &[ids::PLATFORM_MOCK_REPORT_DATA, ids::PLATFORM_MOCK_QUOTE],
                info_ok: &[],
                title: P2_TITLE,
                roots: &[roots::LOC],
                assume: &[assumptions::MOCK],
            },
            p3: GroupShape {
                take: &[ids::PLATFORM_MOCK_IDENTITY],
                placeholder: Some(ids::PLATFORM_MOCK_IDENTITY),
                required: &[ids::PLATFORM_MOCK_IDENTITY],
                info_ok: &[ids::PLATFORM_MOCK_IDENTITY],
                title: P3_TITLE,
                roots: &[roots::LOC],
                assume: &[assumptions::MOCK],
            },
            p4: GroupShape {
                take: &[],
                placeholder: None,
                required: &[],
                info_ok: &[],
                title: P4_TITLE,
                roots: &[roots::PUB],
                assume: &[assumptions::MOCK, assumptions::FIRMWARE_REFERENCES],
            },
            s1: s1_plain(&[assumptions::MOCK, assumptions::GOLDEN_REFERENCES]),
            p3_title: P3_TOP_TITLE,
            dep_assume: &[assumptions::MOCK],
            f1_roots: &[roots::LOC],
        },
        (Platform::GcpSnp, _) => PlatformShape {
            mock: false,
            p1: GroupShape {
                take: &[ids::PLATFORM_SNP],
                placeholder: Some(ids::PLATFORM_SNP),
                required: &[ids::PLATFORM_SNP],
                info_ok: &[],
                title: P1_TITLE,
                roots: &[roots::HW, roots::LOC],
                assume: &[],
            },
            p2: GroupShape {
                take: &[ids::PLATFORM_SNP_BINDING, ids::PLATFORM_QUOTE],
                placeholder: Some(ids::PLATFORM_QUOTE),
                required: &[ids::PLATFORM_SNP_BINDING, ids::PLATFORM_QUOTE],
                info_ok: &[],
                title: P2_TITLE,
                roots: &[roots::HW, roots::PRB],
                assume: &[assumptions::GOOGLE_HOST, assumptions::SNP_GUEST_BINDING],
            },
            p3: GroupShape {
                take: &[ids::PLATFORM_AK_CERT],
                placeholder: Some(ids::PLATFORM_AK_CERT),
                required: &[ids::PLATFORM_AK_CERT],
                info_ok: &[],
                title: P3_TITLE,
                roots: &[roots::PRA],
                assume: &[assumptions::GOOGLE_AK_CA],
            },
            p4: GroupShape {
                take: &[ids::BOOT_SNP_MEASUREMENT],
                placeholder: None,
                required: &[ids::BOOT_SNP_MEASUREMENT],
                info_ok: &[ids::BOOT_SNP_MEASUREMENT],
                title: P4_TITLE,
                roots: &[roots::PUB],
                assume: &[assumptions::GOOGLE_HOST, assumptions::FIRMWARE_REFERENCES],
            },
            s1: s1_plain(&[assumptions::GOOGLE_HOST, assumptions::GOLDEN_REFERENCES]),
            p3_title: P3_TOP_TITLE,
            dep_assume: &[assumptions::GOOGLE_HOST],
            f1_roots: &[roots::LOC, roots::HW, roots::PRB],
        },
        (Platform::GcpTdx, TdxMode::Legacy) => PlatformShape {
            mock: false,
            p1: TDX_P1,
            p2: TDX_P2,
            p3: GroupShape {
                take: &[ids::PLATFORM_AK_CERT],
                placeholder: Some(ids::PLATFORM_AK_CERT),
                required: &[ids::PLATFORM_AK_CERT],
                info_ok: &[],
                title: P3_TITLE,
                roots: &[roots::PRA],
                assume: &[assumptions::GOOGLE_AK_CA],
            },
            p4: GroupShape {
                take: &[ids::BOOT_TDX_MRTD],
                placeholder: None,
                required: &[ids::BOOT_TDX_MRTD],
                info_ok: &[],
                title: P4_TITLE,
                roots: &[roots::HW, roots::PUB],
                assume: &[
                    assumptions::GOOGLE_HOST,
                    assumptions::FIRMWARE_REFERENCES,
                    assumptions::MRTD_TOFU,
                ],
            },
            s1: s1_plain(&[assumptions::GOOGLE_HOST, assumptions::GOLDEN_REFERENCES]),
            p3_title: P3_TOP_TITLE,
            dep_assume: &[assumptions::GOOGLE_HOST],
            f1_roots: &[roots::LOC, roots::HW, roots::PRB],
        },
        // Today's gcp-tdx tree plus the required RTMR claims and MROWNER:
        // image identity holds if either Intel's quote or Google's vTPM is
        // sound, and the ledger needs both anchors.
        (Platform::GcpTdx, TdxMode::TdAndVtpm) => PlatformShape {
            mock: false,
            p1: TDX_P1,
            p2: TDX_P2,
            p3: GroupShape {
                take: &[ids::PLATFORM_AK_CERT, ids::PLATFORM_TDX_MROWNER],
                placeholder: Some(ids::PLATFORM_AK_CERT),
                required: &[ids::PLATFORM_AK_CERT],
                info_ok: &[],
                title: P3_TITLE,
                roots: &[roots::PRA],
                assume: &[assumptions::GOOGLE_AK_CA],
            },
            p4: GroupShape {
                take: TDX_RTMR_P4_TAKE,
                placeholder: None,
                required: &[ids::BOOT_TDX_MRTD, ids::BOOT_TDX_RTMR0],
                info_ok: &[],
                title: P4_TITLE,
                roots: &[roots::HW, roots::PUB],
                assume: &[
                    assumptions::GOOGLE_HOST,
                    assumptions::FIRMWARE_REFERENCES,
                    assumptions::FIRMWARE_COMPUTED,
                    assumptions::RTMR0_HOSTS,
                ],
            },
            s1: GroupShape {
                take: TDX_RTMR_S1_TAKE,
                placeholder: None,
                required: TDX_RTMR_S1_TAKE,
                info_ok: &[],
                title: S1_TITLE,
                roots: &[roots::HW, roots::PUB],
                assume: &[
                    assumptions::GOOGLE_HOST,
                    assumptions::GOLDEN_REFERENCES,
                    assumptions::RTMR_PREDICTED,
                ],
            },
            p3_title: P3_TOP_TITLE,
            dep_assume: &[assumptions::GOOGLE_HOST],
            f1_roots: &[roots::LOC, roots::HW, roots::PRB],
        },
        // The TD quote alone: REPORTDATA anchors the ledger, the RTMRs and
        // MRTD identify the image; the vTPM claims corroborate.
        (Platform::GcpTdx, TdxMode::Td) => PlatformShape {
            mock: false,
            p1: TDX_P1,
            p2: GroupShape {
                take: &[ids::PLATFORM_TDX_BINDING, ids::PLATFORM_QUOTE],
                placeholder: Some(ids::PLATFORM_TDX_BINDING),
                required: &[ids::PLATFORM_TDX_BINDING],
                info_ok: &[],
                title: P2_TITLE,
                roots: &[roots::HW],
                assume: &[assumptions::TD_LEDGER],
            },
            p3: GroupShape {
                take: &[ids::PLATFORM_AK_CERT, ids::PLATFORM_TDX_MROWNER],
                placeholder: Some(ids::PLATFORM_TDX_MROWNER),
                required: &[],
                info_ok: &[],
                title: P3_TITLE,
                roots: &[roots::HW, roots::PRB],
                assume: &[assumptions::MROWNER_HOST],
            },
            p4: GroupShape {
                take: TDX_RTMR_P4_TAKE,
                placeholder: None,
                required: &[ids::BOOT_TDX_MRTD, ids::BOOT_TDX_RTMR0],
                info_ok: &[],
                title: P4_TITLE,
                roots: &[roots::HW, roots::PUB],
                assume: &[assumptions::FIRMWARE_COMPUTED, assumptions::RTMR0_HOSTS],
            },
            s1: GroupShape {
                take: TDX_RTMR_S1_TAKE,
                placeholder: None,
                required: TDX_RTMR_S1_TAKE,
                info_ok: &[],
                title: S1_TITLE,
                roots: &[roots::HW, roots::PUB],
                assume: &[assumptions::TD_LEDGER, assumptions::RTMR_PREDICTED],
            },
            p3_title: P3_TOP_TITLE_TD,
            dep_assume: &[assumptions::TD_LEDGER],
            f1_roots: &[roots::LOC, roots::HW],
        },
    }
}

/// The profile claims of one group: every claim of its ids; then, if
/// the profile did not run, its placeholder (NOT CHECKED because `why`);
/// if it ran, a NOT CHECKED claim for each required id it did not produce,
/// and a NOT CHECKED `<id>/required` claim for each required id it produced
/// only as INFO (except the ids INFO by design, `info_ok`), so a group can
/// never pass on INFO alone.
fn platform_group(
    placer: &mut Placer,
    group: &GroupShape,
    platform: Platform,
    ran: bool,
    why: &str,
) -> Vec<Claim> {
    let mut claims = placer.take_any(group.take);
    if !ran {
        if let Some(id) = group.placeholder {
            claims.push(not_checked(id, group.title, why));
        }
        return claims;
    }
    for &id in group.required {
        let of_id: Vec<Claim> = claims.iter().filter(|c| c.id == id).cloned().collect();
        if of_id.is_empty() {
            claims.push(Claim::not_checked(
                id,
                group.title,
                format!("the {platform} platform profile produced no {id} claim"),
            ));
        } else if aggregate(&of_id) == ClaimStatus::Info && !group.info_ok.contains(&id) {
            claims.push(Claim::not_checked(
                &format!("{id}/required"),
                group.title,
                format!(
                    "the {platform} platform profile reported {id} only as INFO; a required check must pass"
                ),
            ));
        }
    }
    claims
}

/// What a PASS does not prove for this ledger (anchored ledgers only): the
/// provisioning certificate's notAfter, and an admitted WebSocket route.
pub fn ledger_not_proven(view: &LedgerView) -> Vec<String> {
    let t = &view.tracker;
    let mut v = Vec::new();
    if let Some(g) = t.gateway_ready() {
        v.push(format!(
            "that admin access with the provisioning identity ends at its certificate's notAfter ({}, Unix seconds by the guest clock): {}; this matters for a credential copied before CLOSED, for example through a root compromise of the CVM",
            g.provision_cert_not_after,
            ids::NOT_AFTER_OPEN_CONNECTIONS
        ));
    }
    // A ledger with an ADMIT has OWNER_KEY, so the access mode is known.
    if let (true, Some(access)) = (admits_websocket(t), t.access()) {
        v.push(session_not_proven(access).into());
    }
    v
}

/// True if an admitted route accepts WebSocket sessions. Only such a ledger
/// gets the session texts of `access.mode` and of what a PASS does not
/// prove.
fn admits_websocket(t: &LedgerTracker) -> bool {
    t.request()
        .is_some_and(|r| r.sandbox.services.iter().any(|s| s.websocket))
}

/// How a WebSocket session is authorized in `access` mode (the `access.mode`
/// detail of a ledger that [`admits_websocket`]).
fn session_meaning(access: AccessMode) -> &'static str {
    match access {
        AccessMode::Restricted => {
            "a WebSocket session is authorized once, by the signature of a listed caller key on its upgrade request"
        }
        AccessMode::Public => "WebSocket sessions are unauthenticated, like calls",
    }
}

/// What a PASS does not prove about WebSocket sessions in `access` mode (a
/// ledger that [`admits_websocket`]): a session is verified once, at its
/// start, and authorized then by the signature on its upgrade request in
/// the signed modes, not at all in public mode ([`session_meaning`]).
fn session_not_proven(access: AccessMode) -> &'static str {
    match access {
        AccessMode::Restricted => {
            "what happens inside a WebSocket session after its upgrade: it is authorized and verified once, at its start"
        }
        AccessMode::Public => {
            "what happens inside a WebSocket session after its upgrade: it is unauthenticated, like calls, and verified once, at its start"
        }
    }
}

/// Worst status of a set of children (INFO children do not count).
fn aggregate(children: &[Claim]) -> ClaimStatus {
    let mut any = false;
    let mut worst = ClaimStatus::Pass;
    for c in children {
        if c.status == ClaimStatus::Info && c.children.is_empty() {
            continue;
        }
        any = true;
        worst = match (worst, c.worst()) {
            (ClaimStatus::Fail, _) | (_, ClaimStatus::Fail) => ClaimStatus::Fail,
            (ClaimStatus::NotChecked, _) | (_, ClaimStatus::NotChecked) => ClaimStatus::NotChecked,
            _ => ClaimStatus::Pass,
        };
    }
    if any { worst } else { ClaimStatus::Info }
}

/// A claim whose status is the worst of its children's (INFO children do
/// not count), with a detail naming the failing or unchecked children. The
/// top-level claims are built this way.
fn group_claim(id: &str, title: &str, children: Vec<Claim>) -> Claim {
    let status = aggregate(&children);
    let detail = match status {
        ClaimStatus::Pass => format!(
            "{} check(s) passed",
            children
                .iter()
                .filter(|c| c.status != ClaimStatus::Info)
                .count()
        ),
        ClaimStatus::Info => "not applicable at this stage".to_string(),
        ClaimStatus::Fail | ClaimStatus::NotChecked => {
            let bad: Vec<&str> = children
                .iter()
                .filter(|c| c.worst() == status)
                .map(|c| c.id.as_str())
                .collect();
            let word = if status == ClaimStatus::Fail {
                "failed"
            } else {
                "not checked"
            };
            format!("{word}: {}", bad.join(", "))
        }
    };
    Claim::new(id, title, status, detail).with_children(children)
}

/// Builds a top-level claim from its children.
fn top(id: &str, title: &str, children: Vec<Claim>, roots: &[&str], assumptions: &[&str]) -> Claim {
    group_claim(id, title, children)
        .with_roots(roots)
        .with_assumptions(assumptions)
}

fn not_checked(id: &str, title: &str, why: &str) -> Claim {
    Claim::not_checked(id, title, format!("prerequisite failed: {why}"))
}

fn info(id: &str, title: &str, detail: impl Into<String>) -> Claim {
    Claim::new(id, title, ClaimStatus::Info, detail)
}

/// Claims produced by a module, placed into the tree by position: a group
/// takes every claim of an id, each claim at most once, and the safety net
/// keeps every claim no group took. Two claims with the same id are both
/// placed (the duplicate then fails `tree.unique_ids`), never one dropped.
struct Placer {
    claims: Vec<Claim>,
    taken: Vec<bool>,
}

impl Placer {
    fn new(claims: Vec<Claim>) -> Self {
        let taken = vec![false; claims.len()];
        Self { claims, taken }
    }

    /// Every claim not taken yet whose id is one of `ids`, in order.
    fn take_any(&mut self, ids: &[&str]) -> Vec<Claim> {
        let mut out = Vec::new();
        for (c, taken) in self.claims.iter().zip(self.taken.iter_mut()) {
            if !*taken && ids.contains(&c.id.as_str()) {
                *taken = true;
                out.push(c.clone());
            }
        }
        out
    }

    /// Every claim not taken yet whose id is `id`, in order.
    fn take(&mut self, id: &str) -> Vec<Claim> {
        self.take_any(&[id])
    }

    /// Like [`Placer::take`], or one NOT CHECKED claim `id` if there is
    /// none (the runtime did not run because `why`).
    fn take_or(&mut self, id: &str, title: &str, why: &str) -> Vec<Claim> {
        let got = self.take(id);
        if got.is_empty() {
            vec![not_checked(id, title, why)]
        } else {
            got
        }
    }

    /// Every claim no group took, in order.
    fn rest(self) -> Vec<Claim> {
        self.claims
            .into_iter()
            .zip(self.taken)
            .filter(|(_, taken)| !taken)
            .map(|(c, _)| c)
            .collect()
    }
}

/// Compares the verified PCRs with the manifest for `indices`.
fn compare_pcrs(
    verified: &BTreeMap<u8, Digest32>,
    golden: &BTreeMap<u8, Digest32>,
    indices: &[u8],
) -> Result<String, String> {
    let mut bad = Vec::new();
    for i in indices {
        let want = golden
            .get(i)
            .ok_or_else(|| format!("the manifest pins no PCR {i}"))?;
        match verified.get(i) {
            Some(have) if bool::from(have.0.ct_eq(&want.0)) => {}
            Some(have) => bad.push(format!("PCR {i} is {have}, expected {want}")),
            None => bad.push(format!("PCR {i} is not in the signed selection")),
        }
    }
    if bad.is_empty() {
        Ok(format!("PCRs {indices:?} equal the manifest"))
    } else {
        Err(bad.join("; "))
    }
}

/// What `/agent/*` authorization means in `access` mode.
fn access_meaning(access: AccessMode) -> &'static str {
    match access {
        AccessMode::Restricted => {
            "/agent/* calls and sessions need the signature of a caller key the deployment lists; the owner key may call only if listed"
        }
        AccessMode::Public => {
            "/agent/* calls carry no signature: anyone who reaches the endpoint may call the agents"
        }
    }
}

/// `access.mode`: OWNER_KEY records the expected access mode (the admitted
/// request names it; the ledger tracker enforced that at replay).
fn access_mode_claim(anchored: &Result<&LedgerView, String>, req: &RequestContext) -> Claim {
    let title = "The access mode recorded at boot is the one you expect";
    match anchored {
        Err(why) => not_checked(ids::ACCESS_MODE, title, why),
        Ok(v) => match v.tracker.access() {
            None => Claim::fail(ids::ACCESS_MODE, title, "no OWNER_KEY event"),
            Some(a) if a != req.expected_access => Claim::fail(
                ids::ACCESS_MODE,
                title,
                format!(
                    "OWNER_KEY records access mode {a}, you expect {}",
                    req.expected_access
                ),
            ),
            Some(a) => Claim::pass(
                ids::ACCESS_MODE,
                title,
                format!(
                    "access mode {a} recorded in OWNER_KEY before the deployment, which must name it; {}{}",
                    access_meaning(a),
                    if admits_websocket(&v.tracker) {
                        format!("; {}", session_meaning(a))
                    } else {
                        String::new()
                    }
                ),
            ),
        },
    }
}

/// `access.callers`: the callers of the deployment (once CLOSED is
/// recorded), in restricted mode everyone who may call, checked against the
/// caller's expectations. PASS in restricted mode, INFO in public mode when
/// nothing is expected.
fn access_callers_claim(anchored: &Result<&LedgerView, String>, policy: &LocalPolicy) -> Claim {
    let title = "Who may call the agents: the listed callers";
    let v = match anchored {
        Err(why) => return not_checked(ids::ACCESS_CALLERS, title, why),
        Ok(v) => v,
    };
    let t = &v.tracker;
    let (Some(access), Some(owner)) = (t.access(), t.owner_pubkey()) else {
        return Claim::fail(ids::ACCESS_CALLERS, title, "no OWNER_KEY event");
    };
    let callers = t.callers();
    let have: BTreeSet<[u8; 32]> = callers.iter().copied().collect();
    let mut problems = Vec::new();
    if let Some(expected) = &policy.expected_callers
        && &have != expected
    {
        let b64 = |set: Vec<&[u8; 32]>| -> Vec<String> {
            set.into_iter().map(|k| b64_encode(k)).collect()
        };
        problems.push(format!(
            "the callers differ from your expected set (missing {:?}, unexpected {:?})",
            b64(expected.difference(&have).collect()),
            b64(have.difference(expected).collect())
        ));
    }
    let per_caller = t.is_per_caller();
    if policy.expect_per_caller && !per_caller {
        problems.push(
            "you expect per-caller isolation, but the deployment has one sandbox that every caller reaches"
                .to_string(),
        );
    }
    if let Some(key) = &policy.caller_pubkey {
        let accepted = match access {
            AccessMode::Restricted => t.call_key_allowed(key),
            AccessMode::Public => true,
        };
        if !accepted {
            problems.push(format!(
                "your caller key {} is not accepted in {access} mode",
                b64_encode(key)
            ));
        }
    }
    // The callers of a deployment in progress are not effective until it
    // is closed.
    let pending: Vec<String> = if t.phase().is_deploying() {
        t.request()
            .into_iter()
            .flat_map(|r| &r.callers)
            .map(|c| b64_encode(c.as_slice()))
            .collect()
    } else {
        Vec::new()
    };
    let owner_listed = callers.contains(&owner);
    // Per-caller isolation: the mapping is fixed by the signed request (its
    // callers' order) and so verified here; whether the sandboxes are
    // isolated from each other is not something the evidence shows.
    let mapping = if per_caller && t.is_closed() {
        let pairs: Vec<String> = callers
            .iter()
            .map(|k| {
                format!(
                    "{} -> {}",
                    b64_encode(k),
                    t.sandbox_of(k).unwrap_or_default()
                )
            })
            .collect();
        let yours = policy
            .caller_pubkey
            .as_ref()
            .and_then(|k| t.sandbox_of(k))
            .map(|s| format!("; your key's sandbox is {s}"))
            .unwrap_or_default();
        format!(
            "; per-caller isolation: each caller key is routed only to its own sandbox, as the signed request fixes ({}){yours}; this report verifies that mapping, not the isolation between the sandboxes, which rests on OpenShell's sandbox boundary and is not shown by the evidence; the sandboxes share the provider, its destinations and the VM",
            pairs.join(", ")
        )
    } else {
        String::new()
    };
    let detail = match access {
        AccessMode::Public => {
            "public mode: calls carry no signature; anyone who reaches the endpoint may call the serving sandbox".to_string()
        }
        AccessMode::Restricted => format!(
            "restricted mode: exactly these {} caller key(s) of the closed deployment may call the serving sandbox{}; the owner key {} {}; keys cannot be revoked before reboot{}",
            callers.len(),
            if callers.is_empty() {
                String::new()
            } else {
                format!(
                    ": {}",
                    callers
                        .iter()
                        .map(|k| b64_encode(k))
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            },
            b64_encode(&owner),
            if owner_listed {
                "is one of them"
            } else {
                "is not one of them and may not call"
            },
            if pending.is_empty() {
                String::new()
            } else {
                format!(
                    "; not effective until the deployment is closed: {}",
                    pending.join(", ")
                )
            }
        ) + &mapping,
    };
    if !problems.is_empty() {
        return Claim::fail(
            ids::ACCESS_CALLERS,
            title,
            format!("{}; {detail}", problems.join("; ")),
        );
    }
    let expected = policy.expected_callers.is_some()
        || policy.caller_pubkey.is_some()
        || policy.expect_per_caller;
    if expected {
        Claim::pass(
            ids::ACCESS_CALLERS,
            title,
            format!("{detail} (as you expect)"),
        )
    } else if access == AccessMode::Restricted {
        Claim::pass(ids::ACCESS_CALLERS, title, detail)
    } else {
        info(ids::ACCESS_CALLERS, title, detail)
    }
}

/// Why the local policy's gcp-tdx RTMR settings cannot apply (each fails
/// `evidence.shape`, never silently ignored): a TDX anchor, host
/// references or an expected instance without a gcp-tdx manifest with RTMR
/// references; host references that do not form a valid set with the
/// manifest's (unique labels, at most 64 candidates); an invalid expected
/// instance.
fn tdx_policy_problems(
    mode: TdxMode,
    reference: &ReleaseManifest,
    policy: &LocalPolicy,
) -> Vec<String> {
    let mut v = Vec::new();
    if !mode.appraises_rtmrs() {
        const NEEDS: &str = "a gcp-tdx release manifest with RTMR references";
        if let Some(a) = policy.tdx_anchor {
            v.push(format!(
                "the local policy sets the TDX anchor {a}, which needs {NEEDS}"
            ));
        }
        if !policy.tdx_host_references.is_empty() {
            v.push(format!(
                "the local policy adds TDX host references ({}), which need {NEEDS}",
                policy.tdx_host_references.len()
            ));
        }
        if let Some(i) = &policy.expected_gce_instance {
            v.push(format!(
                "the local policy expects the GCE instance {i}, which needs {NEEDS}"
            ));
        }
        return v;
    }
    if !policy.tdx_host_references.is_empty()
        && let Some(rtmr0) = reference.tdx.as_ref().and_then(|t| t.rtmr0.as_ref())
        && let Err(e) = validate_tdx_hosts(rtmr0.hosts.iter().chain(&policy.tdx_host_references))
    {
        v.push(format!(
            "the local TDX host references with the manifest's hosts: {e}"
        ));
    }
    if let Some(i) = &policy.expected_gce_instance
        && let Err(e) = i.validate()
    {
        v.push(format!("the expected GCE instance: {e}"));
    }
    v
}

/// The ledger's anchor in `mode` (the ledger replays and names this
/// platform): [`TdxMode::Legacy`], a verified PCR 8 equal to the head;
/// [`TdxMode::TdAndVtpm`], that and a verified REPORTDATA that binds rd;
/// [`TdxMode::Td`], the verified REPORTDATA, and no verified PCR 8 that
/// contradicts the head.
fn anchor<'a>(
    mode: TdxMode,
    v: &'a LedgerView,
    pcr8: Option<&Digest32>,
    td: Option<TdBinding>,
) -> Result<&'a LedgerView, String> {
    let head_is = |p: &Digest32| bool::from(p.0.ct_eq(&v.outcome.head.0));
    let by_pcr8 = match pcr8 {
        Some(p) if head_is(p) => Ok(()),
        Some(_) => Err("the ledger does not replay to the quoted PCR 8"),
        None => Err("no verified PCR 8 anchors the ledger"),
    };
    let by_report_data = match td {
        Some(TdBinding::Bound) => Ok(()),
        Some(TdBinding::Differs) => Err("REPORTDATA does not bind the replayed ledger"),
        Some(TdBinding::MatchesUnverified) => {
            Err("the TDX quote was not verified, so REPORTDATA does not anchor the ledger")
        }
        None => Err("no TDX quote binds the ledger"),
    };
    match mode {
        TdxMode::Legacy => by_pcr8,
        TdxMode::TdAndVtpm => by_pcr8.and(by_report_data),
        TdxMode::Td => match pcr8 {
            Some(p) if !head_is(p) => Err("the vTPM contradicts the TD-bound ledger"),
            _ => by_report_data,
        },
    }
    .map(|()| v)
    .map_err(String::from)
}

/// `ledger.replay` with RTMR references: in [`TdxMode::TdAndVtpm`] the
/// ledger must replay to the verified PCR 8 and to the head the verified
/// REPORTDATA binds; in [`TdxMode::Td`] to the head REPORTDATA binds, and a
/// verified PCR 8 that differs FAILs ("the vTPM contradicts the TD-bound
/// ledger"). A REPORTDATA that matches in a quote that did not verify is
/// NOT CHECKED, so missing Intel collateral never anchors a ledger.
fn td_ledger_claim(
    mode: TdxMode,
    ledger: &Result<LedgerView, VerifyError>,
    platform: Platform,
    pcr8: Option<&Digest32>,
    td: Option<TdBinding>,
) -> Claim {
    let (title, roots): (&str, &[&str]) = match mode {
        TdxMode::Td => (
            "Ledger replays from zero to the head bound in the TDX quote's REPORTDATA",
            &[roots::HW],
        ),
        _ => (
            "Ledger replays from zero to the quoted PCR 8 and to the head bound in the TDX quote's REPORTDATA",
            &[roots::PRB, roots::HW],
        ),
    };
    let id = ids::LEDGER_REPLAY;
    let claim = match ledger {
        Err(e) => Claim::fail(id, title, e.to_string()),
        Ok(v) if v.genesis.platform != platform => Claim::fail(
            id,
            title,
            format!(
                "GENESIS platform {} differs from the evidence platform",
                v.genesis.platform
            ),
        ),
        Ok(v) => {
            let (n, head) = (v.outcome.len, &v.outcome.head);
            let pcr8_equal = pcr8.map(|p| bool::from(p.0.ct_eq(&head.0)));
            let mut failures = Vec::new();
            if let (Some(p), Some(false)) = (pcr8, pcr8_equal) {
                failures.push(match mode {
                    TdxMode::Td => format!(
                        "the vTPM contradicts the TD-bound ledger: replayed head {head} differs from quoted PCR 8 {p}"
                    ),
                    _ => format!("replayed head {head} differs from quoted PCR 8 {p}"),
                });
            }
            if td == Some(TdBinding::Differs) {
                failures.push(format!(
                    "REPORTDATA does not equal rd recomputed from your nonce and the replayed ledger ({n} events, head {head})"
                ));
            }
            let progress = format!("phase {}", v.outcome.phase);
            if !failures.is_empty() {
                Claim::fail(id, title, failures.join("; "))
            } else if mode == TdxMode::TdAndVtpm && pcr8.is_none() {
                Claim::not_checked(
                    id,
                    title,
                    format!("{n} events replay to {head}, but no PCR 8 value was verified"),
                )
            } else {
                match (td, mode) {
                    (Some(TdBinding::Bound), TdxMode::Td) => Claim::pass(
                        id,
                        title,
                        format!(
                            "{n} events replay to {head} ({progress}); REPORTDATA binds (len, head); vTPM PCR 8: {}",
                            if pcr8_equal == Some(true) {
                                "equal"
                            } else {
                                "not verified"
                            }
                        ),
                    ),
                    (Some(TdBinding::Bound), _) => Claim::pass(
                        id,
                        title,
                        format!(
                            "{n} events replay to {head} = quoted PCR 8 ({progress}); REPORTDATA binds (len, head)"
                        ),
                    ),
                    (Some(TdBinding::MatchesUnverified), _) => Claim::not_checked(
                        id,
                        title,
                        format!(
                            "{n} events replay to {head}, and REPORTDATA matches, but the TDX quote was not verified"
                        ),
                    ),
                    (None | Some(TdBinding::Differs), _) => Claim::not_checked(
                        id,
                        title,
                        format!(
                            "{n} events replay to {head}, but no TDX quote that parses binds them"
                        ),
                    ),
                }
            }
        }
    };
    claim.with_roots(roots)
}

/// Appraises evidence. Pure and deterministic for a given input. The claim
/// tree records `input.claim_tree_version`.
pub fn appraise(input: &AppraisalInput<'_>) -> ClaimTree {
    let ev = input.evidence;
    let req = input.request;
    let platform = ev.platform;
    let mode = TdxMode::of(platform, input.reference, input.policy);
    let td_anchored = mode == TdxMode::Td;
    let shape = shape(platform, mode);
    let mut tree = ClaimTree::of_version(input.claim_tree_version, Some(platform), None);
    tree.not_proven = not_proven(platform, mode);

    // 1. Refuse mock evidence without --allow-mock, before anything else.
    if shape.mock && !input.policy.allow_mock {
        tree.push(
            Claim::fail(
                ids::PLATFORM_MOCK,
                "Mock platform evidence",
                "mock evidence is accepted only with --allow-mock",
            )
            .with_roots(&[roots::LOC])
            .with_assumptions(&[assumptions::MOCK]),
        );
        tree.finalize();
        return tree;
    }
    let mut malformed = Vec::new();
    if let Err(e) = ev.check_shape() {
        malformed.push(e.to_string());
    }
    if let Err(e) = input.reference.validate() {
        malformed.push(e.to_string());
    }
    if input.reference.platform != platform {
        malformed.push(format!(
            "the manifest is for {}, the evidence is from {platform}",
            input.reference.platform
        ));
    }
    malformed.extend(tdx_policy_problems(mode, input.reference, input.policy));
    if !malformed.is_empty() {
        tree.push(
            Claim::fail(
                ids::EVIDENCE_SHAPE,
                "Evidence bundle and release manifest are well-formed",
                malformed.join("; "),
            )
            .with_roots(&[roots::LOC]),
        );
        tree.finalize();
        return tree;
    }

    // Assumption sets.
    let p2_assume: Vec<&str> = shape.p2.assume.to_vec();
    let dep_assume: Vec<&str> = shape.dep_assume.to_vec();
    let with = |mut a: Vec<&'static str>, extra: &[&'static str]| {
        a.extend_from_slice(extra);
        a
    };

    // 2. Ledger.
    let ledger = replay_and_parse(&ev.ledger, &ev.boot_id);

    // 3. rd.
    let rd: Result<Digest64, String> = match &ledger {
        Ok(v) => expected_rd(ev, &req.nonce, v).map_err(|e| e.to_string()),
        Err(_) => Err("the ledger does not replay".into()),
    };

    // 4. Platform profile.
    let plat: Option<PlatformClaims> = rd.as_ref().ok().map(|rd| {
        appraise_platform(&PlatformInput {
            evidence: ev,
            expected_rd: rd,
            collateral: input.collateral,
            reference: input.reference,
            policy: input.policy,
            anchors: input.anchors,
            now_unix: input.now_unix,
            tdx_mode: mode,
        })
    });
    let verified_pcrs = plat.as_ref().and_then(|p| p.verified_pcrs.clone());
    let td_binding = plat.as_ref().and_then(|p| p.td_report_data);
    let mut plat_claims = Placer::new(plat.as_ref().map(|p| p.claims.clone()).unwrap_or_default());
    let rd_why = rd.as_ref().err().cloned().unwrap_or_default();
    let pcr8 = verified_pcrs.as_ref().and_then(|p| p.get(&LEDGER_PCR));

    // The ledger is anchored when it replays, names this platform, and its
    // head equals PCR 8 from the verified quote (in a gcp-tdx appraisal with
    // RTMR references also, or in a TD-anchored one only, when the verified
    // TD quote's REPORTDATA binds it). Claims that read ledger content are
    // NOT CHECKED otherwise.
    let anchored: Result<&LedgerView, String> = match &ledger {
        Err(_) => Err("the ledger does not replay".into()),
        Ok(v) if v.genesis.platform != platform => {
            Err("the ledger's GENESIS names another platform".into())
        }
        Ok(v) => anchor(mode, v, pcr8, td_binding),
    };
    if let Ok(v) = &anchored {
        tree.access = v.tracker.access();
        tree.not_proven.extend(ledger_not_proven(v));
    }

    let ran = plat.is_some();

    // P1: genuine TEE.
    let p1 = platform_group(&mut plat_claims, &shape.p1, platform, ran, &rd_why);
    tree.push(top(
        ids::P1,
        "P1 Genuine TEE: signed hardware evidence, debug off, TCB at the floor",
        p1,
        shape.p1.roots,
        shape.p1.assume,
    ));

    // P2: same VM, same boot.
    let mut p2 = platform_group(&mut plat_claims, &shape.p2, platform, ran, &rd_why);
    p2.push(match mode {
        TdxMode::Legacy => {
            let replay_title = "Ledger replays from zero to the quoted PCR 8";
            match &ledger {
                Err(e) => Claim::fail(ids::LEDGER_REPLAY, replay_title, e.to_string()),
                Ok(v) if v.genesis.platform != platform => Claim::fail(
                    ids::LEDGER_REPLAY,
                    replay_title,
                    format!(
                        "GENESIS platform {} differs from the evidence platform",
                        v.genesis.platform
                    ),
                ),
                Ok(v) => match pcr8 {
                    Some(pcr8) if bool::from(pcr8.0.ct_eq(&v.outcome.head.0)) => Claim::pass(
                        ids::LEDGER_REPLAY,
                        replay_title,
                        format!(
                            "{} events replay to {} = quoted PCR 8 (phase {})",
                            v.outcome.len, v.outcome.head, v.outcome.phase
                        ),
                    ),
                    Some(pcr8) => Claim::fail(
                        ids::LEDGER_REPLAY,
                        replay_title,
                        format!(
                            "replayed head {} differs from quoted PCR 8 {pcr8}",
                            v.outcome.head
                        ),
                    ),
                    None => Claim::not_checked(
                        ids::LEDGER_REPLAY,
                        replay_title,
                        format!(
                            "{} events replay to {}, but no PCR 8 value was verified",
                            v.outcome.len, v.outcome.head
                        ),
                    ),
                },
            }
            .with_roots(&[roots::PRB])
            .with_assumptions(&p2_assume)
        }
        TdxMode::TdAndVtpm | TdxMode::Td => {
            td_ledger_claim(mode, &ledger, platform, pcr8, td_binding).with_assumptions(&p2_assume)
        }
    });
    tree.push(top(
        ids::P2,
        "P2 Same boot: the report, the quote and the ledger describe this VM and boot",
        p2,
        shape.p2.roots,
        &p2_assume,
    ));

    // P3: machine identity.
    let p3 = platform_group(&mut plat_claims, &shape.p3, platform, ran, &rd_why);
    let mut p3 = top(ids::P3, shape.p3_title, p3, shape.p3.roots, shape.p3.assume);
    if td_anchored && p3.status == ClaimStatus::Info {
        p3.detail = P3_INFO_TD.into();
    }
    tree.push(p3);

    // P4: firmware. The vTPM's firmware PCRs corroborate in a TD-anchored
    // appraisal, which rests on MRTD and RTMR0.
    let fw_title = "Firmware PCRs 0 and 2 equal the release manifest";
    let firmware = match verified_pcrs.as_ref() {
        Some(p) => match compare_pcrs(p, &input.reference.golden_pcrs, &FIRMWARE_PCRS) {
            Ok(d) => Claim::pass(ids::BOOT_FIRMWARE, fw_title, d),
            Err(e) => Claim::fail(ids::BOOT_FIRMWARE, fw_title, e),
        },
        None => Claim::not_checked(ids::BOOT_FIRMWARE, fw_title, "no verified PCR values"),
    }
    .with_roots(&[roots::PUB]);
    let mut p4 = vec![if td_anchored {
        corroboration(
            firmware
                .with_assumptions(&[assumptions::GOOGLE_HOST, assumptions::FIRMWARE_REFERENCES]),
        )
    } else {
        firmware.with_assumptions(&with(
            dep_assume.clone(),
            &[assumptions::FIRMWARE_REFERENCES],
        ))
    }];
    p4.extend(platform_group(
        &mut plat_claims,
        &shape.p4,
        platform,
        ran,
        &rd_why,
    ));
    tree.push(top(
        ids::P4,
        "P4 Firmware: launch firmware matches the reference values",
        p4,
        shape.p4.roots,
        shape.p4.assume,
    ));

    // S1: system image. The golden PCRs corroborate in a TD-anchored
    // appraisal, which rests on the RTMRs.
    let s1_assume: Vec<&str> = shape.s1.assume.to_vec();
    let golden_title = "Boot PCRs equal the release manifest's golden values";
    let golden_indices: Vec<u8> = input.reference.golden_pcrs.keys().copied().collect();
    let release_title = "GENESIS records the manifest's release (dm-verity root)";
    let golden = match verified_pcrs.as_ref() {
        Some(p) => match compare_pcrs(p, &input.reference.golden_pcrs, &golden_indices) {
            Ok(d) => Claim::pass(ids::BOOT_GOLDEN_PCRS, golden_title, d),
            Err(e) => Claim::fail(ids::BOOT_GOLDEN_PCRS, golden_title, e),
        },
        None => Claim::not_checked(
            ids::BOOT_GOLDEN_PCRS,
            golden_title,
            "no verified PCR values",
        ),
    }
    .with_roots(&[roots::PUB]);
    let golden = if td_anchored {
        corroboration(
            golden.with_assumptions(&[assumptions::GOOGLE_HOST, assumptions::GOLDEN_REFERENCES]),
        )
    } else {
        golden.with_assumptions(&with(dep_assume.clone(), &[assumptions::GOLDEN_REFERENCES]))
    };
    let mut s1 = vec![
        golden,
        match &anchored {
            Err(why) => not_checked(ids::BOOT_RELEASE, release_title, why),
            Ok(v) if v.genesis.release_id == "unmeasured" => Claim::fail(
                ids::BOOT_RELEASE,
                release_title,
                "the image is unmeasured (no dm-verity root on the kernel command line)",
            ),
            Ok(v) if v.genesis.release_id != input.reference.release_id => Claim::fail(
                ids::BOOT_RELEASE,
                release_title,
                format!(
                    "GENESIS release {} is not the manifest's {}",
                    v.genesis.release_id, input.reference.release_id
                ),
            ),
            Ok(v) => Claim::pass(
                ids::BOOT_RELEASE,
                release_title,
                format!(
                    "release {} ({})",
                    v.genesis.release_id, input.reference.image_name
                ),
            ),
        }
        .with_roots(&[roots::PUB])
        .with_assumptions(&s1_assume),
    ];
    s1.extend(platform_group(
        &mut plat_claims,
        &shape.s1,
        platform,
        ran,
        &rd_why,
    ));
    tree.push(top(
        ids::S1,
        "S1 System image: this boot ran the release's measured image",
        s1,
        shape.s1.roots,
        &s1_assume,
    ));

    // Runtime claims, when the ledger is anchored.
    let runtime: Vec<Claim> = match &anchored {
        Ok(view) => openshell::appraise(&RuntimeInput {
            view,
            live: &ev.live,
            request: req,
            policy: input.policy,
            reference: input.reference,
        }),
        Err(_) => Vec::new(),
    };
    let mut rt = Placer::new(runtime);
    let why = anchored
        .as_ref()
        .err()
        .map_or("not produced", |e| e.as_str())
        .to_string();
    let deployed_stage = req.stage == Stage::Deployed;
    let assumed = |claims: Vec<Claim>, a: &[&str]| -> Vec<Claim> {
        claims.into_iter().map(|c| c.with_assumptions(a)).collect()
    };

    // D1: deployment.
    let owner_title = "OWNER_KEY equals your owner key";
    let mut d1 = vec![
        match &anchored {
            Err(why) => not_checked(ids::LEDGER_OWNER_KEY, owner_title, why),
            Ok(v) => match v.tracker.owner() {
                None => Claim::fail(ids::LEDGER_OWNER_KEY, owner_title, "no OWNER_KEY event"),
                Some(o)
                    if !bool::from(
                        o.owner_pubkey_b64
                            .as_slice()
                            .ct_eq(&req.expected_owner_pubkey),
                    ) =>
                {
                    Claim::fail(
                        ids::LEDGER_OWNER_KEY,
                        owner_title,
                        format!(
                            "OWNER_KEY {} is not your key {}",
                            hex::encode(o.owner_pubkey_b64.as_slice()),
                            hex::encode(req.expected_owner_pubkey)
                        ),
                    )
                }
                Some(o) => Claim::pass(
                    ids::LEDGER_OWNER_KEY,
                    owner_title,
                    format!(
                        "owner key {} recorded before the deployment",
                        hex::encode(o.owner_pubkey_b64.as_slice())
                    ),
                ),
            },
        }
        .with_roots(&[roots::OWN, roots::LOC])
        .with_assumptions(&dep_assume),
        access_mode_claim(&anchored, req)
            .with_roots(&[roots::OWN, roots::LOC])
            .with_assumptions(&dep_assume),
        access_callers_claim(&anchored, input.policy)
            .with_roots(&[roots::OWN, roots::LOC])
            .with_assumptions(&dep_assume),
    ];
    // At stage pre-deploy only the caller's expectations about the
    // deployment produce `deploy.admit`; it is placed, and NOT CHECKED when
    // the runtime did not run, never dropped.
    if deployed_stage || !input.policy.deployment_expectations().is_empty() {
        d1.extend(assumed(
            rt.take_or(ids::DEPLOY_ADMIT, "Deployment admitted", &why),
            &dep_assume,
        ));
    }
    tree.push(top(
        ids::D1,
        "D1 Deployment: owner-endorsed, recorded in the ledger before use",
        d1,
        &[roots::OWN, roots::LOC],
        &dep_assume,
    ));

    // W1: workload.
    let w1_assume = with(
        dep_assume.clone(),
        &[
            assumptions::POLICY_REPORTED,
            assumptions::PROVIDER_PROFILES,
            assumptions::POLICY_IN_PROCESS,
        ],
    );
    let w1_title = "W1 Workload: image, container configuration and accepted policy of the sandbox";
    let w1 = if deployed_stage {
        let mut w = Vec::new();
        for (id, title, _) in openshell::WORKLOAD_CHECKS {
            w.extend(assumed(rt.take_or(id, title, &why), &w1_assume));
        }
        top(
            ids::W1,
            w1_title,
            w,
            &[roots::PUB, roots::PRB, roots::LOC],
            &w1_assume,
        )
    } else {
        let mut w = top(
            ids::W1,
            w1_title,
            Vec::new(),
            &[roots::PUB, roots::PRB, roots::LOC],
            &w1_assume,
        );
        w.detail = "no workload before deploy (stage pre-deploy; W2's live.predeploy checks that no container runs)".into();
        w
    };
    tree.push(w1);

    // W2: stage and the closed deployment.
    let w2_assume = with(dep_assume.clone(), &[assumptions::CLOSE_TCB]);
    let stage_title = match req.stage {
        Stage::PreDeploy => "Ledger is at GATEWAY_READY, no FAULT (ready for your deploy)",
        Stage::Deployed => "The deployment is closed (CLOSED last), no FAULT",
    };
    let mut w2 = vec![
        match &anchored {
            Err(why) => not_checked(ids::LEDGER_STAGE, stage_title, why),
            Ok(v) => match check_stage(v, req.stage) {
                StageStatus::Ready(d) => Claim::pass(ids::LEDGER_STAGE, stage_title, d),
                StageStatus::NotReady(d) => Claim::not_checked(ids::LEDGER_STAGE, stage_title, d),
                StageStatus::Failed(d) => Claim::fail(ids::LEDGER_STAGE, stage_title, d),
            },
        }
        .with_roots(&[roots::PUB, roots::PRB])
        .with_assumptions(&w2_assume),
    ];
    let w2_checks: &[(&str, &str)] = if deployed_stage {
        &[
            (ids::GATEWAY_READY, "Gateway ready"),
            (ids::DEPLOY_CLOSED, "Deployment closed"),
            (ids::LIVE_MATCHES, "Nothing changed since read-back"),
        ]
    } else {
        &[
            (ids::GATEWAY_READY, "Gateway ready"),
            (ids::LIVE_PREDEPLOY, "Nothing runs before deploy"),
        ]
    };
    for (id, title) in w2_checks {
        w2.extend(assumed(rt.take_or(id, title, &why), &w2_assume));
    }
    let w2_title = match (req.stage, anchored.as_ref().ok().map(|v| &v.tracker)) {
        (Stage::PreDeploy, _) => "W2 Stage: provisioning is ready and nothing else happened",
        (Stage::Deployed, Some(t)) if t.phase().is_deploying() => {
            "W2 Closed: the deployment is in progress, so the closing step and live are not checked yet"
        }
        (Stage::Deployed, _) => {
            "W2 Closed: the provisioning identity destroyed, nothing changed since read-back"
        }
    };
    tree.push(top(
        ids::W2,
        w2_title,
        w2,
        &[roots::PUB, roots::PRB],
        &w2_assume,
    ));

    // F1: freshness and channel.
    let fresh_title = "Evidence answers your nonce (rd recomputed from it)";
    let channel_title = "This TLS connection's key is the attested endpoint key";
    let f1 = vec![
        match &rd {
            // The ledger replays, so rd fails on the caller's own inputs
            // (for example a nonce outside 16..=64 bytes): FAIL, not NOT CHECKED.
            Err(e) if ledger.is_ok() => Claim::fail(
                ids::FRESHNESS_NONCE,
                fresh_title,
                format!("rd cannot be recomputed: {e}"),
            ),
            Err(e) => not_checked(ids::FRESHNESS_NONCE, fresh_title, e),
            Ok(rd) if !bool::from(rd.0.ct_eq(&ev.rd.0)) => Claim::fail(
                ids::FRESHNESS_NONCE,
                fresh_title,
                "the bundle's rd differs from rd recomputed from your nonce (stale or replayed evidence)",
            ),
            Ok(rd) if ev.nonce_b64.as_slice() != req.nonce.as_slice() => Claim::fail(
                ids::FRESHNESS_NONCE,
                fresh_title,
                format!("rd {rd} matches, but the echoed nonce differs from yours"),
            ),
            Ok(rd) => Claim::pass(
                ids::FRESHNESS_NONCE,
                fresh_title,
                format!("rd {rd} binds your nonce, the boot, the AK, the endpoint key, live and the ledger"),
            ),
        }
        .with_roots(&[roots::LOC])
        .with_assumptions(&dep_assume),
        match &anchored {
            Err(why) => not_checked(ids::CHANNEL_ENDPOINT_KEY, channel_title, why),
            Ok(v) => {
                let ek = v.tracker.endpoint_spki_sha256();
                match (ek, req.tls_peer_spki_sha256) {
                    (None, _) => Claim::fail(ids::CHANNEL_ENDPOINT_KEY, channel_title, "no ENDPOINT_KEY event"),
                    (Some(ek), _) if !bool::from(ek.0.ct_eq(&ev.endpoint_spki_sha256.0)) => Claim::fail(
                        ids::CHANNEL_ENDPOINT_KEY,
                        channel_title,
                        "the bundle's endpoint key differs from ENDPOINT_KEY",
                    ),
                    (Some(_), None) => Claim::fail(
                        ids::CHANNEL_ENDPOINT_KEY,
                        channel_title,
                        "no TLS peer key was recorded (offline appraisal): the channel is not bound",
                    ),
                    (Some(ek), Some(peer)) if !bool::from(ek.0.ct_eq(&peer.0)) => Claim::fail(
                        ids::CHANNEL_ENDPOINT_KEY,
                        channel_title,
                        format!("TLS peer key {peer} is not the attested endpoint key {ek}"),
                    ),
                    (Some(ek), Some(_)) => Claim::pass(
                        ids::CHANNEL_ENDPOINT_KEY,
                        channel_title,
                        format!("TLS peer SPKI sha256 {ek} = ENDPOINT_KEY"),
                    ),
                }
            }
        }
        .with_roots(&[roots::LOC])
        .with_assumptions(&dep_assume),
    ];
    tree.push(top(
        ids::F1,
        "F1 Fresh: bound to your nonce and to this TLS connection",
        f1,
        shape.f1_roots,
        &dep_assume,
    ));

    place_unplaced(
        &mut tree,
        plat_claims.rest().into_iter().chain(rt.rest()).collect(),
    );
    tree.finalize();
    tree
}

/// The safety net: every platform or runtime claim that no group placed is
/// kept as its own top-level claim, never dropped. Then, since a duplicate
/// id could make a reader (or `ClaimTree::find`) see one claim and miss the
/// other, a tree in which an id occurs twice gets a FAIL `tree.unique_ids`.
pub(crate) fn place_unplaced(tree: &mut ClaimTree, unplaced: Vec<Claim>) {
    for c in unplaced {
        tree.push(c);
    }
    let duplicates = tree.duplicate_ids();
    if !duplicates.is_empty() {
        tree.push(
            Claim::fail(
                ids::TREE_UNIQUE_IDS,
                "Every claim id in the tree is unique",
                format!("duplicate claim ids: {}", duplicates.join(", ")),
            )
            .with_roots(&[roots::LOC]),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placer_takes_every_match_once_and_keeps_the_rest() {
        let c = |id: &str| Claim::pass(id, id, "");
        let mut p = Placer::new(vec![
            c(ids::POLICY_EFFECTIVE),
            c(ids::WORKLOAD_LIVE),
            // The same id twice: both are placed, neither is dropped.
            c(ids::POLICY_EFFECTIVE),
            c(ids::DEPLOY_CLOSED),
            c("policy.effective/required"),
            c("unexpected"),
        ]);
        let got: Vec<String> = p
            .take(ids::POLICY_EFFECTIVE)
            .into_iter()
            .map(|c| c.id)
            .collect();
        assert_eq!(got, [ids::POLICY_EFFECTIVE, ids::POLICY_EFFECTIVE]);
        assert!(p.take(ids::POLICY_EFFECTIVE).is_empty(), "taken once");
        // A missing id gives one NOT CHECKED placeholder.
        let placeholder = p.take_or(ids::DEPLOY_ADMIT, "Deployment admitted", "why");
        assert_eq!(placeholder.len(), 1);
        assert_eq!(placeholder[0].status, ClaimStatus::NotChecked);
        assert_eq!(
            p.take_any(&[ids::DEPLOY_CLOSED, ids::WORKLOAD_LIVE]).len(),
            2
        );
        // Ids match exactly: no prefix or qualifier takes another claim.
        let rest: Vec<String> = p.rest().into_iter().map(|c| c.id).collect();
        assert_eq!(rest, ["policy.effective/required", "unexpected"]);
    }

    /// The (platform, gcp-tdx mode) pairs a tree can have.
    fn modes() -> Vec<(Platform, TdxMode)> {
        let mut v: Vec<(Platform, TdxMode)> = Platform::ALL
            .into_iter()
            .map(|p| (p, TdxMode::Legacy))
            .collect();
        v.push((Platform::GcpTdx, TdxMode::TdAndVtpm));
        v.push((Platform::GcpTdx, TdxMode::Td));
        v
    }

    /// Each platform's shape, in each gcp-tdx mode, is self-consistent and
    /// names only its own platform claims; on a real platform P1 and P2
    /// each require a check, and so does P3 except in a TD-anchored
    /// appraisal (where machine identity is MROWNER, INFO without an
    /// expectation), so none of them can be INFO-only.
    #[test]
    fn platform_shapes() {
        let platform_ids = |p: Platform| -> Vec<&'static str> {
            match p {
                Platform::GcpSnp => vec![
                    ids::PLATFORM_SNP,
                    ids::PLATFORM_SNP_BINDING,
                    ids::BOOT_SNP_MEASUREMENT,
                ],
                Platform::GcpTdx => vec![
                    ids::PLATFORM_TDX,
                    ids::PLATFORM_TDX_BINDING,
                    ids::BOOT_TDX_MRTD,
                ],
                Platform::Mock => vec![
                    ids::PLATFORM_MOCK,
                    ids::PLATFORM_MOCK_REPORT_DATA,
                    ids::PLATFORM_MOCK_QUOTE,
                    ids::PLATFORM_MOCK_IDENTITY,
                ],
            }
        };
        let rtmr_ids = [
            ids::BOOT_TDX_RTMR0,
            ids::BOOT_TDX_RTMR1,
            ids::BOOT_TDX_RTMR2,
            ids::BOOT_TDX_RTMR3,
            ids::BOOT_TDX_CCEL,
            ids::PLATFORM_TDX_MROWNER,
        ];
        for (p, mode) in modes() {
            let s = shape(p, mode);
            assert_eq!(s.mock, p == Platform::Mock);
            let groups = [s.p1, s.p2, s.p3, s.p4, s.s1];
            for g in &groups {
                for id in g.required {
                    assert!(g.take.contains(id), "{p}: {id} required but not taken");
                }
                if let Some(id) = g.placeholder {
                    assert!(g.take.contains(&id), "{p}: placeholder {id} not taken");
                }
                assert!(!g.roots.is_empty(), "{p}: group without roots");
            }
            // The ids of the other platforms are never taken.
            for other in Platform::ALL.into_iter().filter(|o| *o != p) {
                for id in platform_ids(other) {
                    assert!(
                        groups.iter().all(|g| !g.take.contains(&id)),
                        "{p} takes {other}'s {id}"
                    );
                }
            }
            // Every platform-specific id of this platform is placed, and the
            // RTMR claims exactly in the RTMR modes, each in one group.
            for id in platform_ids(p) {
                assert!(groups.iter().any(|g| g.take.contains(&id)), "{p}: {id}");
            }
            for id in rtmr_ids {
                let n = groups.iter().filter(|g| g.take.contains(&id)).count();
                assert_eq!(n, usize::from(mode.appraises_rtmrs()), "{p} {mode:?}: {id}");
            }
            for g in &groups {
                for id in g.info_ok {
                    assert!(
                        g.required.contains(id),
                        "{p}: {id} INFO-exempt but not required"
                    );
                }
            }
            if !s.mock {
                let never_info: &[GroupShape] = match mode {
                    TdxMode::Td => &[s.p1, s.p2],
                    _ => &[s.p1, s.p2, s.p3],
                };
                for g in never_info {
                    assert!(!g.required.is_empty(), "{p}");
                    assert!(g.placeholder.is_some(), "{p}");
                    assert!(g.info_ok.is_empty(), "{p}: an INFO-only P1 to P3 check");
                }
                assert_eq!(
                    s.p2.assume.contains(&assumptions::GOOGLE_HOST),
                    mode != TdxMode::Td,
                    "{p} {mode:?}"
                );
                assert_eq!(
                    s.p2.assume.contains(&assumptions::TD_LEDGER),
                    mode == TdxMode::Td,
                    "{p} {mode:?}"
                );
                assert!(s.p1.roots.contains(&roots::HW));
            }
            // In the RTMR modes the image and launch claims are required
            // and never INFO; the CC event log and MROWNER never are.
            if mode.appraises_rtmrs() {
                for id in [ids::BOOT_TDX_MRTD, ids::BOOT_TDX_RTMR0] {
                    assert!(s.p4.required.contains(&id), "{mode:?}: {id}");
                }
                for id in [
                    ids::BOOT_TDX_RTMR1,
                    ids::BOOT_TDX_RTMR2,
                    ids::BOOT_TDX_RTMR3,
                ] {
                    assert!(s.s1.required.contains(&id), "{mode:?}: {id}");
                }
                for g in &groups {
                    assert!(!g.required.contains(&ids::BOOT_TDX_CCEL));
                    assert!(!g.required.contains(&ids::PLATFORM_TDX_MROWNER));
                    assert!(g.info_ok.is_empty(), "{mode:?}");
                }
                assert!(s.s1.assume.contains(&assumptions::RTMR_PREDICTED));
                assert!(s.p4.assume.contains(&assumptions::FIRMWARE_COMPUTED));
                assert!(!s.p4.assume.contains(&assumptions::MRTD_TOFU));
            } else {
                assert!(s.s1.take.is_empty());
            }
            // The vTPM claims are required unless the TD quote anchors
            // everything.
            let vtpm_required = [s.p2, s.p3].iter().any(|g| {
                g.required.contains(&ids::PLATFORM_QUOTE)
                    || g.required.contains(&ids::PLATFORM_AK_CERT)
            });
            assert_eq!(
                vtpm_required,
                p != Platform::Mock && mode != TdxMode::Td,
                "{p} {mode:?}"
            );
        }
        // The binding assumption names the platform's own hardware report.
        assert!(
            shape(Platform::GcpSnp, TdxMode::Legacy)
                .p2
                .assume
                .contains(&assumptions::SNP_GUEST_BINDING)
        );
        for mode in [TdxMode::Legacy, TdxMode::TdAndVtpm] {
            let s = shape(Platform::GcpTdx, mode);
            assert!(s.p2.assume.contains(&assumptions::TDX_GUEST_BINDING));
            assert!(!s.p2.assume.contains(&assumptions::SNP_GUEST_BINDING));
            assert_eq!(s.dep_assume, [assumptions::GOOGLE_HOST]);
        }
        // A TD-anchored appraisal: the TD quote's roots and assumptions.
        let s = shape(Platform::GcpTdx, TdxMode::Td);
        assert_eq!(s.dep_assume, [assumptions::TD_LEDGER]);
        assert_eq!(s.f1_roots, [roots::LOC, roots::HW]);
        assert_eq!(s.p2.roots, [roots::HW]);
        assert_eq!(s.p3.assume, [assumptions::MROWNER_HOST]);
        assert_eq!(
            s.p4.assume,
            [assumptions::FIRMWARE_COMPUTED, assumptions::RTMR0_HOSTS]
        );
        assert_eq!(
            s.s1.assume,
            [assumptions::TD_LEDGER, assumptions::RTMR_PREDICTED]
        );
        // Without RTMR references, every platform's S1 is the golden PCR
        // and release claims only, with today's assumptions.
        for p in Platform::ALL {
            let s = shape(p, TdxMode::Legacy);
            assert_eq!(s.s1.roots, [roots::PUB]);
            assert_eq!(
                s.s1.assume,
                [s.dep_assume[0], assumptions::GOLDEN_REFERENCES]
            );
        }
    }

    /// A profile that ran but produced no claim for a required id gets a
    /// NOT CHECKED claim for it; one that did not run gets only the
    /// group's placeholder.
    #[test]
    fn missing_required_platform_claims_are_not_checked() {
        let s = shape(Platform::GcpTdx, TdxMode::Legacy);
        let quote = Claim::pass(ids::PLATFORM_QUOTE, "quote", "");
        // P2 without platform.tdx.report_data.
        let mut placer = Placer::new(vec![quote.clone()]);
        let got = platform_group(&mut placer, &s.p2, Platform::GcpTdx, true, "unused");
        assert_eq!(got.len(), 2);
        assert_eq!(got[0], quote);
        assert_eq!(got[1].id, ids::PLATFORM_TDX_BINDING);
        assert_eq!(got[1].status, ClaimStatus::NotChecked);
        assert!(got[1].detail.contains("gcp-tdx"), "{}", got[1].detail);
        assert_eq!(aggregate(&got), ClaimStatus::NotChecked);
        // P3 with nothing at all is NOT CHECKED, never INFO.
        let mut placer = Placer::new(Vec::new());
        let got = platform_group(&mut placer, &s.p3, Platform::GcpTdx, true, "unused");
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].id, ids::PLATFORM_AK_CERT);
        assert_eq!(aggregate(&got), ClaimStatus::NotChecked);
        // Another id does not count for a required one; a present id gets
        // nothing.
        let mut placer = Placer::new(vec![
            Claim::pass("platform.tdx/extra", "x", ""),
            Claim::pass(ids::PLATFORM_AK_CERT, "x", ""),
        ]);
        let got = platform_group(&mut placer, &s.p1, Platform::GcpTdx, true, "unused");
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].id, ids::PLATFORM_TDX);
        assert_eq!(got[0].status, ClaimStatus::NotChecked);
        assert_eq!(
            platform_group(&mut placer, &s.p3, Platform::GcpTdx, true, "unused").len(),
            1
        );
        // The profile did not run: one placeholder, with the reason.
        let mut placer = Placer::new(Vec::new());
        let got = platform_group(&mut placer, &s.p2, Platform::GcpTdx, false, "why");
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].id, ids::PLATFORM_QUOTE);
        assert_eq!(got[0].detail, "prerequisite failed: why");
        let got = platform_group(&mut placer, &s.p4, Platform::GcpTdx, false, "why");
        assert!(got.is_empty(), "P4 has no placeholder");
        // Another platform's claim is left for the safety net.
        let mut placer = Placer::new(vec![Claim::pass(ids::PLATFORM_SNP, "x", "")]);
        let got = platform_group(&mut placer, &s.p1, Platform::GcpTdx, true, "unused");
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].id, ids::PLATFORM_TDX);
        assert_eq!(got[0].status, ClaimStatus::NotChecked);
        assert_eq!(placer.rest().len(), 1);
    }

    /// A required platform claim reported only as INFO gets a NOT CHECKED
    /// `<id>/required` claim, so P1 or P3 can never be INFO-only on a real
    /// platform; the ids INFO by design stay exempt, and a non-INFO claim of
    /// the id satisfies the rule.
    #[test]
    fn info_only_required_platform_claims_are_not_checked() {
        let info = |id: &str| Claim::new(id, id, ClaimStatus::Info, "reported");
        for (platform, p1_id) in [
            (Platform::GcpSnp, ids::PLATFORM_SNP),
            (Platform::GcpTdx, ids::PLATFORM_TDX),
        ] {
            let s = shape(platform, TdxMode::Legacy);
            for (group, id) in [(&s.p1, p1_id), (&s.p3, ids::PLATFORM_AK_CERT)] {
                let mut placer = Placer::new(vec![info(id)]);
                let got = platform_group(&mut placer, group, platform, true, "unused");
                assert_eq!(got.len(), 2, "{platform} {id}");
                assert_eq!(got[0].status, ClaimStatus::Info);
                assert_eq!(got[1].id, format!("{id}/required"));
                assert_eq!(got[1].status, ClaimStatus::NotChecked);
                assert!(got[1].detail.contains("only as INFO"), "{}", got[1].detail);
                assert_eq!(aggregate(&got), ClaimStatus::NotChecked);
                // An INFO claim next to a checked claim of the same id is fine.
                let mut placer = Placer::new(vec![info(id), Claim::pass(id, id, "")]);
                let got = platform_group(&mut placer, group, platform, true, "unused");
                assert_eq!(got.len(), 2, "{platform} {id}");
                assert_eq!(aggregate(&got), ClaimStatus::Pass);
            }
            // P2 too: a required binding reported as INFO is not checked.
            let mut placer = Placer::new(vec![
                info(s.p2.required[0]),
                Claim::pass(ids::PLATFORM_QUOTE, "q", ""),
            ]);
            let got = platform_group(&mut placer, &s.p2, platform, true, "unused");
            assert_eq!(aggregate(&got), ClaimStatus::NotChecked, "{platform}");
        }
        // gcp-tdx's MRTD must be appraised; SNP's MEASUREMENT is INFO by design.
        let mut placer = Placer::new(vec![info(ids::BOOT_TDX_MRTD)]);
        let got = platform_group(
            &mut placer,
            &shape(Platform::GcpTdx, TdxMode::Legacy).p4,
            Platform::GcpTdx,
            true,
            "unused",
        );
        assert_eq!(aggregate(&got), ClaimStatus::NotChecked);
        let mut placer = Placer::new(vec![info(ids::BOOT_SNP_MEASUREMENT)]);
        let got = platform_group(
            &mut placer,
            &shape(Platform::GcpSnp, TdxMode::Legacy).p4,
            Platform::GcpSnp,
            true,
            "unused",
        );
        assert_eq!(got.len(), 1);
        assert_eq!(aggregate(&got), ClaimStatus::Info);
        // The mock platform's identity is INFO by design.
        let mut placer = Placer::new(vec![info(ids::PLATFORM_MOCK_IDENTITY)]);
        let got = platform_group(
            &mut placer,
            &shape(Platform::Mock, TdxMode::Legacy).p3,
            Platform::Mock,
            true,
            "unused",
        );
        assert_eq!(got.len(), 1);
    }

    #[test]
    fn duplicate_ids_fail_the_tree() {
        let mut tree = ClaimTree::new(Some(Platform::Mock), None);
        tree.push(Claim::pass("W1", "W1", "").with_children(vec![Claim::pass(
            ids::POLICY_EFFECTIVE,
            "first",
            "",
        )]));
        place_unplaced(&mut tree, vec![Claim::pass("other", "other", "")]);
        tree.finalize();
        assert_eq!(tree.verdict, vopenshell_protocol::Verdict::Pass);
        assert!(tree.find(ids::TREE_UNIQUE_IDS).is_none());
        // A second claim with the same id (a FAIL a reader looking up the
        // first one would miss) is kept, and the tree fails.
        place_unplaced(
            &mut tree,
            vec![Claim::fail(ids::POLICY_EFFECTIVE, "second", "differs")],
        );
        tree.finalize();
        assert_eq!(tree.verdict, vopenshell_protocol::Verdict::Fail);
        assert_eq!(tree.find_all(ids::POLICY_EFFECTIVE).len(), 2);
        let c = tree.find(ids::TREE_UNIQUE_IDS).unwrap();
        assert_eq!(c.status, ClaimStatus::Fail);
        assert!(c.detail.contains(ids::POLICY_EFFECTIVE), "{}", c.detail);
    }
}
