// SPDX-License-Identifier: Apache-2.0

//! The `gcp-snp` profile: Google Cloud N2D, AMD SEV-SNP, Google vTPM
//! (trusted host, R-PRB).
//!
//! Claims (each FAIL on a failed check; a missing VCEK or root is NOT
//! CHECKED, which makes the verdict NOT_READY, never PASS):
//! 1. `platform.snp` (P1): the SNP report (`evidence::snp`) with the VCEK
//!    from the bundle (`vcek_der_b64`, then the certificate table) or
//!    `collateral.vcek_der`; debug off; VMPL == `GCE_SNP_REPORT_VMPL`; TCB
//!    at least the manifest floor raised by local policy. A local TDX
//!    minimum (`policy.min_tdx_tcb_evaluation_data_number`) set for a
//!    gcp-snp appraisal FAILs it, never silently ignored. Roots: R-HW.
//! 2. `platform.snp.report_data` (P2): `REPORT_DATA == expected_rd`. Roots:
//!    R-HW, R-PRB.
//! 3. `platform.tpm.ak_cert` (P3): chain to the pinned Google root, key
//!    equals the AK public area, production instance identity present.
//!    Roots: R-PRA. Shared with gcp-tdx ([`super::gce_vtpm`]).
//! 4. `platform.tpm.quote` (P2): signature by the endorsed AK, `extraData
//!    == compute_qd(expected_rd, report)`, selection == `QUOTED_PCRS`, PCR
//!    digest. Roots: R-PRB (assumption: Google's vTPM is honest). Shared
//!    with gcp-tdx ([`super::gce_vtpm`]).
//! 5. `boot.snp_measurement` (P4, INFO): the firmware MEASUREMENT.
//!
//! Golden PCRs and PCR 8 are compared by the core with
//! [`PlatformClaims::verified_pcrs`], which is set only if the quote
//! verified with an AK whose certificate verified.

use vopenshell_protocol::claims::roots;
use vopenshell_protocol::evidence::GCE_SNP_REPORT_VMPL;
use vopenshell_protocol::{Claim, ClaimStatus, Platform};

use super::gce_vtpm::appraise_vtpm;
use super::{PlatformClaims, PlatformInput, status_of};
use crate::claim_ids::{self as ids, assumptions};
use crate::error::VerifyError;
use crate::evidence::snp::{
    self, SnpClaims, SnpPolicy, report_data_matches, vcek_from_cert_table, verify_snp_report_core,
};

const P2_ASSUMPTIONS: [&str; 2] = [assumptions::GOOGLE_HOST, assumptions::SNP_GUEST_BINDING];

/// Why a local TDX evaluation data number minimum fails a gcp-snp
/// appraisal (set only for gcp-tdx; never silently ignored).
const TDX_FLOOR: &str = "the local policy sets a minimum Intel TDX tcbEvaluationDataNumber (min_tdx_tcb_evaluation_data_number), which does not apply to an SNP report";

/// Appraises the SNP report with every candidate VCEK; the first that
/// verifies wins. No candidate is NOT CHECKED (missing collateral). A
/// certificate table that does not parse is one failed candidate, not the
/// end of the appraisal: another candidate (the bundle's or the
/// collateral's VCEK) may still verify.
fn appraise_report(input: &PlatformInput<'_>, report: &[u8]) -> Result<SnpClaims, VerifyError> {
    let snp_ev = input
        .evidence
        .snp
        .as_ref()
        .ok_or_else(|| VerifyError::Snp("no SNP section".into()))?;
    if snp_ev.vmpl != GCE_SNP_REPORT_VMPL {
        return Err(VerifyError::Snp(format!(
            "evidence requested VMPL {}, expected {GCE_SNP_REPORT_VMPL}",
            snp_ev.vmpl
        )));
    }
    let mut candidates: Vec<(&str, Vec<u8>)> = Vec::new();
    let mut errors = Vec::new();
    if let Some(v) = &snp_ev.vcek_der_b64 {
        candidates.push(("bundle VCEK", v.0.clone()));
    }
    if let Some(table) = &snp_ev.cert_table_b64 {
        match vcek_from_cert_table(table.as_slice()) {
            Ok(Some(v)) => candidates.push(("certificate table VCEK", v)),
            Ok(None) => {}
            Err(e) => errors.push(format!("certificate table: {e}")),
        }
    }
    if let Some(v) = &input.collateral.vcek_der {
        candidates.push(("collateral VCEK", v.clone()));
    }
    if candidates.is_empty() {
        if !errors.is_empty() {
            return Err(VerifyError::Snp(errors.join("; ")));
        }
        return Err(VerifyError::MissingCollateral(
            "no VCEK in the bundle or the collateral".into(),
        ));
    }
    // The manifest's validation requires the floor on gcp-snp; a manifest
    // without one is refused here too rather than read as "no floor".
    let manifest_floor = input
        .reference
        .tcb_floor
        .ok_or_else(|| VerifyError::Snp("the release manifest carries no SNP TCB floor".into()))?;
    let floor = match input.policy.min_tcb {
        Some(local) => manifest_floor.max(&local),
        None => manifest_floor,
    };
    let policy = SnpPolicy {
        expected_report_data: *input.expected_rd,
        expected_vmpl: GCE_SNP_REPORT_VMPL,
        min_tcb: floor,
        chains: input.anchors.accepted_amd_chains(),
        now_unix: input.now_unix,
    };
    for (what, vcek) in &candidates {
        match verify_snp_report_core(report, vcek, &policy) {
            Ok(c) => return Ok(c),
            Err(e) if e.is_not_ready() => return Err(e),
            Err(e) => errors.push(format!("{what}: {e}")),
        }
    }
    Err(VerifyError::Snp(errors.join("; ")))
}

/// Appraises gcp-snp evidence.
pub fn appraise(input: &PlatformInput<'_>) -> PlatformClaims {
    let ev = input.evidence;
    let (Some(tpm_ev), Some(snp_ev)) = (&ev.tpm, &ev.snp) else {
        return PlatformClaims {
            platform: Platform::GcpSnp,
            claims: vec![
                Claim::fail(
                    ids::PLATFORM_SNP,
                    "Genuine AMD SEV-SNP report",
                    "the bundle lacks the tpm or snp section",
                )
                .with_roots(&[roots::HW]),
            ],
            verified_pcrs: None,
            td_report_data: None,
        };
    };
    let report = snp_ev.report_b64.as_slice();
    let mut claims = Vec::new();

    // 1. SNP report (P1). A local TDX floor is never silently ignored.
    let snp_result = match (
        appraise_report(input, report),
        input.policy.min_tdx_tcb_evaluation_data_number,
    ) {
        (r, None) => r,
        (Ok(_), Some(_)) => Err(VerifyError::Snp(TDX_FLOOR.into())),
        (Err(e), Some(_)) => Err(VerifyError::Snp(format!("{TDX_FLOOR}; {e}"))),
    };
    let title = "Genuine AMD SEV-SNP report: VCEK -> ASK -> ARK, debug off, VMPL, TCB floor";
    claims.push(match &snp_result {
        Ok(c) => Claim::pass(
            ids::PLATFORM_SNP,
            title,
            format!(
                "report v{} signed by a {} VCEK chained to the pinned ARK; debug off; VMPL {}; reported TCB bl {} tee {} snp {} ucode {}",
                c.report_version,
                c.product.kds_name(),
                c.vmpl,
                c.reported_tcb.bootloader,
                c.reported_tcb.tee,
                c.reported_tcb.snp,
                c.reported_tcb.microcode
            ),
        ),
        Err(e) => Claim::new(ids::PLATFORM_SNP, title, status_of(e), e.to_string()),
    }
    .with_roots(&[roots::HW, roots::LOC]));

    // 2. REPORT_DATA binds rd (P2).
    let title = "SNP REPORT_DATA equals rd recomputed from your nonce and the ledger";
    claims.push(
        match snp::parse_report(report) {
            Err(e) => Claim::fail(ids::PLATFORM_SNP_BINDING, title, e.to_string()),
            Ok(rep) => {
                let matches = report_data_matches(
                    &vopenshell_protocol::Digest64(rep.report_data),
                    input.expected_rd,
                );
                match (&snp_result, matches) {
                    (_, false) => Claim::fail(
                        ids::PLATFORM_SNP_BINDING,
                        title,
                        "REPORT_DATA does not equal the recomputed rd",
                    ),
                    (Ok(_), true) => Claim::pass(
                        ids::PLATFORM_SNP_BINDING,
                        title,
                        format!("REPORT_DATA = rd {}", input.expected_rd),
                    ),
                    (Err(_), true) => Claim::not_checked(
                        ids::PLATFORM_SNP_BINDING,
                        title,
                        "REPORT_DATA matches but the report signature was not verified",
                    ),
                }
            }
        }
        .with_roots(&[roots::HW, roots::PRB])
        .with_assumptions(&P2_ASSUMPTIONS),
    );

    // 3. AK certificate (P3) and 4. quote (P2): the shared vTPM half.
    let vtpm = appraise_vtpm(
        input,
        tpm_ev,
        report,
        "vTPM quote binds rd and the SNP report; PCR values match the signed digest",
        &P2_ASSUMPTIONS,
    );
    claims.push(vtpm.ak_cert);
    claims.push(vtpm.quote);
    let verified_pcrs = vtpm.verified_pcrs;

    // 5. Firmware measurement (P4, informational).
    let (detail, status) = match (&snp_result, snp::parse_report(report)) {
        (Ok(c), _) => (
            format!(
                "MEASUREMENT {} (Google firmware; not appraised against Google's launch endorsement)",
                c.measurement_hex
            ),
            ClaimStatus::Info,
        ),
        (Err(_), Ok(rep)) => (
            format!(
                "MEASUREMENT {} (unverified report)",
                hex::encode(rep.measurement)
            ),
            ClaimStatus::Info,
        ),
        (Err(_), Err(e)) => (e.to_string(), ClaimStatus::Info),
    };
    claims.push(
        Claim::new(
            ids::BOOT_SNP_MEASUREMENT,
            "SNP launch MEASUREMENT (firmware)",
            status,
            detail,
        )
        .with_roots(&[roots::HW]),
    );

    PlatformClaims {
        platform: Platform::GcpSnp,
        claims,
        verified_pcrs,
        td_report_data: None,
    }
}
