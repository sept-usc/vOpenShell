// SPDX-License-Identifier: Apache-2.0

//! The `gcp-tdx` profile: Google Cloud C3, Intel TDX, Google vTPM (trusted
//! host, R-PRB). The ledger stays in vTPM PCR 8, as on gcp-snp; the TDX
//! quote carries rd in REPORTDATA and the vTPM quote carries
//! `qd = compute_qd(rd, <the exact quote bytes>)`.
//!
//! Claims (each FAIL on a failed check; missing Intel collateral or a
//! missing pinned Intel root is NOT CHECKED, which makes the verdict
//! NOT_READY, never PASS, but only when no check of what is present
//! failed: a failure outranks a missing item):
//! 1. `platform.tdx` (P1): the DCAP quote ([`crate::evidence::tdx`]): quote
//!    and QE report signatures, PCK chain to the pinned Intel SGX root,
//!    Intel's CRLs, QE identity and TCB info (status `UpToDate` for
//!    platform, TDX module and QE; `tcbEvaluationDataNumber` at least the
//!    larger of the manifest's and the local policy's minimum), TD
//!    attributes (debug off, SEPT_VE_DISABLE). A local SNP TCB floor
//!    (`policy.min_tcb`) set for a gcp-tdx appraisal FAILs it, never
//!    silently ignored. Roots: R-HW, R-LOC.
//! 2. `platform.tdx.report_data` (P2): `REPORTDATA == expected_rd`
//!    (constant time); NOT CHECKED if it matches but the quote did not
//!    verify. Roots: R-HW, R-PRB.
//! 3. `platform.tpm.ak_cert` (P3) and 4. `platform.tpm.quote` (P2): the
//!    shared vTPM half ([`super::gce_vtpm`]), with qd over the TDX quote.
//! 5. `boot.tdx_mrtd` (P4): MRTD equals the manifest's TDX reference. An
//!    all-zero MRTD is never a reference or a measurement: a manifest whose
//!    MRTD is all zero (the placeholder before record-golden) FAILs, and so
//!    does a quote whose MRTD is all zero, even when the two are equal. A
//!    quote that parses and whose MRTD is all zero or differs FAILs even if
//!    it did not verify (a failure outranks missing collateral); a matching
//!    MRTD is NOT CHECKED if the quote did not verify, and so is any MRTD of
//!    a quote that does not parse. Without RTMR references in the manifest
//!    ([`TdxMode::Legacy`]), RTMR0 to RTMR3, XFAM and the TD attributes are
//!    reported, not appraised. Roots: R-HW, R-PUB.
//!
//! With RTMR references ([`TdxMode::TdAndVtpm`], [`TdxMode::Td`]) the
//! manifest's MRTD is computed from Google's TDVF binary, and the profile
//! adds `platform.tdx.mrowner` (P3) and the RTMR claims of
//! [`super::gcp_tdx_rtmr`] (`boot.tdx_rtmr0` and `boot.tdx_ccel` in P4,
//! `boot.tdx_rtmr1` to `boot.tdx_rtmr3` in S1). In [`TdxMode::Td`] the vTPM
//! claims corroborate ([`super::corroboration`]), and REPORTDATA is the
//! ledger's anchor ([`PlatformClaims::td_report_data`]).
//!
//! Golden PCRs and PCR 8 are compared by the core with
//! [`PlatformClaims::verified_pcrs`], which is set only if the vTPM quote
//! verified with an AK whose certificate verified.

use subtle::ConstantTimeEq;
use vopenshell_protocol::ccel;
use vopenshell_protocol::claims::roots;
use vopenshell_protocol::manifest::{TdxReference, TdxRtmrReferences};
use vopenshell_protocol::{Claim, Digest64, Platform};

use super::gce_vtpm::appraise_vtpm;
use super::gcp_tdx_rtmr::{
    RtmrInput, ccel_claim, mrowner_claim, rtmr0_claim, rtmr3_claim, rtmr12_claim,
};
use super::{PlatformClaims, PlatformInput, TdBinding, corroboration, status_of};
use crate::claim_ids::{self as ids, assumptions};
use crate::error::VerifyError;
use crate::evidence::snp::report_data_matches;
use crate::evidence::tdx::{self, TdxClaims, TdxPolicy, td_attributes_text, verify_tdx_quote};
use crate::input::TdxMode;

const P2_ASSUMPTIONS: [&str; 2] = [assumptions::GOOGLE_HOST, assumptions::TDX_GUEST_BINDING];

/// Why an all-zero manifest MRTD (record-golden's placeholder) fails
/// `boot.tdx_mrtd`.
const NO_MRTD_REFERENCE: &str =
    "the release manifest has no recorded MRTD (all zero); run record-golden";

/// Why a local SNP TCB floor fails a gcp-tdx appraisal.
const SNP_FLOOR: &str =
    "the local policy sets an SNP TCB floor (min_tcb), which does not apply to a TDX quote";

/// Verifies the quote with the effective minimum evaluation data number
/// (the larger of the manifest's and the local policy's). A local SNP TCB
/// floor FAILs, whatever the quote.
fn appraise_quote(input: &PlatformInput<'_>, quote: &[u8]) -> Result<TdxClaims, VerifyError> {
    let verified = input
        .reference
        .tdx
        .as_ref()
        .ok_or_else(|| VerifyError::Tdx("the release manifest carries no TDX reference".into()))
        .and_then(|reference| {
            let min = reference
                .min_tcb_evaluation_data_number
                .max(input.policy.min_tdx_tcb_evaluation_data_number.unwrap_or(0));
            verify_tdx_quote(
                quote,
                input.collateral.tdx.as_ref(),
                &TdxPolicy {
                    min_tcb_evaluation_data_number: min,
                    intel_roots_der: &input.anchors.intel_sgx_roots_der,
                    now_unix: input.now_unix,
                },
            )
        });
    if input.policy.min_tcb.is_some() {
        return Err(VerifyError::Tdx(match &verified {
            Ok(_) => SNP_FLOOR.to_string(),
            Err(e) => format!("{SNP_FLOOR}; {e}"),
        }));
    }
    verified
}

fn hex48(v: &[u8; 48]) -> String {
    hex::encode(v)
}

/// `boot.tdx_mrtd` (P4). A failure that the release manifest or the
/// quote's own fields show FAILs whether or not the quote verified: an
/// all-zero reference (always, a local input), and, when the quote parses,
/// an all-zero MRTD or one that differs from the reference (an unverified
/// quote that claims another MRTD is no pass either way, and a failure
/// outranks missing collateral; the detail says that the quote was not
/// verified). Only the PASS of a matching MRTD needs the verified quote:
/// NOT CHECKED otherwise, and NOT CHECKED if the quote does not parse
/// (`platform.tdx` FAILs then). Without `rtmr` references the detail
/// reports the RTMRs, XFAM and TD attributes (not appraised); with them
/// the reference is the MRTD computed from Google's TDVF binary, and the
/// RTMR claims appraise the rest.
fn mrtd_claim(
    reference: Option<&TdxReference>,
    quote: &[u8],
    verified: &Result<TdxClaims, VerifyError>,
    rtmr: Option<&TdxRtmrReferences<'_>>,
) -> Claim {
    let id = ids::BOOT_TDX_MRTD;
    let title = "TDX MRTD (launch firmware) equals the release manifest";
    let Some(reference) = reference else {
        return Claim::fail(id, title, "the release manifest carries no TDX reference");
    };
    let zero_reference = reference.mrtd.0.iter().all(|&x| x == 0);
    let q = match tdx::parse_quote(quote) {
        Ok(q) => q,
        Err(e) if zero_reference => {
            return Claim::fail(
                id,
                title,
                format!("{NO_MRTD_REFERENCE}; the TDX quote does not parse: {e}"),
            );
        }
        Err(e) => {
            return Claim::not_checked(id, title, format!("the TDX quote does not parse: {e}"));
        }
    };
    let b = &q.body;
    // What follows a detail: the reported values (no RTMR references), or
    // the firmware the reference was computed from.
    let (info, source) = match rtmr {
        None => (
            format!(
                "; reported, not appraised: RTMR0 {}, RTMR1 {}, RTMR2 {}, RTMR3 {}; XFAM 0x{:016x}; TD attributes {}",
                hex48(&b.rtmr[0]),
                hex48(&b.rtmr[1]),
                hex48(&b.rtmr[2]),
                hex48(&b.rtmr[3]),
                b.xfam,
                td_attributes_text(b.td_attributes)
            ),
            String::new(),
        ),
        Some(r) => (
            String::new(),
            format!(" (computed from Google's TDVF {})", r.firmware_sha384),
        ),
    };
    let unverified = match verified {
        Ok(_) => String::new(),
        Err(e) => format!(" (the quote itself was not verified: {e})"),
    };
    if zero_reference {
        Claim::fail(
            id,
            title,
            format!(
                "{NO_MRTD_REFERENCE}; the quote's MRTD is {}{unverified}{info}",
                hex48(&b.mr_td)
            ),
        )
    } else if b.mr_td.iter().all(|&x| x == 0) {
        Claim::fail(
            id,
            title,
            format!(
                "the quote's MRTD is all zero, which is no launch measurement (the manifest's is {}{source}){unverified}{info}",
                reference.mrtd
            ),
        )
    } else if !bool::from(b.mr_td.ct_eq(&reference.mrtd.0)) {
        Claim::fail(
            id,
            title,
            format!(
                "MRTD {} differs from the manifest's {}{source}{unverified}{info}",
                hex48(&b.mr_td),
                reference.mrtd
            ),
        )
    } else {
        match (verified, rtmr) {
            (Ok(_), None) => Claim::pass(
                id,
                title,
                format!(
                    "MRTD {} equals the manifest (a TOFU reference value){info}",
                    hex48(&b.mr_td)
                ),
            ),
            (Ok(_), Some(_)) => Claim::pass(
                id,
                title,
                format!("MRTD {} equals the manifest's{source}", hex48(&b.mr_td)),
            ),
            (Err(e), _) => {
                Claim::not_checked(id, title, format!("the TDX quote was not verified: {e}"))
            }
        }
    }
}

/// Appraises gcp-tdx evidence.
pub fn appraise(input: &PlatformInput<'_>) -> PlatformClaims {
    let ev = input.evidence;
    let mode = input.tdx_mode;
    let td_anchored = mode == TdxMode::Td;
    let title =
        "Genuine Intel TDX quote: QE and PCK chain to the Intel root, TCB up to date, debug off";
    let (Some(tpm_ev), Some(tdx_ev)) = (&ev.tpm, &ev.tdx) else {
        return PlatformClaims {
            platform: Platform::GcpTdx,
            claims: vec![
                Claim::fail(
                    ids::PLATFORM_TDX,
                    title,
                    "the bundle lacks the tpm or tdx section",
                )
                .with_roots(&[roots::HW]),
            ],
            verified_pcrs: None,
            td_report_data: None,
        };
    };
    let quote = tdx_ev.quote_b64.as_slice();
    let mut claims = Vec::new();

    // 1. TDX quote (P1).
    let result = appraise_quote(input, quote);
    claims.push(
        match &result {
            Ok(c) => Claim::pass(
                ids::PLATFORM_TDX,
                title,
                format!(
                    "quote v{} signed by a TDX QE whose PCK certificate chains through the {} to the pinned Intel SGX Root CA; CRLs checked; FMSPC {}; TCB UpToDate (platform{}, QE; tcbEvaluationDataNumber {} TCB info, {} QE identity); TD attributes {}; debug off",
                    c.quote_version,
                    c.pck_ca.common_name(),
                    c.fmspc_hex(),
                    c.tdx_module_id
                        .as_ref()
                        .map(|id| format!(", TDX module {id}"))
                        .unwrap_or_default(),
                    c.tcb_info_evaluation_data_number,
                    c.qe_identity_evaluation_data_number,
                    td_attributes_text(c.body.td_attributes),
                ),
            ),
            Err(e) => Claim::new(ids::PLATFORM_TDX, title, status_of(e), e.to_string()),
        }
        .with_roots(&[roots::HW, roots::LOC]),
    );

    // 2. REPORTDATA binds rd (P2). In a TD-anchored appraisal it is the
    // ledger's anchor, with the Intel root alone.
    let title = "TDX REPORTDATA equals rd recomputed from your nonce and the ledger";
    let parsed = tdx::parse_quote(quote);
    let (binding, td_report_data) = match &parsed {
        Err(e) => (
            Claim::fail(ids::PLATFORM_TDX_BINDING, title, e.to_string()),
            None,
        ),
        Ok(q) => {
            let matches = report_data_matches(&Digest64(q.body.report_data), input.expected_rd);
            match (&result, matches) {
                (_, false) => (
                    Claim::fail(
                        ids::PLATFORM_TDX_BINDING,
                        title,
                        "REPORTDATA does not equal the recomputed rd",
                    ),
                    Some(TdBinding::Differs),
                ),
                (Ok(_), true) => (
                    Claim::pass(
                        ids::PLATFORM_TDX_BINDING,
                        title,
                        format!("REPORTDATA = rd {}", input.expected_rd),
                    ),
                    Some(TdBinding::Bound),
                ),
                (Err(_), true) => (
                    Claim::not_checked(
                        ids::PLATFORM_TDX_BINDING,
                        title,
                        "REPORTDATA matches but the TDX quote was not verified",
                    ),
                    Some(TdBinding::MatchesUnverified),
                ),
            }
        }
    };
    claims.push(if td_anchored {
        binding
            .with_roots(&[roots::HW])
            .with_assumptions(&[assumptions::TD_LEDGER])
    } else {
        binding
            .with_roots(&[roots::HW, roots::PRB])
            .with_assumptions(&P2_ASSUMPTIONS)
    });

    // 3. AK certificate (P3) and 4. quote (P2): the shared vTPM half,
    // corroborating in a TD-anchored appraisal.
    let vtpm = appraise_vtpm(
        input,
        tpm_ev,
        quote,
        "vTPM quote binds rd and the TDX quote; PCR values match the signed digest",
        &P2_ASSUMPTIONS,
    );
    if td_anchored {
        claims.push(corroboration(vtpm.ak_cert));
        claims.push(corroboration(vtpm.quote));
    } else {
        claims.push(vtpm.ak_cert);
        claims.push(vtpm.quote);
    }

    let tdx_reference = input.reference.tdx.as_ref();
    let rtmr_references = tdx_reference.and_then(TdxReference::rtmr_references);
    let parse_error = parsed.as_ref().err().map(ToString::to_string);
    let body: Result<&tdx::TdQuoteBody, &str> = match (&parsed, &parse_error) {
        (Ok(q), _) => Ok(&q.body),
        (Err(_), e) => Err(e.as_deref().unwrap_or_default()),
    };

    // MROWNER (P3), with RTMR references.
    if mode.appraises_rtmrs() {
        claims.push(mrowner_claim(
            body,
            &result,
            input.policy.expected_gce_instance.as_ref(),
            vtpm.ak_identity.as_ref(),
        ));
    }

    // 5. MRTD (P4).
    let mrtd_rtmr = rtmr_references.filter(|_| mode.appraises_rtmrs());
    claims.push(
        mrtd_claim(tdx_reference, quote, &result, mrtd_rtmr.as_ref())
            .with_roots(&[roots::HW, roots::PUB])
            .with_assumptions(&[if mrtd_rtmr.is_some() {
                assumptions::FIRMWARE_COMPUTED
            } else {
                assumptions::MRTD_TOFU
            }]),
    );

    // 6. RTMR0 and the CC event log (P4), RTMR1 to RTMR3 (S1).
    if mode.appraises_rtmrs() {
        match rtmr_references {
            Some(references) => {
                let log = tdx_ev
                    .ccel_b64
                    .as_ref()
                    .map(|b| ccel::parse(b.as_slice()).map_err(|e| e.to_string()));
                let rin = RtmrInput {
                    references,
                    local_hosts: &input.policy.tdx_host_references,
                    body,
                    verified: &result,
                    ccel: log.as_ref().map(|l| l.as_ref().map_err(String::as_str)),
                };
                claims.push(rtmr0_claim(&rin));
                claims.push(ccel_claim(&rin));
                claims.push(rtmr12_claim(&rin, 1));
                claims.push(rtmr12_claim(&rin, 2));
                claims.push(rtmr3_claim(&rin));
            }
            // A partial set: the manifest's validation refuses it before
            // any profile runs; never a pass here either.
            None => {
                for id in [
                    ids::BOOT_TDX_RTMR0,
                    ids::BOOT_TDX_RTMR1,
                    ids::BOOT_TDX_RTMR2,
                    ids::BOOT_TDX_RTMR3,
                ] {
                    claims.push(
                        Claim::fail(
                            id,
                            "TDX RTMR reference values",
                            "the release manifest's RTMR references are incomplete",
                        )
                        .with_roots(&[roots::PUB]),
                    );
                }
            }
        }
    }

    PlatformClaims {
        platform: Platform::GcpTdx,
        claims,
        verified_pcrs: vtpm.verified_pcrs,
        td_report_data,
    }
}
