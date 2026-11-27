// SPDX-License-Identifier: Apache-2.0

//! Platform profiles. Each turns the bundle's platform section into claims
//! with their roots and assumptions, plus the PCR values it proved.

pub mod gce_vtpm;
pub mod gcp_snp;
pub mod gcp_tdx;
pub mod gcp_tdx_rtmr;
pub mod mock;

use std::collections::BTreeMap;

use vopenshell_protocol::{
    Claim, ClaimStatus, Digest32, Digest64, EvidenceBundle, Platform, ReleaseManifest,
};

use crate::anchors::TrustAnchors;
use crate::error::VerifyError;
use crate::input::{Collateral, LocalPolicy, TdxMode};

/// Inputs to a platform profile.
#[derive(Debug, Clone, Copy)]
pub struct PlatformInput<'a> {
    /// The bundle.
    pub evidence: &'a EvidenceBundle,
    /// rd recomputed by the core from the caller's nonce and the replayed
    /// ledger; the profile requires the hardware evidence to bind it.
    pub expected_rd: &'a Digest64,
    /// Client-fetched collateral.
    pub collateral: &'a Collateral,
    /// Release manifest (golden PCRs, hardware reference values).
    pub reference: &'a ReleaseManifest,
    /// Local policy.
    pub policy: &'a LocalPolicy,
    /// Pinned roots.
    pub anchors: &'a TrustAnchors,
    /// Current time, unix seconds.
    pub now_unix: u64,
    /// How a gcp-tdx appraisal uses the RTMRs ([`TdxMode::of`]);
    /// [`TdxMode::Legacy`] on every other platform.
    pub tdx_mode: TdxMode,
}

/// What the TD quote's REPORTDATA says about rd (gcp-tdx).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TdBinding {
    /// REPORTDATA equals rd and the quote verified (Intel-signed).
    Bound,
    /// REPORTDATA equals rd, but the quote did not verify (for example
    /// Intel's collateral is missing).
    MatchesUnverified,
    /// REPORTDATA is not rd.
    Differs,
}

/// What a platform profile established.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformClaims {
    /// Platform appraised.
    pub platform: Platform,
    /// Claims (ids from [`crate::claim_ids`]): hardware report, rd binding,
    /// AK certificate, quote, firmware measurement. The core places them
    /// under P1 to P4 by id.
    pub claims: Vec<Claim>,
    /// PCR values proven by signed evidence from an endorsed key (the
    /// signed selection only), or `None` if the quote or the key's
    /// endorsement did not verify. The core compares PCR 8 with the replayed
    /// ledger head and the golden PCRs with the manifest.
    pub verified_pcrs: Option<BTreeMap<u8, Digest32>>,
    /// gcp-tdx: whether the TD quote's REPORTDATA binds rd, or `None` if
    /// the bundle has no TD quote that parses (and on other platforms).
    /// The core anchors the ledger with it in the RTMR modes.
    pub td_report_data: Option<TdBinding>,
}

/// Dispatches on `evidence.platform`. Mock evidence without
/// `policy.allow_mock` yields a single FAIL claim.
pub fn appraise_platform(input: &PlatformInput<'_>) -> PlatformClaims {
    match input.evidence.platform {
        Platform::GcpSnp => gcp_snp::appraise(input),
        Platform::GcpTdx => gcp_tdx::appraise(input),
        Platform::Mock => mock::appraise(input),
    }
}

/// What a NOT CHECKED vTPM claim says as INFO in a TD-anchored appraisal
/// ([`corroboration`]).
pub const NOT_REQUIRED_IN_TD: &str = "not required in a TD-anchored appraisal";

/// A claim that corroborates in a TD-anchored appraisal
/// ([`TdxMode::Td`]): PASS and FAIL stay (a check that ran and failed is a
/// failure whatever the mode), and NOT CHECKED becomes INFO, saying why it
/// was not checked.
pub fn corroboration(claim: Claim) -> Claim {
    match claim.status {
        ClaimStatus::NotChecked => Claim {
            status: ClaimStatus::Info,
            detail: format!("{NOT_REQUIRED_IN_TD}: {}", claim.detail),
            ..claim
        },
        _ => claim,
    }
}

/// The status of a failed check: NOT CHECKED for missing collateral (verdict
/// NOT_READY), FAIL otherwise.
pub(crate) fn status_of(e: &VerifyError) -> ClaimStatus {
    if e.is_not_ready() {
        ClaimStatus::NotChecked
    } else {
        ClaimStatus::Fail
    }
}
