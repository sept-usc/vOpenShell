// SPDX-License-Identifier: Apache-2.0

//! The Google vTPM half shared by the GCE profiles (`gcp-snp`, `gcp-tdx`):
//! the AK certificate and the vTPM quote, and the rule for the PCR values
//! the profile proves.
//!
//! Claims:
//! - `platform.tpm.ak_cert` (P3): chain to the pinned Google root, key
//!   equals the AK public area, production instance identity present.
//!   Roots: R-PRA; assumption [`assumptions::GOOGLE_AK_CA`].
//! - `platform.tpm.quote` (P2): signature by the endorsed AK, `extraData ==
//!   compute_qd(expected_rd, hw_report)` over the exact hardware evidence
//!   bytes (the SNP report or the TDX quote), selection == `QUOTED_PCRS`,
//!   PCR digest. Roots: R-PRB; the platform's P2 assumptions.
//!
//! `VtpmClaims::verified_pcrs` is set only if the quote verified with an
//! AK whose certificate verified.

use std::collections::BTreeMap;

use vopenshell_protocol::claims::roots;
use vopenshell_protocol::{Claim, Digest32, HashAlg, QUOTED_PCRS, TpmEvidence, compute_qd};

use super::{PlatformInput, status_of};
use crate::claim_ids::{self as ids, assumptions};
use crate::error::VerifyError;
use crate::evidence::gce::{
    GceInstanceIdentity, VerifiedAkCert, check_ak_matches_cert, verify_ak_cert_chain,
};
use crate::evidence::tpm::{self, AkPublic};

/// The vTPM claims of a GCE profile.
#[derive(Debug, Clone)]
pub(crate) struct VtpmClaims {
    /// `platform.tpm.ak_cert`.
    pub ak_cert: Claim,
    /// `platform.tpm.quote`.
    pub quote: Claim,
    /// PCR values proven by the quote of an endorsed AK.
    pub verified_pcrs: Option<BTreeMap<u8, Digest32>>,
    /// The instance the AK certificate names, when `ak_cert` passes.
    pub ak_identity: Option<GceInstanceIdentity>,
}

fn appraise_ak_cert(
    input: &PlatformInput<'_>,
    tpm_ev: &TpmEvidence,
    ak: &Result<AkPublic, VerifyError>,
) -> Result<VerifiedAkCert, VerifyError> {
    let ak = ak
        .as_ref()
        .map_err(|e| VerifyError::AkCert(e.to_string()))?;
    let mut intermediates: Vec<Vec<u8>> = tpm_ev
        .ak_intermediates_der_b64
        .iter()
        .map(|c| c.0.clone())
        .collect();
    intermediates.extend(input.collateral.ak_intermediates_der.iter().cloned());
    let cert = verify_ak_cert_chain(
        tpm_ev.ak_cert_der_b64.as_slice(),
        &intermediates,
        input.anchors,
        input.now_unix,
    )?;
    check_ak_matches_cert(ak, &cert)?;
    match &cert.identity {
        None => Err(VerifyError::AkCert(
            "AK certificate carries no GCE instance identity".into(),
        )),
        Some(id) if id.is_production != Some(true) => Err(VerifyError::AkCert(format!(
            "instance identity {} is not marked production",
            id.display()
        ))),
        Some(_) => Ok(cert),
    }
}

/// Appraises the vTPM half: the AK certificate, then the quote over
/// `qd = compute_qd(expected_rd, hw_report)`. `quote_title` names the
/// hardware evidence; `p2_assumptions` are the platform's P2 assumptions.
pub(crate) fn appraise_vtpm(
    input: &PlatformInput<'_>,
    tpm_ev: &TpmEvidence,
    hw_report: &[u8],
    quote_title: &str,
    p2_assumptions: &[&str],
) -> VtpmClaims {
    // AK certificate (P3).
    let ak = tpm::parse_ak_public(tpm_ev.ak_public_b64.as_slice());
    let cert_result = appraise_ak_cert(input, tpm_ev, &ak);
    let title = "vTPM AK endorsed by Google for a production GCE instance";
    let ak_cert = match &cert_result {
        Ok(c) => Claim::pass(
            ids::PLATFORM_AK_CERT,
            title,
            format!(
                "AK certificate chains to the pinned Google EK/AK root ({} certificates) and matches the AK; instance {}",
                c.chain_sha256.len(),
                c.identity.as_ref().map(|i| i.display()).unwrap_or_default()
            ),
        ),
        Err(e) => Claim::new(ids::PLATFORM_AK_CERT, title, status_of(e), e.to_string()),
    }
    .with_roots(&[roots::PRA])
    .with_assumptions(&[assumptions::GOOGLE_AK_CA]);

    // Quote (P2).
    let qd = compute_qd(input.expected_rd, hw_report);
    let quote_result = ak
        .as_ref()
        .map_err(|e| VerifyError::Tpm(e.to_string()))
        .and_then(|ak| {
            if tpm_ev.pcr_bank != HashAlg::Sha256 {
                return Err(VerifyError::Tpm("PCR bank is not SHA-256".into()));
            }
            tpm::verify_quote(
                ak,
                tpm_ev.quote_attest_b64.as_slice(),
                tpm_ev.quote_signature_b64.as_slice(),
                &qd,
                &QUOTED_PCRS,
                &tpm_ev.pcrs,
            )
        });
    let mut verified_pcrs = None;
    let quote = match (&quote_result, &cert_result) {
        (Err(e), _) => Claim::fail(ids::PLATFORM_QUOTE, quote_title, e.to_string()),
        (Ok(_), Err(_)) => Claim::not_checked(
            ids::PLATFORM_QUOTE,
            quote_title,
            "the quote verifies, but its AK is not endorsed (see the AK certificate claim)",
        ),
        (Ok(q), Ok(_)) => {
            verified_pcrs = Some(q.pcrs.clone());
            Claim::pass(
                ids::PLATFORM_QUOTE,
                quote_title,
                format!(
                    "signed by the endorsed AK; extraData = qd {qd}; PCRs {:?} (SHA-256)",
                    q.info.pcr_indices
                ),
            )
        }
    }
    .with_roots(&[roots::PRB])
    .with_assumptions(p2_assumptions);

    VtpmClaims {
        ak_cert,
        quote,
        verified_pcrs,
        ak_identity: cert_result.ok().and_then(|c| c.identity),
    }
}
