// SPDX-License-Identifier: Apache-2.0

//! The `mock` profile. Accepted only with `LocalPolicy::allow_mock`; every
//! claim carries the assumption "mock platform: nothing is proven about
//! hardware".
//!
//! Checks: signer key is a valid 32-byte Ed25519 key (and in
//! `anchors.mock_signer_pubkeys` if that list is non-empty);
//! `report == mock_report_bytes(expected_rd)`; `qd == compute_qd(expected_rd,
//! report)`; PCR map keys == `QUOTED_PCRS`; Ed25519 `verify_strict` over
//! `mock_quote_message(qd, pcrs)`. Golden PCRs and PCR 8 are compared by the
//! core with the PCRs this profile proves.

use ed25519_dalek::{Signature, VerifyingKey};
use subtle::ConstantTimeEq;
use vopenshell_protocol::binding::{mock_quote_message, mock_report_bytes};
use vopenshell_protocol::claims::roots;
use vopenshell_protocol::{Claim, ClaimStatus, Platform, QUOTED_PCRS, compute_qd};

use super::{PlatformClaims, PlatformInput};
use crate::claim_ids::{self as ids, assumptions};

const MOCK: [&str; 1] = [assumptions::MOCK];

/// Appraises mock evidence.
pub fn appraise(input: &PlatformInput<'_>) -> PlatformClaims {
    let refuse = |detail: &str| PlatformClaims {
        platform: Platform::Mock,
        claims: vec![
            Claim::fail(ids::PLATFORM_MOCK, "Mock platform evidence", detail)
                .with_roots(&[roots::LOC])
                .with_assumptions(&MOCK),
        ],
        verified_pcrs: None,
        td_report_data: None,
    };
    if !input.policy.allow_mock {
        return refuse("mock evidence is accepted only with --allow-mock");
    }
    let Some(mock) = &input.evidence.mock else {
        return refuse("the bundle lacks the mock section");
    };
    let mut claims = Vec::new();

    // Signer key (P1).
    let pk_bytes: Option<[u8; 32]> = mock.signer_pubkey_b64.as_slice().try_into().ok();
    let key = pk_bytes.and_then(|b| VerifyingKey::from_bytes(&b).ok());
    let pinned_ok = match pk_bytes {
        Some(b) => {
            input.anchors.mock_signer_pubkeys.is_empty()
                || input
                    .anchors
                    .mock_signer_pubkeys
                    .iter()
                    .any(|p| bool::from(p.ct_eq(&b)))
        }
        None => false,
    };
    let title = "Mock platform accepted under --allow-mock (proves nothing about hardware)";
    claims.push(
        match (&key, pinned_ok) {
            (None, _) => Claim::fail(
                ids::PLATFORM_MOCK,
                title,
                "mock signer key is not a 32-byte Ed25519 key",
            ),
            (Some(_), false) => Claim::fail(
                ids::PLATFORM_MOCK,
                title,
                "mock signer key is not one of the pinned mock signers",
            ),
            (Some(_), true) => Claim::pass(
                ids::PLATFORM_MOCK,
                title,
                format!(
                    "mock signer {}",
                    hex::encode(mock.signer_pubkey_b64.as_slice())
                ),
            ),
        }
        .with_roots(&[roots::LOC])
        .with_assumptions(&MOCK),
    );

    // Report binds rd (P2).
    let report = mock.report_b64.as_slice();
    let expected_report = mock_report_bytes(input.expected_rd);
    let title = "Mock report equals rd recomputed from your nonce and the ledger";
    claims.push(
        if bool::from(report.ct_eq(&expected_report)) {
            Claim::pass(
                ids::PLATFORM_MOCK_REPORT_DATA,
                title,
                format!("report carries rd {}", input.expected_rd),
            )
        } else {
            Claim::fail(
                ids::PLATFORM_MOCK_REPORT_DATA,
                title,
                "mock report does not carry the recomputed rd",
            )
        }
        .with_roots(&[roots::LOC])
        .with_assumptions(&MOCK),
    );

    // Quote (P2).
    let qd = compute_qd(input.expected_rd, report);
    let title = "Mock quote binds rd and the report; signed PCR values";
    let quote = (|| -> Result<(), String> {
        if !bool::from(mock.qd.0.ct_eq(&qd.0)) {
            return Err("qd does not equal compute_qd(rd, report)".into());
        }
        let keys: Vec<u8> = mock.pcrs.keys().copied().collect();
        if keys != QUOTED_PCRS {
            return Err(format!("PCRs {keys:?} differ from {QUOTED_PCRS:?}"));
        }
        let key = key.ok_or("no valid signer key")?;
        let sig = Signature::from_slice(mock.signature_b64.as_slice())
            .map_err(|_| "signature is not 64 bytes".to_string())?;
        let msg = mock_quote_message(&qd, &mock.pcrs).map_err(|e| e.to_string())?;
        key.verify_strict(&msg, &sig)
            .map_err(|_| "mock signature does not verify".to_string())
    })();
    let verified_pcrs = match (&quote, pinned_ok) {
        (Ok(()), true) => Some(mock.pcrs.clone()),
        _ => None,
    };
    claims.push(
        match quote {
            Ok(()) => Claim::pass(
                ids::PLATFORM_MOCK_QUOTE,
                title,
                format!("mock signature valid; qd {qd}; PCRs {QUOTED_PCRS:?}"),
            ),
            Err(e) => Claim::fail(ids::PLATFORM_MOCK_QUOTE, title, e),
        }
        .with_roots(&[roots::LOC])
        .with_assumptions(&MOCK),
    );

    // Identity (P3) and firmware (P4) do not exist on the mock platform.
    claims.push(
        Claim::new(
            ids::PLATFORM_MOCK_IDENTITY,
            "Machine identity",
            ClaimStatus::Info,
            "the mock platform has no machine identity",
        )
        .with_assumptions(&MOCK),
    );

    PlatformClaims {
        platform: Platform::Mock,
        claims,
        verified_pcrs,
        td_report_data: None,
    }
}
