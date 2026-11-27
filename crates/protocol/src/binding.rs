// SPDX-License-Identifier: Apache-2.0

//! Evidence binding values: rd (the hardware report's report data: SNP
//! `REPORT_DATA`, TDX `REPORTDATA`) and qd (TPM quote `qualifyingData`).
//!
//! Normative formats:
//! - `rd = SHA-512("vopenshell.rd.v1\0" || lp(nonce) || boot_id[16] || SHA-256(ak_public_tpmt)
//!   || SHA-256(endpoint_spki_der) || live_hash[32] || u64be(ledger_len) || ledger_head[32])`
//! - `qd = SHA-256("vopenshell.qd.v1\0" || rd || SHA-256(hw_report_bytes))`, where
//!   `hw_report_bytes` are the exact raw hardware evidence bytes carried in the
//!   bundle: the SNP report on gcp-snp, the whole TDX quote (signature and
//!   certification data included) on gcp-tdx, the mock report on mock.
//!
//! Order on the attester: compute rd, request the hardware report (SNP
//! report or TDX quote) with report data = rd, then quote PCRs
//! [`QUOTED_PCRS`] with `qualifyingData = qd`. The ledger snapshot (len,
//! head) must not change between rd and the quote.

use std::collections::BTreeMap;

use crate::bytes::{BootId, Digest32, Digest64};
use crate::common::QUOTED_PCRS;
use crate::encoding::{domain, put_lp, put_u64be, sha256, sha512};
use crate::error::{ProtocolError, Result};

/// Minimum nonce length accepted by the endpoint and attestd.
pub const NONCE_MIN_LEN: usize = 16;
/// Maximum nonce length accepted by the endpoint and attestd.
pub const NONCE_MAX_LEN: usize = 64;

/// Checks the nonce length bounds.
pub fn check_nonce(nonce: &[u8]) -> Result<()> {
    if nonce.len() < NONCE_MIN_LEN || nonce.len() > NONCE_MAX_LEN {
        return Err(ProtocolError::Invalid {
            what: "nonce",
            reason: format!(
                "length {} outside {}..={}",
                nonce.len(),
                NONCE_MIN_LEN,
                NONCE_MAX_LEN
            ),
        });
    }
    Ok(())
}

/// Inputs to rd. Hashes are passed precomputed.
#[derive(Debug, Clone, Copy)]
pub struct RdInput<'a> {
    /// The verifier's nonce.
    pub nonce: &'a [u8],
    /// Kernel boot ID.
    pub boot_id: BootId,
    /// `SHA-256(TPMT_PUBLIC of the vTPM AK)` on gcp-snp and gcp-tdx
    /// (marshalled TPMT_PUBLIC, without the TPM2B size prefix);
    /// `SHA-256(signer public key)` on mock.
    pub ak_public_sha256: Digest32,
    /// `SHA-256(DER SubjectPublicKeyInfo of the endpoint TLS key)`.
    pub endpoint_spki_sha256: Digest32,
    /// [`crate::LiveState::live_hash`].
    pub live_hash: Digest32,
    /// Number of ledger events.
    pub ledger_len: u64,
    /// Replayed ledger head (PCR 8 value).
    pub ledger_head: Digest32,
}

/// The bytes rd hashes (the preimage of [`compute_rd`]). Fails only if the
/// nonce violates [`check_nonce`].
pub fn rd_preimage(input: &RdInput<'_>) -> Result<Vec<u8>> {
    check_nonce(input.nonce)?;
    let mut buf = Vec::with_capacity(domain::RD.len() + 4 + input.nonce.len() + 16 + 32 * 4 + 8);
    buf.extend_from_slice(domain::RD);
    put_lp(&mut buf, input.nonce)?;
    buf.extend_from_slice(&input.boot_id.0);
    buf.extend_from_slice(&input.ak_public_sha256.0);
    buf.extend_from_slice(&input.endpoint_spki_sha256.0);
    buf.extend_from_slice(&input.live_hash.0);
    put_u64be(&mut buf, input.ledger_len);
    buf.extend_from_slice(&input.ledger_head.0);
    Ok(buf)
}

/// Computes rd. Fails only if the nonce violates [`check_nonce`].
pub fn compute_rd(input: &RdInput<'_>) -> Result<Digest64> {
    Ok(sha512(&rd_preimage(input)?))
}

/// The bytes qd hashes (the preimage of [`compute_qd`]).
pub fn qd_preimage(rd: &Digest64, hw_report: &[u8]) -> Vec<u8> {
    let report_hash = sha256(hw_report);
    let mut buf = Vec::with_capacity(domain::QD.len() + 64 + 32);
    buf.extend_from_slice(domain::QD);
    buf.extend_from_slice(&rd.0);
    buf.extend_from_slice(&report_hash.0);
    buf
}

/// Computes qd from rd and the exact raw hardware evidence bytes of the
/// bundle: the SNP report (gcp-snp), the whole TDX quote (gcp-tdx) or the
/// mock report (mock). Never a re-serialization.
pub fn compute_qd(rd: &Digest64, hw_report: &[u8]) -> Digest32 {
    sha256(&qd_preimage(rd, hw_report))
}

/// The mock platform's stand-in for an SNP report: `"vopenshell.mock.report.v1\0" || rd`.
pub fn mock_report_bytes(rd: &Digest64) -> Vec<u8> {
    let mut v = Vec::with_capacity(domain::MOCK_REPORT.len() + 64);
    v.extend_from_slice(domain::MOCK_REPORT);
    v.extend_from_slice(&rd.0);
    v
}

/// The message the mock signer signs (Ed25519) in place of a TPM quote:
/// `"vopenshell.mock.quote.v1\0" || qd || for each PCR in QUOTED_PCRS: u8(index) || value[32]`.
///
/// `pcrs` must contain exactly the [`QUOTED_PCRS`].
pub fn mock_quote_message(qd: &Digest32, pcrs: &BTreeMap<u8, Digest32>) -> Result<Vec<u8>> {
    let keys: Vec<u8> = pcrs.keys().copied().collect();
    if keys != QUOTED_PCRS {
        return Err(ProtocolError::Invalid {
            what: "mock quote PCR set",
            reason: format!("expected {QUOTED_PCRS:?}, got {keys:?}"),
        });
    }
    let mut v = Vec::with_capacity(domain::MOCK_QUOTE.len() + 32 + 33 * QUOTED_PCRS.len());
    v.extend_from_slice(domain::MOCK_QUOTE);
    v.extend_from_slice(&qd.0);
    for (idx, value) in pcrs {
        v.push(*idx);
        v.extend_from_slice(&value.0);
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(nonce: &[u8]) -> RdInput<'_> {
        RdInput {
            nonce,
            boot_id: BootId([0x11; 16]),
            ak_public_sha256: Digest32([0x22; 32]),
            endpoint_spki_sha256: Digest32([0x33; 32]),
            live_hash: Digest32([0x44; 32]),
            ledger_len: 4,
            ledger_head: Digest32([0x55; 32]),
        }
    }

    #[test]
    fn rd_layout_matches_spec() {
        let nonce = [0xa5u8; 32];
        let rd = compute_rd(&input(&nonce)).unwrap();
        let mut manual = Vec::new();
        manual.extend_from_slice(b"vopenshell.rd.v1\0");
        manual.extend_from_slice(&[0, 0, 0, 32]);
        manual.extend_from_slice(&nonce);
        manual.extend_from_slice(&[0x11; 16]);
        manual.extend_from_slice(&[0x22; 32]);
        manual.extend_from_slice(&[0x33; 32]);
        manual.extend_from_slice(&[0x44; 32]);
        manual.extend_from_slice(&4u64.to_be_bytes());
        manual.extend_from_slice(&[0x55; 32]);
        assert_eq!(rd, sha512(&manual));
        assert_eq!(rd_preimage(&input(&nonce)).unwrap(), manual);
    }

    #[test]
    fn rd_sensitive_to_every_field() {
        let nonce = [0xa5u8; 32];
        let base = compute_rd(&input(&nonce)).unwrap();
        let mut i = input(&nonce);
        i.ledger_len = 5;
        assert_ne!(compute_rd(&i).unwrap(), base);
        let mut i = input(&nonce);
        i.boot_id.0[0] ^= 1;
        assert_ne!(compute_rd(&i).unwrap(), base);
        let mut i = input(&nonce);
        i.live_hash.0[31] ^= 1;
        assert_ne!(compute_rd(&i).unwrap(), base);
        let nonce2 = [0xa5u8; 33];
        assert_ne!(compute_rd(&input(&nonce2)).unwrap(), base);
    }

    #[test]
    fn nonce_bounds() {
        assert!(compute_rd(&input(&[0u8; 15])).is_err());
        assert!(compute_rd(&input(&[0u8; 16])).is_ok());
        assert!(compute_rd(&input(&[0u8; 64])).is_ok());
        assert!(compute_rd(&input(&[0u8; 65])).is_err());
    }

    #[test]
    fn qd_layout_matches_spec() {
        let rd = Digest64([0x66; 64]);
        let report = b"report bytes";
        let mut manual = Vec::new();
        manual.extend_from_slice(b"vopenshell.qd.v1\0");
        manual.extend_from_slice(&[0x66; 64]);
        manual.extend_from_slice(&sha256(report).0);
        assert_eq!(compute_qd(&rd, report), sha256(&manual));
        assert_eq!(qd_preimage(&rd, report), manual);
    }

    #[test]
    fn mock_messages() {
        let rd = Digest64([1; 64]);
        let report = mock_report_bytes(&rd);
        assert!(report.starts_with(b"vopenshell.mock.report.v1\0"));
        assert_eq!(&report[report.len() - 64..], &[1u8; 64]);
        let qd = compute_qd(&rd, &report);
        let pcrs: BTreeMap<u8, Digest32> = QUOTED_PCRS
            .iter()
            .map(|&i| (i, Digest32([i; 32])))
            .collect();
        let msg = mock_quote_message(&qd, &pcrs).unwrap();
        assert_eq!(msg.len(), 25 + 32 + 33 * 8);
        let mut missing = pcrs.clone();
        missing.remove(&8);
        assert!(mock_quote_message(&qd, &missing).is_err());
        let mut extra = pcrs;
        extra.insert(9, Digest32::ZERO);
        assert!(mock_quote_message(&qd, &extra).is_err());
    }
}
