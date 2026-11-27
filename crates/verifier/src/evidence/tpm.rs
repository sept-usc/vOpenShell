// SPDX-License-Identifier: Apache-2.0

//! TPM 2.0 quote verification (Google vTPM AK).
//!
//! Structures are decoded by `tpm2-protocol`, with trailing bytes refused.
//! The profile checks below remain local and mandatory:
//! - AK public (TPMT_PUBLIC, no TPM2B size prefix): name alg SHA-256;
//!   attributes include `fixedTPM | fixedParent | sensitiveDataOrigin |
//!   restricted | sign` and exclude `decrypt` (an unrestricted key could sign
//!   forged TPMS_ATTEST data); no symmetric algorithm; either RSA (at least
//!   2048 bits, scheme RSASSA with SHA-256; GCE's AK) or ECC NIST P-256
//!   (scheme ECDSA with SHA-256, KDF null);
//! - attest: magic `TPM_GENERATED_VALUE` (0xff544347), type
//!   `TPM_ST_ATTEST_QUOTE` (0x8018), `qualifiedSigner` equal to the AK's
//!   qualified name as a primary key of the Endorsement hierarchy
//!   (`nameAlg || SHA-256(u32be(TPM_RH_ENDORSEMENT) || Name)`, Name =
//!   `nameAlg || SHA-256(TPMT_PUBLIC)`), which is where GCE's certified AK
//!   lives (checked against a real GCE quote);
//! - signature: TPMT_SIGNATURE of the AK's scheme with SHA-256
//!   (RSASSA-PKCS1-v1_5 or ECDSA) over the raw attest bytes;
//! - `extraData` equals the expected qd (constant-time);
//! - the PCR selection is exactly one SHA-256 bank selecting exactly the
//!   expected PCR set;
//! - `pcrDigest == SHA-256(concat of the PCR values in selection order)`.
//!   PCR claims are derived **only** from the signed selection; any extra or
//!   missing entry in the evidence's PCR map is an error.

use std::collections::BTreeMap;

use sha2::Sha256;
use signature::Verifier;
use subtle::ConstantTimeEq;
use tpm2_protocol::TpmUnmarshal;
use tpm2_protocol::data::{
    TpmsAttest, TpmtPublic, TpmtSignature, TpmuAsymScheme, TpmuAttest, TpmuPublicId,
    TpmuPublicParms, TpmuSignature,
};
use vopenshell_protocol::Digest32;

use crate::error::VerifyError;

/// `TPM_GENERATED_VALUE`.
pub const TPM_GENERATED_VALUE: u32 = 0xff54_4347;
/// `TPM_ST_ATTEST_QUOTE`.
pub const TPM_ST_ATTEST_QUOTE: u16 = 0x8018;
/// `TPM_ALG_SHA256`.
pub const TPM_ALG_SHA256: u16 = 0x000b;
/// `TPM_ALG_RSA`.
pub const TPM_ALG_RSA: u16 = 0x0001;
/// `TPM_ALG_RSASSA`.
pub const TPM_ALG_RSASSA: u16 = 0x0014;
/// `TPM_ALG_ECC`.
pub const TPM_ALG_ECC: u16 = 0x0023;
/// `TPM_ALG_ECDSA`.
pub const TPM_ALG_ECDSA: u16 = 0x0018;
/// `TPM_ALG_NULL`.
pub const TPM_ALG_NULL: u16 = 0x0010;
/// `TPM_ECC_NIST_P256`.
pub const TPM_ECC_NIST_P256: u16 = 0x0003;
/// `TPM_RH_ENDORSEMENT`.
pub const TPM_RH_ENDORSEMENT: u32 = 0x4000_000b;

/// TPMA_OBJECT bits.
pub mod attr {
    /// `fixedTPM`.
    pub const FIXED_TPM: u32 = 1 << 1;
    /// `fixedParent`.
    pub const FIXED_PARENT: u32 = 1 << 4;
    /// `sensitiveDataOrigin`.
    pub const SENSITIVE_DATA_ORIGIN: u32 = 1 << 5;
    /// `restricted`.
    pub const RESTRICTED: u32 = 1 << 16;
    /// `decrypt`.
    pub const DECRYPT: u32 = 1 << 17;
    /// `sign`.
    pub const SIGN: u32 = 1 << 18;
    /// Attributes an attestation key must have.
    pub const REQUIRED_AK: u32 =
        FIXED_TPM | FIXED_PARENT | SENSITIVE_DATA_ORIGIN | RESTRICTED | SIGN;
}

/// The AK's public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AkKey {
    /// RSA (GCE's AK).
    Rsa {
        /// Modulus, big-endian, no leading zero.
        modulus: Vec<u8>,
        /// Public exponent (0 in TPMT_PUBLIC means 65537).
        exponent: u32,
    },
    /// ECC NIST P-256.
    EccP256 {
        /// X coordinate (32 bytes, big-endian).
        x: Vec<u8>,
        /// Y coordinate (32 bytes, big-endian).
        y: Vec<u8>,
    },
}

/// A parsed and checked AK public area.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AkPublic {
    /// The marshalled TPMT_PUBLIC as received.
    pub tpmt_public: Vec<u8>,
    /// `nameAlg`.
    pub name_alg: u16,
    /// `objectAttributes`.
    pub object_attributes: u32,
    /// The key.
    pub key: AkKey,
}

impl AkPublic {
    /// `SHA-256(tpmt_public)`, the value bound into rd.
    pub fn sha256(&self) -> Digest32 {
        vopenshell_protocol::sha256(&self.tpmt_public)
    }

    /// The TPM Name: `nameAlg || SHA-256(TPMT_PUBLIC)`.
    pub fn name(&self) -> Vec<u8> {
        let mut n = self.name_alg.to_be_bytes().to_vec();
        n.extend_from_slice(&self.sha256().0);
        n
    }

    /// The qualified name of this key as a primary key of the Endorsement
    /// hierarchy: `nameAlg || SHA-256(u32be(TPM_RH_ENDORSEMENT) || Name)`.
    /// A quote's `qualifiedSigner` must equal it.
    pub fn endorsement_primary_qualified_name(&self) -> Vec<u8> {
        let mut buf = TPM_RH_ENDORSEMENT.to_be_bytes().to_vec();
        buf.extend_from_slice(&self.name());
        let mut qn = self.name_alg.to_be_bytes().to_vec();
        qn.extend_from_slice(&vopenshell_protocol::sha256(&buf).0);
        qn
    }

    /// The key as an `rsa` public key (RSA AKs only).
    pub fn rsa_key(&self) -> Result<rsa::RsaPublicKey, VerifyError> {
        match &self.key {
            AkKey::Rsa { modulus, exponent } => rsa::RsaPublicKey::new(
                rsa::BigUint::from_bytes_be(modulus),
                rsa::BigUint::from(*exponent),
            )
            .map_err(|e| err(format!("AK RSA key: {e}"))),
            AkKey::EccP256 { .. } => Err(err("AK is not an RSA key")),
        }
    }

    /// The key as a P-256 verifying key (ECC AKs only).
    pub fn p256_key(&self) -> Result<p256::ecdsa::VerifyingKey, VerifyError> {
        match &self.key {
            AkKey::EccP256 { x, y } => {
                let mut sec1 = vec![0x04];
                sec1.extend_from_slice(x);
                sec1.extend_from_slice(y);
                p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1)
                    .map_err(|_| err("AK ECC point is not on P-256"))
            }
            AkKey::Rsa { .. } => Err(err("AK is not an ECC key")),
        }
    }
}

/// Parsed TPMS_ATTEST of a quote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuoteInfo {
    /// `qualifiedSigner` (TPM2B_NAME contents).
    pub qualified_signer: Vec<u8>,
    /// `extraData` (qualifying data).
    pub extra_data: Vec<u8>,
    /// `clockInfo.clock`.
    pub clock: u64,
    /// `clockInfo.resetCount`.
    pub reset_count: u32,
    /// `clockInfo.restartCount`.
    pub restart_count: u32,
    /// `clockInfo.safe`.
    pub safe: bool,
    /// `firmwareVersion`.
    pub firmware_version: u64,
    /// Selected PCR bank hash algorithm (one bank only).
    pub pcr_bank: u16,
    /// Selected PCR indices, ascending.
    pub pcr_indices: Vec<u8>,
    /// `pcrDigest`.
    pub pcr_digest: Vec<u8>,
}

/// A quote whose signature, qualifying data and PCR digest all verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedQuote {
    /// Parsed attest structure.
    pub info: QuoteInfo,
    /// PCR values proven by the signed digest (exactly the selection).
    pub pcrs: BTreeMap<u8, Digest32>,
}

fn err(msg: impl Into<String>) -> VerifyError {
    VerifyError::Tpm(msg.into())
}

/// Decode one complete wire structure. Signatures and AK names still use
/// the original bytes, never the library's re-encoding.
fn decode<T: TpmUnmarshal>(raw: &[u8], what: &str) -> Result<T, VerifyError> {
    let (value, trailing) = T::unmarshal(raw).map_err(|e| err(format!("{what}: {e}")))?;
    if !trailing.is_empty() {
        return Err(err(format!("{what}: trailing bytes")));
    }
    Ok(value)
}

/// Parses and checks an AK TPMT_PUBLIC (see module docs).
pub fn parse_ak_public(tpmt_public: &[u8]) -> Result<AkPublic, VerifyError> {
    let public: TpmtPublic = decode(tpmt_public, "AK TPMT_PUBLIC")?;
    let name_alg = public.name_alg.value();
    if name_alg != TPM_ALG_SHA256 {
        return Err(err(format!("AK nameAlg 0x{name_alg:04x} is not SHA-256")));
    }
    let attrs = public.object_attributes.bits();
    if attrs & attr::REQUIRED_AK != attr::REQUIRED_AK || attrs & attr::DECRYPT != 0 {
        return Err(err(
            "AK attributes must include fixedTPM, fixedParent, sensitiveDataOrigin, restricted and sign, and exclude decrypt",
        ));
    }
    let key = match (public.parameters, public.unique) {
        (TpmuPublicParms::Rsa(params), TpmuPublicId::Rsa(modulus)) => {
            if params.symmetric.algorithm.value() != TPM_ALG_NULL {
                return Err(err("AK has a symmetric algorithm"));
            }
            if params.scheme.scheme.value() != TPM_ALG_RSASSA
                || !matches!(params.scheme.details, TpmuAsymScheme::Hash(h) if h.hash_alg.value() == TPM_ALG_SHA256)
            {
                return Err(err("AK scheme is not RSASSA with SHA-256"));
            }
            let bits = usize::from(params.key_bits.value());
            let exponent = match params.exponent.value() {
                0 => 65537,
                e => e,
            };
            if bits < crate::x509::MIN_RSA_BITS
                || modulus.len() * 8 != bits
                || modulus.first().is_none_or(|b| b & 0x80 == 0)
            {
                return Err(err(format!(
                    "AK modulus of {} bytes does not match keyBits {bits} (minimum 2048)",
                    modulus.len()
                )));
            }
            if exponent < 3 || exponent % 2 == 0 {
                return Err(err("AK RSA exponent is invalid"));
            }
            AkKey::Rsa {
                modulus: modulus.to_vec(),
                exponent,
            }
        }
        (TpmuPublicParms::Ecc(params), TpmuPublicId::Ecc(point)) => {
            if params.symmetric.algorithm.value() != TPM_ALG_NULL {
                return Err(err("AK has a symmetric algorithm"));
            }
            if params.scheme.scheme.value() != TPM_ALG_ECDSA
                || !matches!(params.scheme.details, TpmuAsymScheme::Hash(h) if h.hash_alg.value() == TPM_ALG_SHA256)
            {
                return Err(err("AK scheme is not ECDSA with SHA-256"));
            }
            if params.curve_id.value() != TPM_ECC_NIST_P256 {
                return Err(err("AK curve is not NIST P-256"));
            }
            if params.kdf.scheme.value() != TPM_ALG_NULL {
                return Err(err("AK has a KDF"));
            }
            if point.x.len() != 32 || point.y.len() != 32 {
                return Err(err("AK P-256 point coordinates must be 32 bytes"));
            }
            AkKey::EccP256 {
                x: point.x.to_vec(),
                y: point.y.to_vec(),
            }
        }
        _ => {
            return Err(err(format!(
                "AK type 0x{:04x} is not RSA or ECC",
                public.object_type.value()
            )));
        }
    };
    let ak = AkPublic {
        tpmt_public: tpmt_public.to_vec(),
        name_alg,
        object_attributes: attrs,
        key,
    };
    // Reject keys the crypto libraries would refuse later.
    match ak.key {
        AkKey::Rsa { .. } => {
            ak.rsa_key()?;
        }
        AkKey::EccP256 { .. } => {
            ak.p256_key()?;
        }
    }
    Ok(ak)
}

/// Parses a TPMS_ATTEST of type quote (magic and type checked here).
///
/// The magic is checked on the raw bytes before decoding, not left to
/// `tpm2-protocol` (whose decoder refuses another magic today). A
/// restricted AK signs bytes starting with `TPM_GENERATED_VALUE` only when
/// the TPM generated them (TPM2_Sign of external data needs a hash ticket,
/// which the TPM refuses for such data), so the magic is what keeps an AK
/// signature over caller-chosen bytes from passing as a quote.
pub fn parse_attest(attest: &[u8]) -> Result<QuoteInfo, VerifyError> {
    if attest.get(..4) != Some(TPM_GENERATED_VALUE.to_be_bytes().as_slice()) {
        return Err(err("attest magic is not TPM_GENERATED_VALUE"));
    }
    let decoded: TpmsAttest = decode(attest, "TPMS_ATTEST")?;
    let TpmuAttest::Quote(quote) = decoded.attested else {
        return Err(err("attest type is not TPM_ST_ATTEST_QUOTE"));
    };
    if quote.pcr_select.len() != 1 {
        return Err(err(format!(
            "quote selects {} PCR banks, expected exactly one",
            quote.pcr_select.len()
        )));
    }
    let selection = &quote.pcr_select[0];
    let mask = &selection.pcr_select;
    if !(3..=4).contains(&mask.len()) {
        return Err(err(format!("pcrSelect size {} is not 3 or 4", mask.len())));
    }
    let pcr_indices = (0..mask.len() * 8)
        .filter(|i| mask[i / 8] & (1 << (i % 8)) != 0)
        .map(|i| i as u8)
        .collect();
    Ok(QuoteInfo {
        qualified_signer: decoded.qualified_signer.to_vec(),
        extra_data: decoded.extra_data.to_vec(),
        clock: decoded.clock_info.clock.value(),
        reset_count: decoded.clock_info.reset_count.value(),
        restart_count: decoded.clock_info.restart_count.value(),
        safe: decoded.clock_info.safe.into(),
        firmware_version: decoded.firmware_version.value(),
        pcr_bank: selection.hash.value(),
        pcr_indices,
        pcr_digest: quote.pcr_digest.to_vec(),
    })
}

/// Verifies the TPMT_SIGNATURE (the AK's scheme, SHA-256) over the raw
/// attest bytes.
pub fn verify_signature(ak: &AkPublic, attest: &[u8], signature: &[u8]) -> Result<(), VerifyError> {
    let decoded: TpmtSignature = decode(signature, "TPMT_SIGNATURE")?;
    match (&ak.key, decoded.signature) {
        (AkKey::Rsa { modulus, .. }, TpmuSignature::Rsassa(sig)) => {
            if sig.hash.value() != TPM_ALG_SHA256 {
                return Err(err("quote signature hash is not SHA-256"));
            }
            if sig.sig.len() != modulus.len() {
                return Err(err("quote signature length differs from the modulus"));
            }
            let sig = rsa::pkcs1v15::Signature::try_from(sig.sig.as_ref())
                .map_err(|_| err("malformed RSA quote signature"))?;
            rsa::pkcs1v15::VerifyingKey::<Sha256>::new(ak.rsa_key()?)
                .verify(attest, &sig)
                .map_err(|_| err("quote signature does not verify with the AK"))
        }
        (AkKey::EccP256 { .. }, TpmuSignature::Ecdsa(sig)) => {
            if sig.hash.value() != TPM_ALG_SHA256 {
                return Err(err("quote signature hash is not SHA-256"));
            }
            let rr = &sig.signature_r;
            let ss = &sig.signature_s;
            if rr.len() > 32 || ss.len() > 32 {
                return Err(err("ECDSA quote signature component too long"));
            }
            let mut rs = [0u8; 64];
            rs[32 - rr.len()..32].copy_from_slice(rr);
            rs[64 - ss.len()..].copy_from_slice(ss);
            let sig = p256::ecdsa::Signature::from_slice(&rs)
                .map_err(|_| err("malformed ECDSA quote signature"))?;
            ak.p256_key()?
                .verify(attest, &sig)
                .map_err(|_| err("quote signature does not verify with the AK"))
        }
        _ => Err(err(format!(
            "quote signature algorithm 0x{:04x} does not match the AK scheme",
            decoded.sig_alg.value()
        ))),
    }
}

/// Full quote check: signature, `qualifiedSigner` equal to the AK's
/// Endorsement-hierarchy qualified name,
/// `extraData == expected_qd`, selection == `expected_pcrs` (SHA-256 bank),
/// and the PCR digest over `pcr_values` (whose keys must equal the
/// selection exactly).
pub fn verify_quote(
    ak: &AkPublic,
    attest: &[u8],
    signature: &[u8],
    expected_qd: &Digest32,
    expected_pcrs: &[u8],
    pcr_values: &BTreeMap<u8, Digest32>,
) -> Result<VerifiedQuote, VerifyError> {
    verify_signature(ak, attest, signature)?;
    let info = parse_attest(attest)?;
    if !bool::from(
        info.qualified_signer
            .as_slice()
            .ct_eq(&ak.endorsement_primary_qualified_name()),
    ) {
        return Err(err(
            "quote qualifiedSigner is not the AK's qualified name in the Endorsement hierarchy",
        ));
    }
    if !bool::from(info.extra_data.as_slice().ct_eq(&expected_qd.0)) {
        return Err(err("quote extraData does not equal the recomputed qd"));
    }
    if info.pcr_bank != TPM_ALG_SHA256 {
        return Err(err("quote PCR bank is not SHA-256"));
    }
    let mut expected: Vec<u8> = expected_pcrs.to_vec();
    expected.sort_unstable();
    expected.dedup();
    if info.pcr_indices != expected {
        return Err(err(format!(
            "quote selects PCRs {:?}, expected {:?}",
            info.pcr_indices, expected
        )));
    }
    let keys: Vec<u8> = pcr_values.keys().copied().collect();
    if keys != info.pcr_indices {
        return Err(err(format!(
            "evidence PCR values cover {keys:?}, the quote selects {:?}",
            info.pcr_indices
        )));
    }
    let mut concat = Vec::with_capacity(32 * keys.len());
    for v in pcr_values.values() {
        concat.extend_from_slice(&v.0);
    }
    let digest = vopenshell_protocol::sha256(&concat);
    if !bool::from(info.pcr_digest.as_slice().ct_eq(&digest.0)) {
        return Err(err("PCR values do not match the signed PCR digest"));
    }
    Ok(VerifiedQuote {
        info,
        pcrs: pcr_values.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TestPki;
    use vopenshell_protocol::QUOTED_PCRS;

    fn pcrs() -> BTreeMap<u8, Digest32> {
        QUOTED_PCRS
            .iter()
            .map(|&i| (i, Digest32([i; 32])))
            .collect()
    }

    #[test]
    fn rsa_quote_roundtrip() {
        let pki = TestPki::get();
        let ak = parse_ak_public(&pki.ak_tpmt_public).unwrap();
        assert!(matches!(
            ak.key,
            AkKey::Rsa {
                exponent: 65537,
                ..
            }
        ));
        assert_eq!(ak.name().len(), 34);
        assert_eq!(ak.endorsement_primary_qualified_name().len(), 34);
        assert_ne!(ak.name(), ak.endorsement_primary_qualified_name());
        let qd = Digest32([7; 32]);
        let (attest, sig) = pki.quote(&qd, &pcrs());
        let v = verify_quote(&ak, &attest, &sig, &qd, &QUOTED_PCRS, &pcrs()).unwrap();
        assert_eq!(v.pcrs, pcrs());
        assert_eq!(v.info.pcr_indices, QUOTED_PCRS.to_vec());
    }

    #[test]
    fn quote_negative() {
        let pki = TestPki::get();
        let ak = parse_ak_public(&pki.ak_tpmt_public).unwrap();
        let qd = Digest32([7; 32]);
        let (attest, sig) = pki.quote(&qd, &pcrs());
        let check = |attest: &[u8],
                     sig: &[u8],
                     qd: &Digest32,
                     sel: &[u8],
                     p: &BTreeMap<u8, Digest32>,
                     needle: &str| {
            let e = verify_quote(&ak, attest, sig, qd, sel, p)
                .unwrap_err()
                .to_string();
            assert!(e.contains(needle), "{e} does not contain {needle}");
        };
        // Bad signature.
        let mut bad = sig.clone();
        let n = bad.len();
        bad[n - 1] ^= 1;
        check(&attest, &bad, &qd, &QUOTED_PCRS, &pcrs(), "does not verify");
        // Tampered attest.
        let mut t = attest.clone();
        t[20] ^= 1;
        check(&t, &sig, &qd, &QUOTED_PCRS, &pcrs(), "does not verify");
        // Wrong qd (stale nonce).
        check(
            &attest,
            &sig,
            &Digest32([8; 32]),
            &QUOTED_PCRS,
            &pcrs(),
            "extraData",
        );
        // Wrong PCR value in the evidence map.
        let mut p = pcrs();
        p.insert(11, Digest32([0xee; 32]));
        check(&attest, &sig, &qd, &QUOTED_PCRS, &p, "PCR digest");
        // Extra / missing PCR in the evidence map.
        let mut p = pcrs();
        p.insert(9, Digest32::ZERO);
        check(&attest, &sig, &qd, &QUOTED_PCRS, &p, "cover");
        let mut p = pcrs();
        p.remove(&13);
        check(&attest, &sig, &qd, &QUOTED_PCRS, &p, "cover");
        // Selection differs from the expected set.
        check(&attest, &sig, &qd, &[0, 2, 4, 7, 11], &pcrs(), "selects");
        // Signed by the AK but naming another signer, or the AK's
        // unqualified Name (not an Endorsement-hierarchy primary).
        let other = pki.quote_with_name(&qd, &pcrs(), &[0u8; 34]);
        check(
            &other.0,
            &other.1,
            &qd,
            &QUOTED_PCRS,
            &pcrs(),
            "qualifiedSigner",
        );
        let other = pki.quote_with_name(&qd, &pcrs(), &ak.name());
        check(
            &other.0,
            &other.1,
            &qd,
            &QUOTED_PCRS,
            &pcrs(),
            "qualifiedSigner",
        );
        // Trailing bytes in the signature.
        let mut long = sig.clone();
        long.push(0);
        check(&attest, &long, &qd, &QUOTED_PCRS, &pcrs(), "trailing");
        // Signed by the AK, but not TPM-generated: another magic is refused
        // by this module's own check, whatever the decoder does.
        for magic in [0xff54_4346u32, 0, u32::MAX] {
            let mut t = attest.clone();
            t[..4].copy_from_slice(&magic.to_be_bytes());
            let resigned = pki.sign_attest(&t);
            check(
                &t,
                &resigned,
                &qd,
                &QUOTED_PCRS,
                &pcrs(),
                "attest magic is not TPM_GENERATED_VALUE",
            );
            let e = parse_attest(&t).unwrap_err().to_string();
            assert!(e.contains("TPM_GENERATED_VALUE"), "{e}");
        }
        assert!(parse_attest(&attest[..3]).is_err());
    }

    #[test]
    fn ak_public_rules() {
        let pki = TestPki::get();
        let good = pki.ak_tpmt_public.clone();
        parse_ak_public(&good).unwrap();
        // Unrestricted key (clear the restricted bit).
        let mut t = good.clone();
        let a = u32::from_be_bytes(t[4..8].try_into().unwrap()) & !attr::RESTRICTED;
        t[4..8].copy_from_slice(&a.to_be_bytes());
        assert!(parse_ak_public(&t).is_err());
        // Decrypt bit.
        let mut t = good.clone();
        let a = u32::from_be_bytes(t[4..8].try_into().unwrap()) | attr::DECRYPT;
        t[4..8].copy_from_slice(&a.to_be_bytes());
        assert!(parse_ak_public(&t).is_err());
        // SHA-1 name algorithm.
        let mut t = good.clone();
        t[2..4].copy_from_slice(&0x0004u16.to_be_bytes());
        assert!(parse_ak_public(&t).is_err());
        // Trailing and truncated.
        let mut t = good.clone();
        t.push(0);
        assert!(parse_ak_public(&t).is_err());
        assert!(parse_ak_public(&good[..good.len() - 1]).is_err());
        // TPM2B-prefixed input is not accepted.
        let mut t = (good.len() as u16).to_be_bytes().to_vec();
        t.extend_from_slice(&good);
        assert!(parse_ak_public(&t).is_err());
    }

    #[test]
    fn ecc_p256_ak() {
        use p256::ecdsa::signature::Signer;
        // Deterministic test key.
        let sk = p256::ecdsa::SigningKey::from_slice(&[0x21; 32]).unwrap();
        let point = sk.verifying_key().to_encoded_point(false);
        let mut t = Vec::new();
        t.extend_from_slice(&TPM_ALG_ECC.to_be_bytes());
        t.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
        t.extend_from_slice(&attr::REQUIRED_AK.to_be_bytes());
        t.extend_from_slice(&0u16.to_be_bytes());
        t.extend_from_slice(&TPM_ALG_NULL.to_be_bytes());
        t.extend_from_slice(&TPM_ALG_ECDSA.to_be_bytes());
        t.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
        t.extend_from_slice(&TPM_ECC_NIST_P256.to_be_bytes());
        t.extend_from_slice(&TPM_ALG_NULL.to_be_bytes());
        t.extend_from_slice(&32u16.to_be_bytes());
        t.extend_from_slice(point.x().unwrap());
        t.extend_from_slice(&32u16.to_be_bytes());
        t.extend_from_slice(point.y().unwrap());
        let ak = parse_ak_public(&t).unwrap();
        let qd = Digest32([3; 32]);
        let attest = crate::test_support::build_attest(
            &ak.endorsement_primary_qualified_name(),
            &qd,
            &pcrs(),
        );
        let sig: p256::ecdsa::Signature = sk.sign(&attest);
        let (r, s) = sig.split_bytes();
        let mut ts = Vec::new();
        ts.extend_from_slice(&TPM_ALG_ECDSA.to_be_bytes());
        ts.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
        ts.extend_from_slice(&32u16.to_be_bytes());
        ts.extend_from_slice(&r);
        ts.extend_from_slice(&32u16.to_be_bytes());
        ts.extend_from_slice(&s);
        verify_quote(&ak, &attest, &ts, &qd, &QUOTED_PCRS, &pcrs()).unwrap();
        // An RSASSA signature structure is refused for an ECC AK.
        let mut wrong = ts.clone();
        wrong[0..2].copy_from_slice(&TPM_ALG_RSASSA.to_be_bytes());
        assert!(verify_signature(&ak, &attest, &wrong).is_err());
    }
}
