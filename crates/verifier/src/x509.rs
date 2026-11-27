// SPDX-License-Identifier: Apache-2.0

//! X.509 helpers shared by the AMD (VCEK -> ASK -> ARK) and Google
//! (AK -> intermediate -> root) chains.
//!
//! Signatures are always verified over the `tbsCertificate` bytes exactly as
//! received. Supported signature algorithms: RSASSA-PKCS1-v1_5 with SHA-256,
//! SHA-384 or SHA-512; RSASSA-PSS (hash = MGF1 hash, salt = hash length,
//! trailer 1) with SHA-256, SHA-384 or SHA-512; ECDSA P-256/SHA-256 and
//! P-384/SHA-384. RSA keys must have at least 2048 bits. Everything else is
//! rejected.

use const_oid::ObjectIdentifier;
use der::{Decode, Encode};
use sha2::{Sha256, Sha384, Sha512};
use signature::Verifier;
use spki::SubjectPublicKeyInfoOwned;
use subtle::ConstantTimeEq;
use vopenshell_protocol::Digest32;
use x509_cert::Certificate;
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage};

use crate::der_lite::{self, DerReader, tag};

/// Object identifiers used by this crate.
pub(crate) mod oid {
    use const_oid::ObjectIdentifier as O;

    pub const RSA_ENCRYPTION: O = O::new_unwrap("1.2.840.113549.1.1.1");
    pub const SHA256_WITH_RSA: O = O::new_unwrap("1.2.840.113549.1.1.11");
    pub const SHA384_WITH_RSA: O = O::new_unwrap("1.2.840.113549.1.1.12");
    pub const SHA512_WITH_RSA: O = O::new_unwrap("1.2.840.113549.1.1.13");
    pub const RSASSA_PSS: O = O::new_unwrap("1.2.840.113549.1.1.10");
    pub const MGF1: O = O::new_unwrap("1.2.840.113549.1.1.8");
    pub const SHA256: O = O::new_unwrap("2.16.840.1.101.3.4.2.1");
    pub const SHA384: O = O::new_unwrap("2.16.840.1.101.3.4.2.2");
    pub const SHA512: O = O::new_unwrap("2.16.840.1.101.3.4.2.3");
    pub const EC_PUBLIC_KEY: O = O::new_unwrap("1.2.840.10045.2.1");
    pub const SECP256R1: O = O::new_unwrap("1.2.840.10045.3.1.7");
    pub const SECP384R1: O = O::new_unwrap("1.3.132.0.34");
    pub const ECDSA_SHA256: O = O::new_unwrap("1.2.840.10045.4.3.2");
    pub const ECDSA_SHA384: O = O::new_unwrap("1.2.840.10045.4.3.3");

    pub const KEY_USAGE: O = O::new_unwrap("2.5.29.15");
    pub const SUBJECT_ALT_NAME: O = O::new_unwrap("2.5.29.17");
    pub const BASIC_CONSTRAINTS: O = O::new_unwrap("2.5.29.19");
    pub const EXT_KEY_USAGE: O = O::new_unwrap("2.5.29.37");
}

/// Minimum RSA modulus size accepted anywhere.
pub(crate) const MIN_RSA_BITS: usize = 2048;

/// A parsed certificate with its exact DER and signed bytes.
#[derive(Debug, Clone)]
pub(crate) struct ParsedCert {
    /// The DER as received.
    pub der: Vec<u8>,
    /// The `tbsCertificate` bytes as received.
    pub tbs_raw: Vec<u8>,
    /// Decoded form.
    pub cert: Certificate,
    /// SHA-256 of `der`.
    pub sha256: Digest32,
}

impl ParsedCert {
    /// Subject in RFC 4514 form, for messages.
    pub fn subject(&self) -> String {
        self.cert.tbs_certificate.subject.to_string()
    }

    /// The certificate's SubjectPublicKeyInfo.
    pub fn spki(&self) -> &SubjectPublicKeyInfoOwned {
        &self.cert.tbs_certificate.subject_public_key_info
    }

    /// Finds an extension by OID. Duplicates are rejected by [`parse_cert`].
    pub fn extension(&self, id: &ObjectIdentifier) -> Option<&Extension> {
        self.cert
            .tbs_certificate
            .extensions
            .as_ref()?
            .iter()
            .find(|e| &e.extn_id == id)
    }

    /// `basicConstraints`, if present.
    pub fn basic_constraints(&self) -> Result<Option<BasicConstraints>, String> {
        self.extension(&oid::BASIC_CONSTRAINTS)
            .map(|e| {
                BasicConstraints::from_der(e.extn_value.as_bytes())
                    .map_err(|err| format!("{}: bad basicConstraints: {err}", self.subject()))
            })
            .transpose()
    }

    /// `keyUsage`, if present.
    pub fn key_usage(&self) -> Result<Option<KeyUsage>, String> {
        self.extension(&oid::KEY_USAGE)
            .map(|e| {
                KeyUsage::from_der(e.extn_value.as_bytes())
                    .map_err(|err| format!("{}: bad keyUsage: {err}", self.subject()))
            })
            .transpose()
    }
}

/// Parses a DER certificate strictly.
///
/// Fails on trailing data, on a `tbsCertificate` that does not re-encode to
/// the received bytes (non-DER), on mismatched inner and outer signature
/// algorithms, on duplicate extensions, and on critical extensions other
/// than keyUsage, basicConstraints, extKeyUsage and subjectAltName.
pub(crate) fn parse_cert(der: &[u8]) -> Result<ParsedCert, String> {
    let cert =
        Certificate::from_der(der).map_err(|e| format!("certificate does not parse: {e}"))?;
    let tbs_raw = der_lite::raw_tbs(der)?.to_vec();
    let reencoded = cert
        .tbs_certificate
        .to_der()
        .map_err(|e| format!("certificate does not re-encode: {e}"))?;
    if reencoded != tbs_raw {
        return Err("certificate is not DER-encoded".into());
    }
    if cert.signature_algorithm != cert.tbs_certificate.signature {
        return Err("certificate signature algorithms disagree".into());
    }
    let parsed = ParsedCert {
        der: der.to_vec(),
        tbs_raw,
        sha256: vopenshell_protocol::sha256(der),
        cert,
    };
    if let Some(exts) = &parsed.cert.tbs_certificate.extensions {
        for (i, e) in exts.iter().enumerate() {
            if exts[..i].iter().any(|p| p.extn_id == e.extn_id) {
                return Err(format!(
                    "{}: duplicate extension {}",
                    parsed.subject(),
                    e.extn_id
                ));
            }
            let known = [
                oid::KEY_USAGE,
                oid::BASIC_CONSTRAINTS,
                oid::EXT_KEY_USAGE,
                oid::SUBJECT_ALT_NAME,
            ];
            if e.critical && !known.contains(&e.extn_id) {
                return Err(format!(
                    "{}: unsupported critical extension {}",
                    parsed.subject(),
                    e.extn_id
                ));
            }
        }
    }
    Ok(parsed)
}

/// Checks `notBefore <= now <= notAfter`.
pub(crate) fn check_validity(cert: &ParsedCert, now_unix: u64) -> Result<(), String> {
    let v = &cert.cert.tbs_certificate.validity;
    let not_before = v.not_before.to_unix_duration().as_secs();
    let not_after = v.not_after.to_unix_duration().as_secs();
    if now_unix < not_before {
        return Err(format!(
            "{}: not valid before {not_before} (now {now_unix})",
            cert.subject()
        ));
    }
    if now_unix > not_after {
        return Err(format!(
            "{}: expired at {not_after} (now {now_unix})",
            cert.subject()
        ));
    }
    Ok(())
}

/// Decodes an RSA public key from an SPKI and enforces the minimum size.
pub(crate) fn rsa_public_key(
    spki: &SubjectPublicKeyInfoOwned,
) -> Result<rsa::RsaPublicKey, String> {
    use rsa::pkcs8::DecodePublicKey;
    use rsa::traits::PublicKeyParts;
    if spki.algorithm.oid != oid::RSA_ENCRYPTION {
        return Err(format!("expected an RSA key, got {}", spki.algorithm.oid));
    }
    let der = spki.to_der().map_err(|e| e.to_string())?;
    let key = rsa::RsaPublicKey::from_public_key_der(&der)
        .map_err(|e| format!("bad RSA public key: {e}"))?;
    if key.n().bits() < MIN_RSA_BITS {
        return Err(format!("RSA key of {} bits is too small", key.n().bits()));
    }
    Ok(key)
}

/// The named curve of an EC SPKI.
fn ec_curve(spki: &SubjectPublicKeyInfoOwned) -> Result<ObjectIdentifier, String> {
    if spki.algorithm.oid != oid::EC_PUBLIC_KEY {
        return Err(format!("expected an EC key, got {}", spki.algorithm.oid));
    }
    let params = spki
        .algorithm
        .parameters
        .as_ref()
        .ok_or("EC key without curve parameters")?;
    params
        .decode_as::<ObjectIdentifier>()
        .map_err(|e| format!("EC key parameters: {e}"))
}

/// The P-384 key of an SPKI.
pub(crate) fn p384_key(
    spki: &SubjectPublicKeyInfoOwned,
) -> Result<p384::ecdsa::VerifyingKey, String> {
    if ec_curve(spki)? != oid::SECP384R1 {
        return Err("expected a P-384 key".into());
    }
    let point = spki
        .subject_public_key
        .as_bytes()
        .ok_or("EC point bit string has unused bits")?;
    p384::ecdsa::VerifyingKey::from_sec1_bytes(point).map_err(|_| "invalid P-384 point".into())
}

/// The P-256 key of an SPKI.
pub(crate) fn p256_key(
    spki: &SubjectPublicKeyInfoOwned,
) -> Result<p256::ecdsa::VerifyingKey, String> {
    if ec_curve(spki)? != oid::SECP256R1 {
        return Err("expected a P-256 key".into());
    }
    let point = spki
        .subject_public_key
        .as_bytes()
        .ok_or("EC point bit string has unused bits")?;
    p256::ecdsa::VerifyingKey::from_sec1_bytes(point).map_err(|_| "invalid P-256 point".into())
}

/// Hash algorithms allowed in signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    fn from_oid(o: &ObjectIdentifier) -> Option<Hash> {
        match *o {
            oid::SHA256 => Some(Hash::Sha256),
            oid::SHA384 => Some(Hash::Sha384),
            oid::SHA512 => Some(Hash::Sha512),
            _ => None,
        }
    }

    fn len(self) -> u64 {
        match self {
            Hash::Sha256 => 32,
            Hash::Sha384 => 48,
            Hash::Sha512 => 64,
        }
    }
}

/// Parses an `AlgorithmIdentifier` naming a hash, with absent or NULL
/// parameters.
fn hash_alg_id(raw: &[u8]) -> Result<Hash, String> {
    let seq = der_lite::single(raw, tag::SEQUENCE, "hash AlgorithmIdentifier")?;
    let mut r = DerReader::new(seq.value);
    let id = r.expect(tag::OID, "hash OID")?;
    if !r.is_empty() {
        let null = r.expect(tag::NULL, "hash parameters")?;
        if !null.value.is_empty() {
            return Err("hash parameters: NULL with content".into());
        }
    }
    r.finish("hash AlgorithmIdentifier")?;
    let id = ObjectIdentifier::from_bytes(id.value).map_err(|e| e.to_string())?;
    Hash::from_oid(&id).ok_or_else(|| format!("unsupported hash {id}"))
}

/// Parses RSASSA-PSS-params and returns (hash, salt length). Requires the
/// MGF1 hash to equal the message hash, the salt to equal the hash length,
/// and trailer field 1. An explicitly encoded default trailer field is
/// tolerated (AMD's certificates carry one).
fn pss_params(raw: &[u8]) -> Result<(Hash, usize), String> {
    let seq = der_lite::single(raw, tag::SEQUENCE, "RSASSA-PSS-params")?;
    let mut r = DerReader::new(seq.value);
    let hash_el = r.expect(tag::ctx_cons(0), "PSS hashAlgorithm")?;
    let hash = hash_alg_id(hash_el.value)?;
    let mgf_el = r.expect(tag::ctx_cons(1), "PSS maskGenAlgorithm")?;
    let mgf_seq = der_lite::single(mgf_el.value, tag::SEQUENCE, "PSS maskGenAlgorithm")?;
    let mut m = DerReader::new(mgf_seq.value);
    let mgf_id = m.expect(tag::OID, "MGF OID")?;
    let mgf_id = ObjectIdentifier::from_bytes(mgf_id.value).map_err(|e| e.to_string())?;
    if mgf_id != oid::MGF1 {
        return Err(format!("unsupported PSS mask generation {mgf_id}"));
    }
    let mgf_hash = hash_alg_id(m.read()?.raw)?;
    m.finish("PSS maskGenAlgorithm")?;
    if mgf_hash != hash {
        return Err("PSS MGF1 hash differs from the message hash".into());
    }
    let salt_el = r.expect(tag::ctx_cons(2), "PSS saltLength")?;
    let salt = der_lite::uint_u64(
        der_lite::single(salt_el.value, tag::INTEGER, "PSS saltLength")?.value,
        "PSS saltLength",
    )?;
    if salt != hash.len() {
        return Err(format!("PSS salt length {salt} is not the hash length"));
    }
    if !r.is_empty() {
        let tr = r.expect(tag::ctx_cons(3), "PSS trailerField")?;
        let t = der_lite::uint_u64(
            der_lite::single(tr.value, tag::INTEGER, "PSS trailerField")?.value,
            "PSS trailerField",
        )?;
        if t != 1 {
            return Err("PSS trailer field must be 1".into());
        }
    }
    r.finish("RSASSA-PSS-params")?;
    Ok((hash, salt as usize))
}

/// True if `alg` is RSASSA-PSS with SHA-384 (MGF1 with SHA-384, a 48-byte
/// salt, trailer field 1), the algorithm AMD signs its ARK, ASK and VCEK
/// certificates with. [`verify_with_spki`] accepts other RSA algorithms
/// too; the AMD chain requires this one (audit A69).
pub(crate) fn is_rsassa_pss_sha384(alg: &spki::AlgorithmIdentifierOwned) -> bool {
    alg.oid == oid::RSASSA_PSS
        && alg
            .parameters
            .as_ref()
            .and_then(|p| p.to_der().ok())
            .is_some_and(|raw| matches!(pss_params(&raw), Ok((Hash::Sha384, 48))))
}

/// Verifies `signature` over `message` with the issuer's key, using the
/// signature algorithm `alg`.
pub(crate) fn verify_with_spki(
    message: &[u8],
    alg: &spki::AlgorithmIdentifierOwned,
    signature: &[u8],
    issuer: &SubjectPublicKeyInfoOwned,
) -> Result<(), String> {
    let params_absent_or_null = || match &alg.parameters {
        None => true,
        Some(p) => p.is_null(),
    };
    let bad = |e: signature::Error| format!("signature does not verify: {e}");
    match alg.oid {
        oid::SHA256_WITH_RSA | oid::SHA384_WITH_RSA | oid::SHA512_WITH_RSA => {
            if !params_absent_or_null() {
                return Err("RSA PKCS#1 v1.5 signature with parameters".into());
            }
            let key = rsa_public_key(issuer)?;
            let sig = rsa::pkcs1v15::Signature::try_from(signature).map_err(bad)?;
            match alg.oid {
                oid::SHA256_WITH_RSA => rsa::pkcs1v15::VerifyingKey::<Sha256>::new(key)
                    .verify(message, &sig)
                    .map_err(bad),
                oid::SHA384_WITH_RSA => rsa::pkcs1v15::VerifyingKey::<Sha384>::new(key)
                    .verify(message, &sig)
                    .map_err(bad),
                _ => rsa::pkcs1v15::VerifyingKey::<Sha512>::new(key)
                    .verify(message, &sig)
                    .map_err(bad),
            }
        }
        oid::RSASSA_PSS => {
            let params = alg
                .parameters
                .as_ref()
                .ok_or("RSASSA-PSS without parameters")?
                .to_der()
                .map_err(|e| e.to_string())?;
            let (hash, salt) = pss_params(&params)?;
            let key = rsa_public_key(issuer)?;
            let sig = rsa::pss::Signature::try_from(signature).map_err(bad)?;
            match hash {
                Hash::Sha256 => rsa::pss::VerifyingKey::<Sha256>::new_with_salt_len(key, salt)
                    .verify(message, &sig)
                    .map_err(bad),
                Hash::Sha384 => rsa::pss::VerifyingKey::<Sha384>::new_with_salt_len(key, salt)
                    .verify(message, &sig)
                    .map_err(bad),
                Hash::Sha512 => rsa::pss::VerifyingKey::<Sha512>::new_with_salt_len(key, salt)
                    .verify(message, &sig)
                    .map_err(bad),
            }
        }
        oid::ECDSA_SHA256 => {
            if alg.parameters.is_some() {
                return Err("ECDSA signature algorithm with parameters".into());
            }
            let key = p256_key(issuer)?;
            let sig = p256::ecdsa::Signature::from_der(signature).map_err(bad)?;
            key.verify(message, &sig).map_err(bad)
        }
        oid::ECDSA_SHA384 => {
            if alg.parameters.is_some() {
                return Err("ECDSA signature algorithm with parameters".into());
            }
            let key = p384_key(issuer)?;
            let sig = p384::ecdsa::Signature::from_der(signature).map_err(bad)?;
            key.verify(message, &sig).map_err(bad)
        }
        other => Err(format!("unsupported signature algorithm {other}")),
    }
}

/// Verifies that `child` was signed by the holder of `issuer`'s key.
pub(crate) fn verify_issued_by(child: &ParsedCert, issuer: &ParsedCert) -> Result<(), String> {
    if child.cert.tbs_certificate.issuer != issuer.cert.tbs_certificate.subject {
        return Err(format!(
            "{}: issuer name does not match {}",
            child.subject(),
            issuer.subject()
        ));
    }
    let sig = child
        .cert
        .signature
        .as_bytes()
        .ok_or("signature bit string has unused bits")?;
    verify_with_spki(
        &child.tbs_raw,
        &child.cert.signature_algorithm,
        sig,
        issuer.spki(),
    )
    .map_err(|e| format!("{} signed by {}: {e}", child.subject(), issuer.subject()))
}

/// Requires `cert` to be a CA allowed to sign certificates (basicConstraints
/// `cA`, and a keyUsage, if present, with keyCertSign: RFC 5280 6.1.4 (n)),
/// with a path length constraint that permits `cas_below` CA certificates
/// under it.
fn check_ca(cert: &ParsedCert, cas_below: usize) -> Result<(), String> {
    let bc = cert
        .basic_constraints()?
        .ok_or_else(|| format!("{}: CA without basicConstraints", cert.subject()))?;
    if !bc.ca {
        return Err(format!("{}: issuer is not a CA", cert.subject()));
    }
    if let Some(limit) = bc.path_len_constraint
        && (limit as usize) < cas_below
    {
        return Err(format!(
            "{}: path length constraint exceeded",
            cert.subject()
        ));
    }
    if let Some(ku) = cert.key_usage()?
        && !ku.key_cert_sign()
    {
        return Err(format!("{}: keyUsage lacks keyCertSign", cert.subject()));
    }
    Ok(())
}

/// Builds and verifies a path from `leaf` to one of `roots` through
/// `intermediates`, checking every certificate's validity at `now_unix`.
/// Roots are matched byte for byte (they are pinned). Returns the SHA-256 of
/// each certificate, leaf first, root last.
pub(crate) fn build_chain(
    leaf: &ParsedCert,
    intermediates: &[ParsedCert],
    roots: &[ParsedCert],
    now_unix: u64,
    max_intermediates: usize,
) -> Result<Vec<Digest32>, String> {
    if roots.is_empty() {
        return Err("no pinned root certificate".into());
    }
    if roots
        .iter()
        .any(|r| bool::from(r.der.as_slice().ct_eq(leaf.der.as_slice())))
    {
        return Err("the leaf certificate is itself a root".into());
    }
    check_validity(leaf, now_unix)?;
    let mut path: Vec<&ParsedCert> = vec![leaf];
    let mut errors: Vec<String> = Vec::new();
    if walk(
        &mut path,
        intermediates,
        roots,
        now_unix,
        max_intermediates,
        &mut errors,
    ) {
        Ok(path.iter().map(|c| c.sha256).collect())
    } else {
        errors.dedup();
        if errors.is_empty() {
            Err(format!(
                "{}: no issuer found among {} intermediate(s) and {} root(s)",
                leaf.subject(),
                intermediates.len(),
                roots.len()
            ))
        } else {
            Err(errors.join("; "))
        }
    }
}

fn walk<'a>(
    path: &mut Vec<&'a ParsedCert>,
    intermediates: &'a [ParsedCert],
    roots: &'a [ParsedCert],
    now: u64,
    max_intermediates: usize,
    errors: &mut Vec<String>,
) -> bool {
    let current = *path.last().expect("path is never empty");
    let cas_below = path.len() - 1;
    for root in roots {
        if current.cert.tbs_certificate.issuer != root.cert.tbs_certificate.subject {
            continue;
        }
        let ok = verify_issued_by(current, root)
            .and_then(|_| check_ca(root, cas_below))
            .and_then(|_| check_validity(root, now));
        match ok {
            Ok(()) => {
                path.push(root);
                return true;
            }
            Err(e) => errors.push(e),
        }
    }
    if cas_below >= max_intermediates {
        return false;
    }
    for cand in intermediates {
        if current.cert.tbs_certificate.issuer != cand.cert.tbs_certificate.subject
            || path.iter().any(|p| p.der == cand.der)
        {
            continue;
        }
        let ok = verify_issued_by(current, cand)
            .and_then(|_| check_ca(cand, cas_below))
            .and_then(|_| check_validity(cand, now));
        match ok {
            Ok(()) => {
                path.push(cand);
                if walk(path, intermediates, roots, now, max_intermediates, errors) {
                    return true;
                }
                path.pop();
            }
            Err(e) => errors.push(e),
        }
    }
    false
}

/// Parses a list of DER certificates, dropping exact duplicates.
pub(crate) fn parse_all(ders: &[&[u8]], what: &str) -> Result<Vec<ParsedCert>, String> {
    let mut out: Vec<ParsedCert> = Vec::new();
    for der in ders {
        let c = parse_cert(der).map_err(|e| format!("{what}: {e}"))?;
        if !out.iter().any(|o| o.der == c.der) {
            out.push(c);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA256_OID: [u8; 11] = [
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
    ];

    fn alg_id(params: &[u8]) -> Vec<u8> {
        let mut v = vec![0x30, (SHA256_OID.len() + params.len()) as u8];
        v.extend_from_slice(&SHA256_OID);
        v.extend_from_slice(params);
        v
    }

    #[test]
    fn hash_alg_id_parameters_absent_or_empty_null() {
        assert!(matches!(hash_alg_id(&alg_id(&[])), Ok(Hash::Sha256)));
        assert!(matches!(
            hash_alg_id(&alg_id(&[0x05, 0x00])),
            Ok(Hash::Sha256)
        ));
        // A NULL with content, or other parameters, is refused.
        assert!(hash_alg_id(&alg_id(&[0x05, 0x01, 0x00])).is_err());
        assert!(hash_alg_id(&alg_id(&[0x04, 0x00])).is_err());
    }
}
