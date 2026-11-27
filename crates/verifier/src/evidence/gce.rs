// SPDX-License-Identifier: Apache-2.0

//! Google vTPM AK certificate checks.
//!
//! - Chain: AK certificate -> intermediate(s) -> a pinned Google EK/AK root
//!   from [`crate::TrustAnchors`]. Every signature is verified over the TBS
//!   bytes as received, validity times are checked against `now_unix`, CAs
//!   need basicConstraints `cA` and a keyUsage, if present, that allows
//!   `keyCertSign` (RFC 5280 6.1.4 (n); Google's pinned root and
//!   intermediates carry one), path length
//!   constraints are honoured, unknown critical extensions are rejected,
//!   and the root must equal a pinned anchor byte for byte. No network:
//!   intermediates come from the evidence, the collateral or the pinned
//!   copies, and none is trusted unless it chains to the root.
//! - The leaf must not be a CA and, if it has keyUsage, must allow
//!   digitalSignature.
//! - Key match: the AK certificate's SubjectPublicKeyInfo must be the same
//!   key as the quote's AK public area; a mismatch fails closed.
//! - Instance identity: extension [`GCE_INSTANCE_IDENTITY_OID`]
//!   (go-tpm-tools `gceInstanceInfo`): `SEQUENCE { zone UTF8String,
//!   projectNumber INTEGER, projectId UTF8String, instanceId INTEGER,
//!   instanceName UTF8String, securityProperties [0] EXPLICIT SEQUENCE {
//!   securityVersion [0] EXPLICIT INTEGER OPTIONAL, isProduction [1]
//!   EXPLICIT BOOLEAN OPTIONAL, ... } OPTIONAL, ... }`. Later
//!   context-specific elements (GCE adds `[2]`..`[5]` booleans today) are
//!   skipped; anything else unexpected is an error. Identity is never taken
//!   from instance metadata.

use const_oid::ObjectIdentifier;
use der::{Decode, Encode};
use rsa::traits::PublicKeyParts;
use spki::SubjectPublicKeyInfoOwned;
use vopenshell_protocol::Digest32;

use crate::anchors::TrustAnchors;
use crate::der_lite::{self, DerReader, tag};
use crate::error::VerifyError;
use crate::evidence::tpm::{AkKey, AkPublic};
use crate::x509;

/// OID of Google's instance identity extension in AK certificates.
pub const GCE_INSTANCE_IDENTITY_OID: &str = "1.3.6.1.4.1.11129.2.1.21";

const IDENTITY_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap(GCE_INSTANCE_IDENTITY_OID);

/// Maximum number of intermediates between the AK certificate and the root.
const MAX_INTERMEDIATES: usize = 3;

/// Maximum number of candidate intermediates (evidence, collateral and
/// pinned), bounding the path search an attacker can make the verifier do.
const MAX_INTERMEDIATE_POOL: usize = 16;

/// GCE instance identity from the AK certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GceInstanceIdentity {
    /// Zone, for example `us-central1-a`.
    pub zone: String,
    /// Project number.
    pub project_number: u64,
    /// Project ID.
    pub project_id: String,
    /// Instance ID.
    pub instance_id: u64,
    /// Instance name.
    pub instance_name: String,
    /// `securityProperties.securityVersion`, if present.
    pub security_version: Option<u64>,
    /// `securityProperties.isProduction`, if present.
    pub is_production: Option<bool>,
}

impl GceInstanceIdentity {
    /// `project/zone/instance (id)` for display.
    pub fn display(&self) -> String {
        format!(
            "{}/{}/{} (instance {}, project {})",
            self.project_id, self.zone, self.instance_name, self.instance_id, self.project_number
        )
    }
}

/// A verified AK certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAkCert {
    /// DER SubjectPublicKeyInfo of the AK certificate.
    pub leaf_spki_der: Vec<u8>,
    /// Instance identity, if the extension is present.
    pub identity: Option<GceInstanceIdentity>,
    /// SHA-256 of each certificate in the chain, leaf first, root last.
    pub chain_sha256: Vec<Digest32>,
}

fn err(msg: impl Into<String>) -> VerifyError {
    VerifyError::AkCert(msg.into())
}

/// Verifies the AK certificate chain to a pinned Google root.
/// `intermediates_der` (evidence and collateral) are combined with the
/// pinned intermediates in `anchors`.
pub fn verify_ak_cert_chain(
    ak_cert_der: &[u8],
    intermediates_der: &[Vec<u8>],
    anchors: &TrustAnchors,
    now_unix: u64,
) -> Result<VerifiedAkCert, VerifyError> {
    if anchors.google_ak_roots_der.is_empty() {
        return Err(VerifyError::MissingCollateral(
            "no pinned Google EK/AK root".into(),
        ));
    }
    let leaf = x509::parse_cert(ak_cert_der).map_err(|e| err(format!("AK certificate: {e}")))?;
    if leaf
        .basic_constraints()
        .map_err(err)?
        .is_some_and(|bc| bc.ca)
    {
        return Err(err("AK certificate is a CA certificate"));
    }
    if let Some(ku) = leaf.key_usage().map_err(err)?
        && !ku.digital_signature()
    {
        return Err(err("AK certificate keyUsage lacks digitalSignature"));
    }
    let mut pool: Vec<&[u8]> = intermediates_der.iter().map(Vec::as_slice).collect();
    pool.extend(
        anchors
            .google_ak_intermediates_der
            .iter()
            .map(Vec::as_slice),
    );
    if pool.len() > MAX_INTERMEDIATE_POOL {
        return Err(err(format!(
            "{} candidate intermediates exceed the limit of {MAX_INTERMEDIATE_POOL}",
            pool.len()
        )));
    }
    let intermediates = x509::parse_all(&pool, "AK intermediate").map_err(err)?;
    let root_refs: Vec<&[u8]> = anchors
        .google_ak_roots_der
        .iter()
        .map(Vec::as_slice)
        .collect();
    let roots = x509::parse_all(&root_refs, "pinned Google root").map_err(err)?;
    let chain_sha256 =
        x509::build_chain(&leaf, &intermediates, &roots, now_unix, MAX_INTERMEDIATES)
            .map_err(|e| err(format!("chain to the pinned Google root: {e}")))?;
    let identity = leaf
        .extension(&IDENTITY_OID)
        .map(|e| parse_instance_identity(e.extn_value.as_bytes()))
        .transpose()?;
    let leaf_spki_der = leaf
        .spki()
        .to_der()
        .map_err(|e| err(format!("AK SPKI: {e}")))?;
    Ok(VerifiedAkCert {
        leaf_spki_der,
        identity,
        chain_sha256,
    })
}

/// Checks a candidate issuer of `child_der` in the AK chain, for a client
/// that downloads candidates and must not keep (cache or collect) one that
/// would only spoil [`verify_ak_cert_chain`]: both certificates parse as
/// strictly as that function parses its pool, the candidate's subject is
/// `child_der`'s issuer, and the candidate's key verifies `child_der`'s
/// signature. Validity times, CA constraints and the path to a pinned root
/// are left to [`verify_ak_cert_chain`]: a candidate that passes is still
/// untrusted.
pub fn check_ak_issuer(child_der: &[u8], issuer_der: &[u8]) -> Result<(), VerifyError> {
    let child = x509::parse_cert(child_der).map_err(|e| err(format!("issued certificate: {e}")))?;
    let issuer = x509::parse_cert(issuer_der).map_err(|e| err(format!("candidate issuer: {e}")))?;
    x509::verify_issued_by(&child, &issuer).map_err(err)
}

/// Requires the certificate key to equal the quote's AK (RSA modulus and
/// exponent, or the P-256 point).
pub fn check_ak_matches_cert(ak: &AkPublic, cert: &VerifiedAkCert) -> Result<(), VerifyError> {
    let spki = SubjectPublicKeyInfoOwned::from_der(&cert.leaf_spki_der)
        .map_err(|e| err(format!("AK SPKI: {e}")))?;
    let same = match &ak.key {
        AkKey::Rsa { .. } => {
            let cert_key = x509::rsa_public_key(&spki).map_err(err)?;
            let ak_key = ak.rsa_key()?;
            cert_key.n() == ak_key.n() && cert_key.e() == ak_key.e()
        }
        AkKey::EccP256 { .. } => x509::p256_key(&spki).map_err(err)? == ak.p256_key()?,
    };
    if same {
        Ok(())
    } else {
        Err(err(
            "AK certificate key differs from the quote's AK public area",
        ))
    }
}

fn string(tlv: der_lite::Tlv<'_>, what: &str) -> Result<String, VerifyError> {
    // UTF8String, or PrintableString for robustness.
    if tlv.tag != tag::UTF8_STRING && tlv.tag != 0x13 {
        return Err(err(format!("{what}: expected a string")));
    }
    der_lite::utf8(tlv.value, what).map_err(err)
}

fn uint(tlv: der_lite::Tlv<'_>, what: &str) -> Result<u64, VerifyError> {
    if tlv.tag != tag::INTEGER {
        return Err(err(format!("{what}: expected an INTEGER")));
    }
    let v = der_lite::uint_u64(tlv.value, what).map_err(err)?;
    if v > i64::MAX as u64 {
        return Err(err(format!("{what}: out of range")));
    }
    Ok(v)
}

/// Skips context-specific constructed elements with strictly increasing tag
/// numbers above `after` (forward-compatible extensions); anything else is
/// an error.
fn skip_extensions(r: &mut DerReader<'_>, mut after: u8, what: &str) -> Result<(), VerifyError> {
    while !r.is_empty() {
        let t = r.read().map_err(err)?;
        let n = t.tag & 0x1f;
        if t.tag & 0xe0 != 0xa0 || n <= after {
            return Err(err(format!("{what}: unexpected element 0x{:02x}", t.tag)));
        }
        after = n;
    }
    Ok(())
}

/// Parses the DER value of the instance identity extension.
pub fn parse_instance_identity(ext_value_der: &[u8]) -> Result<GceInstanceIdentity, VerifyError> {
    let what = "instance identity";
    let seq = der_lite::single(ext_value_der, tag::SEQUENCE, what).map_err(err)?;
    let mut r = DerReader::new(seq.value);
    let zone = string(r.read().map_err(err)?, "zone")?;
    let project_number = uint(r.read().map_err(err)?, "projectNumber")?;
    let project_id = string(r.read().map_err(err)?, "projectId")?;
    let instance_id = uint(r.read().map_err(err)?, "instanceId")?;
    let instance_name = string(r.read().map_err(err)?, "instanceName")?;
    let mut security_version = None;
    let mut is_production = None;
    let mut last = None;
    if r.peek_tag() == Some(tag::ctx_cons(0)) {
        let sp = r.read().map_err(err)?;
        let inner = der_lite::single(sp.value, tag::SEQUENCE, "securityProperties").map_err(err)?;
        let mut s = DerReader::new(inner.value);
        if s.peek_tag() == Some(tag::ctx_cons(0)) {
            let v = s.read().map_err(err)?;
            let int = der_lite::single(v.value, tag::INTEGER, "securityVersion").map_err(err)?;
            security_version = Some(uint(int, "securityVersion")?);
        }
        if s.peek_tag() == Some(tag::ctx_cons(1)) {
            let v = s.read().map_err(err)?;
            let b = der_lite::single(v.value, tag::BOOLEAN, "isProduction").map_err(err)?;
            is_production = Some(der_lite::boolean(b.value, "isProduction").map_err(err)?);
        }
        skip_extensions(&mut s, 1, "securityProperties")?;
        last = Some(0);
    }
    match last {
        Some(n) => skip_extensions(&mut r, n, what)?,
        None if r.is_empty() => {}
        None => return Err(err(format!("{what}: unexpected trailing elements"))),
    }
    if zone.is_empty() || project_id.is_empty() || instance_name.is_empty() {
        return Err(err(format!("{what}: empty zone, project or instance name")));
    }
    Ok(GceInstanceIdentity {
        zone,
        project_number,
        project_id,
        instance_id,
        instance_name,
        security_version,
        is_production,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::tpm::parse_ak_public;
    use crate::test_support::{TEST_NOW, TestPki};

    /// An extension value with the same layout as GCE's 2026 N2D AK
    /// certificates: security properties `[0]` version, `[1]` production,
    /// then four more `[2]`..`[5]` booleans this verifier skips.
    fn gce_style() -> Vec<u8> {
        TestPki::identity_der(
            "us-central1-a",
            471_800_000_589,
            "example-project",
            2_667_839_507_543_314_526,
            "vos-example",
            Some((0, true, vec![true, false, false, false])),
        )
    }

    #[test]
    fn parses_gce_style_identity_extension() {
        let der = gce_style();
        // Layout check against the real structure (lengths differ).
        assert_eq!(der[0], 0x30);
        assert!(
            hex::encode(&der)
                .ends_with("a020301ea003020100a1030101ffa2030101ffa303010100a403010100a503010100")
        );
        let id = parse_instance_identity(&der).unwrap();
        assert_eq!(id.zone, "us-central1-a");
        assert_eq!(id.project_id, "example-project");
        assert_eq!(id.project_number, 471_800_000_589);
        assert_eq!(id.instance_id, 2_667_839_507_543_314_526);
        assert_eq!(id.instance_name, "vos-example");
        assert_eq!(id.security_version, Some(0));
        assert_eq!(id.is_production, Some(true));
    }

    #[test]
    fn identity_parse_errors() {
        let der = gce_style();
        // Trailing byte after the SEQUENCE.
        let mut t = der.clone();
        t.push(0);
        assert!(parse_instance_identity(&t).is_err());
        // Negative project number.
        let neg = TestPki::identity_der("p", 1, "z", 2, "n", None);
        let mut t = neg.clone();
        let pos = t.windows(3).position(|w| w == [0x02, 0x01, 0x01]).unwrap();
        t[pos + 2] = 0x80;
        assert!(parse_instance_identity(&t).is_err());
        // An unexpected universal element after instanceName.
        let mut t = neg.clone();
        t.extend_from_slice(&[0x05, 0x00]);
        t[1] += 2;
        assert!(parse_instance_identity(&t).is_err());
        // Truncated.
        assert!(parse_instance_identity(&der[..40]).is_err());
        // Non-DER boolean (0x01) in isProduction.
        let mut t = der.clone();
        let pos = t
            .windows(5)
            .position(|w| w == [0xa1, 3, 1, 1, 0xff])
            .unwrap();
        t[pos + 4] = 0x01;
        assert!(parse_instance_identity(&t).is_err());
        // Minimal identity without security properties.
        let id = TestPki::identity_der("p", 1, "z", 2, "n", None);
        let parsed = parse_instance_identity(&id).unwrap();
        assert_eq!(parsed.is_production, None);
    }

    #[test]
    fn test_chain_verifies_and_matches() {
        let pki = TestPki::get();
        let anchors = pki.anchors();
        let v = verify_ak_cert_chain(&pki.ak_cert_der, &[], &anchors, TEST_NOW).unwrap();
        assert_eq!(v.chain_sha256.len(), 3);
        let id = v.identity.as_ref().unwrap();
        assert_eq!(id.project_id, "vos-test-project");
        assert_eq!(id.is_production, Some(true));
        let ak = parse_ak_public(&pki.ak_tpmt_public).unwrap();
        check_ak_matches_cert(&ak, &v).unwrap();
    }

    #[test]
    fn chain_negatives() {
        let pki = TestPki::get();
        // Real Google anchors do not accept the test chain.
        let real = TrustAnchors::builtin().unwrap();
        assert!(verify_ak_cert_chain(&pki.ak_cert_der, &[], &real, TEST_NOW).is_err());
        // Without the intermediate the chain cannot be built.
        let mut a = pki.anchors();
        a.google_ak_intermediates_der.clear();
        let e = verify_ak_cert_chain(&pki.ak_cert_der, &[], &a, TEST_NOW).unwrap_err();
        assert!(e.to_string().contains("pinned Google root"), "{e}");
        // ... but the evidence may carry it.
        verify_ak_cert_chain(
            &pki.ak_cert_der,
            std::slice::from_ref(&pki.google_intermediate_der),
            &a,
            TEST_NOW,
        )
        .unwrap();
        // No root at all: missing collateral, never a pass.
        let mut a = pki.anchors();
        a.google_ak_roots_der.clear();
        assert!(
            verify_ak_cert_chain(&pki.ak_cert_der, &[], &a, TEST_NOW)
                .unwrap_err()
                .is_not_ready()
        );
        // Too many candidate intermediates.
        let many = vec![pki.google_intermediate_der.clone(); 20];
        assert!(verify_ak_cert_chain(&pki.ak_cert_der, &many, &pki.anchors(), TEST_NOW).is_err());
        // Expired.
        assert!(
            verify_ak_cert_chain(&pki.ak_cert_der, &[], &pki.anchors(), 32_503_680_000).is_err()
        );
        // Tampered leaf.
        let mut t = pki.ak_cert_der.clone();
        let n = t.len();
        t[n - 5] ^= 1;
        assert!(verify_ak_cert_chain(&t, &[], &pki.anchors(), TEST_NOW).is_err());
        // The intermediate itself is not accepted as a leaf (it is a CA).
        assert!(
            verify_ak_cert_chain(&pki.google_intermediate_der, &[], &pki.anchors(), TEST_NOW)
                .is_err()
        );
    }

    /// The check a client runs on a downloaded AK chain certificate before
    /// it keeps it: the real issuer passes, a certificate the chain's
    /// strict parser refuses or one that did not sign the child does not.
    #[test]
    fn issuer_candidates() {
        let pki = TestPki::get();
        check_ak_issuer(&pki.ak_cert_der, &pki.google_intermediate_der).unwrap();
        check_ak_issuer(&pki.google_intermediate_der, &pki.google_root_der).unwrap();
        // Not the issuer: another name, or the right name with another key.
        let e = check_ak_issuer(&pki.ak_cert_der, &pki.google_root_der).unwrap_err();
        assert!(e.to_string().contains("issuer name does not match"), "{e}");
        let e = check_ak_issuer(&pki.google_intermediate_der, &pki.google_intermediate_der)
            .unwrap_err();
        assert!(e.to_string().contains("issuer name does not match"), "{e}");
        let mut forged = pki.ak_cert_der.clone();
        let n = forged.len();
        forged[n - 5] ^= 1;
        let e = check_ak_issuer(&forged, &pki.google_intermediate_der).unwrap_err();
        assert!(e.to_string().contains("signed by"), "{e}");
        // The issuer with its outer signature algorithm changed: still
        // DER, but the strict parser refuses it (inner and outer differ).
        let sha256_rsa = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
        let mut bad = pki.google_intermediate_der.clone();
        let at = bad
            .windows(sha256_rsa.len())
            .rposition(|w| w == sha256_rsa)
            .expect("the intermediate is signed with sha256WithRSAEncryption");
        bad[at + sha256_rsa.len() - 1] = 0x0c;
        assert!(x509_cert::Certificate::from_der(&bad).is_ok());
        let e = check_ak_issuer(&pki.ak_cert_der, &bad).unwrap_err();
        assert!(
            e.to_string().contains("candidate issuer")
                && e.to_string().contains("signature algorithms disagree"),
            "{e}"
        );
        assert!(check_ak_issuer(&pki.ak_cert_der, b"not a certificate").is_err());
    }

    #[test]
    fn key_mismatch() {
        let pki = TestPki::get();
        let v = verify_ak_cert_chain(&pki.ak_cert_der, &[], &pki.anchors(), TEST_NOW).unwrap();
        // A different AK public area (the "other" test key).
        let other = parse_ak_public(&pki.other_ak_tpmt_public).unwrap();
        assert!(check_ak_matches_cert(&other, &v).is_err());
    }
}
