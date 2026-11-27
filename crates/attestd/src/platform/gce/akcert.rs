// SPDX-License-Identifier: Apache-2.0

//! Reads the RSA public key out of the GCE AK certificate (DER), so attestd
//! can refuse an AK whose public key differs from the certified one.
//!
//! This is a deliberately small DER walker (no signature or chain checks:
//! the verifier does those). It reads `Certificate.tbsCertificate.
//! subjectPublicKeyInfo`, requires `rsaEncryption`, and returns the modulus
//! and public exponent. Anything malformed is an error.

/// DER encoding of the `rsaEncryption` OID 1.2.840.113549.1.1.1 (content
/// bytes only).
const RSA_ENCRYPTION_OID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OID: u8 = 0x06;
const CONTEXT_0: u8 = 0xa0;

/// An RSA public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsaPublicKey {
    /// Big-endian modulus without leading zero bytes.
    pub modulus: Vec<u8>,
    /// Public exponent.
    pub exponent: u64,
}

impl RsaPublicKey {
    /// True if this key equals a TPM RSA public area's modulus (`unique`)
    /// and exponent (where 0 means the TPM default 65537).
    pub fn matches_tpm(&self, tpm_modulus: &[u8], tpm_exponent: u32) -> bool {
        let e = if tpm_exponent == 0 {
            65537
        } else {
            u64::from(tpm_exponent)
        };
        strip_leading_zeros(tpm_modulus) == self.modulus.as_slice() && e == self.exponent
    }
}

fn strip_leading_zeros(b: &[u8]) -> &[u8] {
    let first = b.iter().position(|&x| x != 0).unwrap_or(b.len());
    &b[first..]
}

/// Splits one DER TLV off `input`: returns (tag, value, rest).
fn read_tlv(input: &[u8]) -> anyhow::Result<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input
        .split_first()
        .ok_or_else(|| anyhow::anyhow!("truncated DER: missing tag"))?;
    anyhow::ensure!(tag & 0x1f != 0x1f, "unsupported high-number DER tag");
    let (&len0, rest) = rest
        .split_first()
        .ok_or_else(|| anyhow::anyhow!("truncated DER: missing length"))?;
    let (len, rest) = if len0 < 0x80 {
        (usize::from(len0), rest)
    } else {
        let n = usize::from(len0 & 0x7f);
        anyhow::ensure!((1..=4).contains(&n), "unsupported DER length form");
        anyhow::ensure!(rest.len() >= n, "truncated DER length");
        anyhow::ensure!(rest[0] != 0, "non-minimal DER length");
        let len = rest[..n]
            .iter()
            .fold(0usize, |acc, &b| (acc << 8) | usize::from(b));
        anyhow::ensure!(len >= 0x80, "non-minimal DER length");
        (len, &rest[n..])
    };
    anyhow::ensure!(rest.len() >= len, "truncated DER value");
    Ok((tag, &rest[..len], &rest[len..]))
}

fn expect<'a>(input: &'a [u8], want: u8, what: &str) -> anyhow::Result<(&'a [u8], &'a [u8])> {
    let (tag, value, rest) = read_tlv(input)?;
    anyhow::ensure!(
        tag == want,
        "expected {what} (tag {want:#04x}), found tag {tag:#04x}"
    );
    Ok((value, rest))
}

/// A non-negative DER INTEGER as big-endian bytes without leading zeros.
fn unsigned_integer<'a>(value: &'a [u8], what: &str) -> anyhow::Result<&'a [u8]> {
    anyhow::ensure!(!value.is_empty(), "empty {what}");
    anyhow::ensure!(value[0] & 0x80 == 0, "negative {what}");
    let v = strip_leading_zeros(value);
    anyhow::ensure!(!v.is_empty(), "{what} is zero");
    Ok(v)
}

/// Parses the RSA key of a DER `SubjectPublicKeyInfo` (the SEQUENCE's
/// content).
fn rsa_from_spki(spki: &[u8]) -> anyhow::Result<RsaPublicKey> {
    let (alg, rest) = expect(spki, SEQUENCE, "AlgorithmIdentifier")?;
    let (oid, params) = expect(alg, OID, "algorithm OID")?;
    anyhow::ensure!(
        oid == RSA_ENCRYPTION_OID,
        "AK certificate key is not rsaEncryption"
    );
    anyhow::ensure!(
        params.is_empty() || params == [0x05, 0x00],
        "unexpected rsaEncryption parameters"
    );
    let (bits, rest) = expect(rest, BIT_STRING, "subjectPublicKey")?;
    anyhow::ensure!(rest.is_empty(), "trailing data in SubjectPublicKeyInfo");
    let (&unused, key) = bits
        .split_first()
        .ok_or_else(|| anyhow::anyhow!("empty subjectPublicKey"))?;
    anyhow::ensure!(unused == 0, "subjectPublicKey has unused bits");
    let (rsa, rest) = expect(key, SEQUENCE, "RSAPublicKey")?;
    anyhow::ensure!(rest.is_empty(), "trailing data after RSAPublicKey");
    let (n, rest) = expect(rsa, INTEGER, "modulus")?;
    let (e, rest) = expect(rest, INTEGER, "publicExponent")?;
    anyhow::ensure!(rest.is_empty(), "trailing data in RSAPublicKey");
    let n = unsigned_integer(n, "modulus")?;
    let e = unsigned_integer(e, "publicExponent")?;
    anyhow::ensure!(e.len() <= 8, "publicExponent too large");
    let exponent = e.iter().fold(0u64, |acc, &b| (acc << 8) | u64::from(b));
    Ok(RsaPublicKey {
        modulus: n.to_vec(),
        exponent,
    })
}

/// Reads the RSA public key from a DER X.509 certificate.
pub fn rsa_public_key_from_cert(der: &[u8]) -> anyhow::Result<RsaPublicKey> {
    let (cert, rest) = expect(der, SEQUENCE, "Certificate")?;
    anyhow::ensure!(rest.is_empty(), "trailing data after the certificate");
    let (tbs, _) = expect(cert, SEQUENCE, "tbsCertificate")?;
    let mut cur = tbs;
    if cur.first() == Some(&CONTEXT_0) {
        cur = expect(cur, CONTEXT_0, "version")?.1;
    }
    let (_, cur) = expect(cur, INTEGER, "serialNumber")?;
    let (_, cur) = expect(cur, SEQUENCE, "signature")?;
    let (_, cur) = expect(cur, SEQUENCE, "issuer")?;
    let (_, cur) = expect(cur, SEQUENCE, "validity")?;
    let (_, cur) = expect(cur, SEQUENCE, "subject")?;
    let (spki, _) = expect(cur, SEQUENCE, "subjectPublicKeyInfo")?;
    rsa_from_spki(spki)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = content.len();
        if len < 0x80 {
            out.push(len as u8);
        } else {
            let bytes = len.to_be_bytes();
            let first = bytes.iter().position(|&b| b != 0).unwrap();
            out.push(0x80 | (bytes.len() - first) as u8);
            out.extend_from_slice(&bytes[first..]);
        }
        out.extend_from_slice(content);
        out
    }

    fn cat(parts: &[&[u8]]) -> Vec<u8> {
        parts.concat()
    }

    pub(crate) fn spki(oid: &[u8], modulus: &[u8], exponent: &[u8]) -> Vec<u8> {
        let alg = tlv(SEQUENCE, &cat(&[&tlv(OID, oid), &[0x05, 0x00]]));
        let rsa = tlv(
            SEQUENCE,
            &cat(&[&tlv(INTEGER, modulus), &tlv(INTEGER, exponent)]),
        );
        let mut bits = vec![0u8];
        bits.extend_from_slice(&rsa);
        tlv(SEQUENCE, &cat(&[&alg, &tlv(BIT_STRING, &bits)]))
    }

    /// A structurally valid certificate (no real signature).
    pub(crate) fn cert(spki: &[u8]) -> Vec<u8> {
        cert_with(spki, true)
    }

    fn cert_with(spki: &[u8], with_version: bool) -> Vec<u8> {
        let name = tlv(
            SEQUENCE,
            &tlv(
                0x31,
                &tlv(
                    SEQUENCE,
                    &cat(&[&tlv(OID, &[0x55, 0x04, 0x03]), &tlv(0x0c, b"AK")]),
                ),
            ),
        );
        let sig_alg = tlv(
            SEQUENCE,
            &cat(&[
                &tlv(OID, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]),
                &[0x05, 0x00],
            ]),
        );
        let validity = tlv(
            SEQUENCE,
            &cat(&[&tlv(0x17, b"260101000000Z"), &tlv(0x17, b"360101000000Z")]),
        );
        let version = if with_version {
            tlv(CONTEXT_0, &tlv(INTEGER, &[2]))
        } else {
            Vec::new()
        };
        let tbs = tlv(
            SEQUENCE,
            &cat(&[
                &version,
                &tlv(INTEGER, &[0x01, 0x23]),
                &sig_alg,
                &name,
                &validity,
                &name,
                spki,
                &tlv(0xa3, &tlv(SEQUENCE, &[])),
            ]),
        );
        tlv(
            SEQUENCE,
            &cat(&[&tbs, &sig_alg, &tlv(BIT_STRING, &[0, 1, 2, 3])]),
        )
    }

    fn modulus() -> Vec<u8> {
        // High bit set, so DER needs a leading zero byte.
        let mut m = vec![0xc5u8; 256];
        m[255] = 0x01;
        m
    }

    #[test]
    fn parses_rsa_key() {
        let m = modulus();
        let mut der_m = vec![0];
        der_m.extend_from_slice(&m);
        let c = cert(&spki(RSA_ENCRYPTION_OID, &der_m, &[0x01, 0x00, 0x01]));
        let k = rsa_public_key_from_cert(&c).unwrap();
        assert_eq!(k.modulus, m);
        assert_eq!(k.exponent, 65537);
        assert!(k.matches_tpm(&m, 0));
        assert!(k.matches_tpm(&m, 65537));
        assert!(!k.matches_tpm(&m, 3));
        let mut other = m.clone();
        other[10] ^= 1;
        assert!(!k.matches_tpm(&other, 0));
        // Without the optional version field.
        let c1 = cert_with(
            &spki(RSA_ENCRYPTION_OID, &der_m, &[0x01, 0x00, 0x01]),
            false,
        );
        let k2 = rsa_public_key_from_cert(&c1).unwrap();
        assert_eq!(k2, k);
    }

    #[test]
    fn rejects_malformed() {
        let mut der_m = vec![0];
        der_m.extend_from_slice(&modulus());
        let good = cert(&spki(RSA_ENCRYPTION_OID, &der_m, &[0x01, 0x00, 0x01]));
        // Truncated anywhere.
        for cut in [0usize, 1, 2, 10, good.len() / 2, good.len() - 1] {
            assert!(rsa_public_key_from_cert(&good[..cut]).is_err(), "cut {cut}");
        }
        // Trailing data.
        let mut t = good.clone();
        t.push(0);
        assert!(rsa_public_key_from_cert(&t).is_err());
        // EC key (id-ecPublicKey).
        let ec = cert(&spki(
            &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01],
            &der_m,
            &[3],
        ));
        assert!(rsa_public_key_from_cert(&ec).is_err());
        // Negative modulus (no leading zero before a high bit).
        let neg = cert(&spki(RSA_ENCRYPTION_OID, &modulus(), &[3]));
        assert!(rsa_public_key_from_cert(&neg).is_err());
        // Non-minimal length encoding.
        assert!(read_tlv(&[0x30, 0x81, 0x05, 1, 2, 3, 4, 5]).is_err());
        assert!(read_tlv(&[0x30, 0x82, 0x00, 0x05, 1, 2, 3, 4, 5]).is_err());
        assert!(read_tlv(&[0x30, 0x80]).is_err());
        assert!(read_tlv(&[0x1f, 0x01, 0x00]).is_err());
    }
}
