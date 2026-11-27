// SPDX-License-Identifier: Apache-2.0

//! A minimal DER reader for X.509 certificates.
//!
//! The endpoint needs the exact SubjectPublicKeyInfo bytes of its own
//! certificate (ENDPOINT_KEY is `SHA-256(SPKI DER)`, and clients hash the
//! SPKI they see in the handshake), and tests inspect EKUs, SANs and basic
//! constraints. Only definite-length, single-byte-tag DER is accepted.

use anyhow::{anyhow, bail};

/// One DER element.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tlv<'a> {
    /// Tag byte.
    pub tag: u8,
    /// Content octets.
    pub value: &'a [u8],
    /// The whole element (tag, length and content).
    pub raw: &'a [u8],
}

/// Tag of SEQUENCE.
pub const TAG_SEQUENCE: u8 = 0x30;
/// Tag of OBJECT IDENTIFIER.
pub const TAG_OID: u8 = 0x06;
/// Tag of BOOLEAN.
pub const TAG_BOOLEAN: u8 = 0x01;
/// Tag of OCTET STRING.
pub const TAG_OCTET_STRING: u8 = 0x04;

/// OID 2.5.29.37 (extendedKeyUsage), content octets.
pub const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
/// OID 2.5.29.17 (subjectAltName).
pub const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];
/// OID 2.5.29.19 (basicConstraints).
pub const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
/// OID 1.3.6.1.5.5.7.3.1 (id-kp-serverAuth).
pub const OID_KP_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
/// OID 1.3.6.1.5.5.7.3.2 (id-kp-clientAuth).
pub const OID_KP_CLIENT_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];

/// Reads one element from the front of `input`.
pub fn read_tlv(input: &[u8]) -> anyhow::Result<(Tlv<'_>, &[u8])> {
    if input.len() < 2 {
        bail!("DER: truncated element");
    }
    let tag = input[0];
    if tag & 0x1f == 0x1f {
        bail!("DER: multi-byte tags are not supported");
    }
    let first = input[1];
    let (len, header) = if first < 0x80 {
        (usize::from(first), 2usize)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 || input.len() < 2 + n {
            bail!("DER: bad length encoding");
        }
        let mut len = 0usize;
        for b in &input[2..2 + n] {
            len = (len << 8) | usize::from(*b);
        }
        if len < 0x80 || (n > 1 && input[2] == 0) {
            bail!("DER: non-minimal length");
        }
        (len, 2 + n)
    };
    let end = header
        .checked_add(len)
        .ok_or_else(|| anyhow!("DER: length overflow"))?;
    if input.len() < end {
        bail!("DER: element longer than input");
    }
    Ok((
        Tlv {
            tag,
            value: &input[header..end],
            raw: &input[..end],
        },
        &input[end..],
    ))
}

/// Reads exactly one element (no trailing bytes) with the expected tag.
pub fn read_exact(input: &[u8], tag: u8) -> anyhow::Result<Tlv<'_>> {
    let (tlv, rest) = read_tlv(input)?;
    if tlv.tag != tag {
        bail!("DER: expected tag {tag:#04x}, found {:#04x}", tlv.tag);
    }
    if !rest.is_empty() {
        bail!("DER: trailing bytes");
    }
    Ok(tlv)
}

/// Splits the content of a constructed element into its children.
pub fn children(value: &[u8]) -> anyhow::Result<Vec<Tlv<'_>>> {
    let mut out = Vec::new();
    let mut rest = value;
    while !rest.is_empty() {
        let (tlv, r) = read_tlv(rest)?;
        out.push(tlv);
        rest = r;
    }
    Ok(out)
}

/// The fields of TBSCertificate after the optional version.
struct Tbs<'a> {
    spki: Tlv<'a>,
    extensions: Option<Tlv<'a>>,
}

fn tbs(cert_der: &[u8]) -> anyhow::Result<Tbs<'_>> {
    let cert = read_exact(cert_der, TAG_SEQUENCE)?;
    let parts = children(cert.value)?;
    if parts.len() != 3 || parts[0].tag != TAG_SEQUENCE {
        bail!("X.509: certificate must be SEQUENCE {{ tbs, alg, sig }}");
    }
    let fields = children(parts[0].value)?;
    let mut i = 0;
    if fields.first().map(|t| t.tag) == Some(0xa0) {
        i = 1;
    }
    // serial, signature, issuer, validity, subject, subjectPublicKeyInfo
    if fields.len() < i + 6 {
        bail!("X.509: TBSCertificate too short");
    }
    let spki = fields[i + 5];
    if spki.tag != TAG_SEQUENCE {
        bail!("X.509: SubjectPublicKeyInfo is not a SEQUENCE");
    }
    let extensions = fields[i + 6..].iter().find(|t| t.tag == 0xa3).copied();
    Ok(Tbs { spki, extensions })
}

/// The DER SubjectPublicKeyInfo of a certificate, exactly as encoded in it.
pub fn spki_from_cert(cert_der: &[u8]) -> anyhow::Result<&[u8]> {
    Ok(tbs(cert_der)?.spki.raw)
}

/// One certificate extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extension<'a> {
    /// OID content octets.
    pub oid: &'a [u8],
    /// Critical flag.
    pub critical: bool,
    /// The extnValue content (inside the OCTET STRING).
    pub value: &'a [u8],
}

/// All extensions of a certificate.
pub fn extensions(cert_der: &[u8]) -> anyhow::Result<Vec<Extension<'_>>> {
    let Some(wrapper) = tbs(cert_der)?.extensions else {
        return Ok(Vec::new());
    };
    let seq = read_exact(wrapper.value, TAG_SEQUENCE)?;
    let mut out = Vec::new();
    for ext in children(seq.value)? {
        if ext.tag != TAG_SEQUENCE {
            bail!("X.509: extension is not a SEQUENCE");
        }
        let parts = children(ext.value)?;
        let (oid, critical, value) = match parts.as_slice() {
            [oid, value] => (oid, false, value),
            [oid, crit, value] if crit.tag == TAG_BOOLEAN => (oid, crit.value == [0xff], value),
            _ => bail!("X.509: malformed extension"),
        };
        if oid.tag != TAG_OID || value.tag != TAG_OCTET_STRING {
            bail!("X.509: malformed extension");
        }
        out.push(Extension {
            oid: oid.value,
            critical,
            value: value.value,
        });
    }
    Ok(out)
}

/// The EKU purposes (OID content octets), or `None` without the extension.
pub fn extended_key_usages(cert_der: &[u8]) -> anyhow::Result<Option<Vec<Vec<u8>>>> {
    let exts = extensions(cert_der)?;
    let Some(ext) = exts.iter().find(|e| e.oid == OID_EXT_KEY_USAGE) else {
        return Ok(None);
    };
    let seq = read_exact(ext.value, TAG_SEQUENCE)?;
    let mut out = Vec::new();
    for oid in children(seq.value)? {
        if oid.tag != TAG_OID {
            bail!("X.509: EKU entry is not an OID");
        }
        out.push(oid.value.to_vec());
    }
    Ok(Some(out))
}

/// A subject alternative name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum San {
    /// dNSName.
    Dns(String),
    /// iPAddress.
    Ip(std::net::IpAddr),
    /// Any other GeneralName (tag byte).
    Other(u8),
}

/// The subject alternative names of a certificate.
pub fn subject_alt_names(cert_der: &[u8]) -> anyhow::Result<Vec<San>> {
    let exts = extensions(cert_der)?;
    let Some(ext) = exts.iter().find(|e| e.oid == OID_SUBJECT_ALT_NAME) else {
        return Ok(Vec::new());
    };
    let seq = read_exact(ext.value, TAG_SEQUENCE)?;
    let mut out = Vec::new();
    for name in children(seq.value)? {
        out.push(match name.tag {
            0x82 => San::Dns(String::from_utf8_lossy(name.value).into_owned()),
            0x87 => match name.value.len() {
                4 => {
                    let b: [u8; 4] = name.value.try_into()?;
                    San::Ip(std::net::IpAddr::from(b))
                }
                16 => {
                    let b: [u8; 16] = name.value.try_into()?;
                    San::Ip(std::net::IpAddr::from(b))
                }
                _ => bail!("X.509: bad iPAddress length"),
            },
            t => San::Other(t),
        });
    }
    Ok(out)
}

/// The `cA` flag of basicConstraints, or `None` without the extension.
pub fn basic_constraints_ca(cert_der: &[u8]) -> anyhow::Result<Option<bool>> {
    let exts = extensions(cert_der)?;
    let Some(ext) = exts.iter().find(|e| e.oid == OID_BASIC_CONSTRAINTS) else {
        return Ok(None);
    };
    let seq = read_exact(ext.value, TAG_SEQUENCE)?;
    let parts = children(seq.value)?;
    Ok(Some(parts.first().is_some_and(|p| {
        p.tag == TAG_BOOLEAN && p.value == [0xff]
    })))
}

/// Decodes the first PEM block with the given label.
pub fn pem_decode(pem: &str, label: &str) -> anyhow::Result<Vec<u8>> {
    use base64::Engine as _;
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = pem
        .find(&begin)
        .ok_or_else(|| anyhow!("PEM: no {label} block"))?
        + begin.len();
    let stop = pem[start..]
        .find(&end)
        .ok_or_else(|| anyhow!("PEM: unterminated {label} block"))?
        + start;
    let b64: String = pem[start..stop]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|e| anyhow!("PEM: bad base64: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tlv_lengths() {
        let (t, rest) = read_tlv(&[0x04, 0x02, 1, 2, 9]).unwrap();
        assert_eq!(t.value, &[1, 2]);
        assert_eq!(rest, &[9]);
        let mut long = vec![0x04, 0x81, 0x80];
        long.extend(std::iter::repeat_n(0u8, 0x80));
        assert_eq!(read_tlv(&long).unwrap().0.value.len(), 0x80);
        // Non-minimal long form.
        assert!(read_tlv(&[0x04, 0x81, 0x01, 0]).is_err());
        // Truncated.
        assert!(read_tlv(&[0x04, 0x05, 1]).is_err());
        assert!(read_tlv(&[0x1f, 0x01, 0]).is_err());
        assert!(read_exact(&[0x04, 0x00, 0x00], 0x04).is_err());
    }

    #[test]
    fn self_signed_cert_fields() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params =
            rcgen::CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".into()])
                .unwrap();
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let cert = params.self_signed(&key).unwrap();
        let der = cert.der().as_ref();
        use rcgen::PublicKeyData as _;
        assert_eq!(spki_from_cert(der).unwrap(), key.subject_public_key_info());
        assert_eq!(
            extended_key_usages(der).unwrap(),
            Some(vec![OID_KP_SERVER_AUTH.to_vec()])
        );
        let sans = subject_alt_names(der).unwrap();
        assert!(sans.contains(&San::Dns("localhost".into())));
        assert!(sans.contains(&San::Ip("127.0.0.1".parse().unwrap())));
        assert_eq!(basic_constraints_ca(der).unwrap(), None);
        assert_eq!(pem_decode(&cert.pem(), "CERTIFICATE").unwrap(), der);
        assert!(spki_from_cert(&der[..der.len() - 1]).is_err());
    }
}
