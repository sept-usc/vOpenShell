// SPDX-License-Identifier: Apache-2.0

//! A minimal, strict DER reader for the few structures this crate parses by
//! hand (raw TBS extraction, the GCE instance identity extension, AMD VCEK
//! extensions, RSASSA-PSS parameters, the Intel SGX PCK extension, the
//! signed part of a CRL).
//!
//! Strictness: single-byte tags only, definite minimal lengths, no
//! indefinite form, no trailing data where a caller asks for it, integers
//! non-negative and minimally encoded, booleans `0x00`/`0xff` only.

/// Universal tag numbers used here.
pub(crate) mod tag {
    pub const BOOLEAN: u8 = 0x01;
    pub const INTEGER: u8 = 0x02;
    pub const BIT_STRING: u8 = 0x03;
    pub const OCTET_STRING: u8 = 0x04;
    pub const NULL: u8 = 0x05;
    pub const OID: u8 = 0x06;
    pub const ENUMERATED: u8 = 0x0a;
    pub const UTF8_STRING: u8 = 0x0c;
    pub const IA5_STRING: u8 = 0x16;
    pub const SEQUENCE: u8 = 0x30;

    /// Context-specific, constructed `[n]`.
    pub const fn ctx_cons(n: u8) -> u8 {
        0xa0 | n
    }
}

/// One tag-length-value element.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Tlv<'a> {
    /// The tag byte.
    pub tag: u8,
    /// The value bytes.
    pub value: &'a [u8],
    /// The whole element (tag, length and value).
    pub raw: &'a [u8],
}

/// A cursor over concatenated DER elements.
#[derive(Debug, Clone)]
pub(crate) struct DerReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> DerReader<'a> {
    /// Reads elements from `data`.
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    /// True when every byte was consumed.
    pub fn is_empty(&self) -> bool {
        self.pos == self.data.len()
    }

    /// The next tag, without consuming it.
    pub fn peek_tag(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }

    /// Reads one element.
    pub fn read(&mut self) -> Result<Tlv<'a>, String> {
        let start = self.pos;
        let tag = *self.data.get(self.pos).ok_or("DER: truncated tag")?;
        if tag & 0x1f == 0x1f {
            return Err("DER: multi-byte tags are not supported".into());
        }
        self.pos += 1;
        let first = *self.data.get(self.pos).ok_or("DER: truncated length")?;
        self.pos += 1;
        let len = if first < 0x80 {
            first as usize
        } else {
            let n = (first & 0x7f) as usize;
            if n == 0 {
                return Err("DER: indefinite length".into());
            }
            if n > 4 {
                return Err("DER: length too large".into());
            }
            let bytes = self
                .data
                .get(self.pos..self.pos + n)
                .ok_or("DER: truncated length")?;
            if bytes[0] == 0 {
                return Err("DER: non-minimal length".into());
            }
            let mut len = 0usize;
            for b in bytes {
                len = (len << 8) | *b as usize;
            }
            if len < 0x80 {
                return Err("DER: non-minimal length".into());
            }
            self.pos += n;
            len
        };
        let end = self
            .pos
            .checked_add(len)
            .filter(|&e| e <= self.data.len())
            .ok_or("DER: truncated value")?;
        let value = &self.data[self.pos..end];
        self.pos = end;
        Ok(Tlv {
            tag,
            value,
            raw: &self.data[start..end],
        })
    }

    /// Reads one element and requires its tag.
    pub fn expect(&mut self, tag: u8, what: &str) -> Result<Tlv<'a>, String> {
        let tlv = self.read()?;
        if tlv.tag != tag {
            return Err(format!(
                "DER: {what}: expected tag 0x{tag:02x}, got 0x{:02x}",
                tlv.tag
            ));
        }
        Ok(tlv)
    }

    /// Fails unless every byte was consumed.
    pub fn finish(&self, what: &str) -> Result<(), String> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(format!("DER: trailing data in {what}"))
        }
    }
}

/// Parses `data` as exactly one element with `tag`.
pub(crate) fn single<'a>(data: &'a [u8], tag: u8, what: &str) -> Result<Tlv<'a>, String> {
    let mut r = DerReader::new(data);
    let tlv = r.expect(tag, what)?;
    r.finish(what)?;
    Ok(tlv)
}

/// Decodes a non-negative, minimally encoded INTEGER value into a `u64`.
pub(crate) fn uint_u64(value: &[u8], what: &str) -> Result<u64, String> {
    if value.is_empty() {
        return Err(format!("{what}: empty INTEGER"));
    }
    if value[0] & 0x80 != 0 {
        return Err(format!("{what}: negative INTEGER"));
    }
    if value.len() > 1 && value[0] == 0 && value[1] & 0x80 == 0 {
        return Err(format!("{what}: non-minimal INTEGER"));
    }
    let digits = if value[0] == 0 && value.len() > 1 {
        &value[1..]
    } else {
        value
    };
    if digits.len() > 8 {
        return Err(format!("{what}: INTEGER does not fit 64 bits"));
    }
    Ok(digits.iter().fold(0u64, |acc, b| (acc << 8) | *b as u64))
}

/// Decodes a DER BOOLEAN value.
pub(crate) fn boolean(value: &[u8], what: &str) -> Result<bool, String> {
    match value {
        [0x00] => Ok(false),
        [0xff] => Ok(true),
        _ => Err(format!("{what}: invalid DER BOOLEAN")),
    }
}

/// Decodes a UTF8String value.
pub(crate) fn utf8(value: &[u8], what: &str) -> Result<String, String> {
    String::from_utf8(value.to_vec()).map_err(|_| format!("{what}: invalid UTF-8"))
}

/// The raw `tbsCertificate` element of a DER certificate (the signed bytes),
/// taken from the input exactly as received.
pub(crate) fn raw_tbs(cert_der: &[u8]) -> Result<&[u8], String> {
    let outer = single(cert_der, tag::SEQUENCE, "certificate")?;
    let mut r = DerReader::new(outer.value);
    let tbs = r.expect(tag::SEQUENCE, "tbsCertificate")?;
    r.expect(tag::SEQUENCE, "signatureAlgorithm")?;
    r.expect(tag::BIT_STRING, "signatureValue")?;
    r.finish("certificate")?;
    Ok(tbs.raw)
}

/// The raw `tbsCertList` element of a DER CRL (the signed bytes), taken
/// from the input exactly as received.
pub(crate) fn raw_tbs_cert_list(crl_der: &[u8]) -> Result<&[u8], String> {
    let outer = single(crl_der, tag::SEQUENCE, "CRL")?;
    let mut r = DerReader::new(outer.value);
    let tbs = r.expect(tag::SEQUENCE, "tbsCertList")?;
    r.expect(tag::SEQUENCE, "CRL signatureAlgorithm")?;
    r.expect(tag::BIT_STRING, "CRL signatureValue")?;
    r.finish("CRL")?;
    Ok(tbs.raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths_and_tags() {
        let mut r = DerReader::new(&[0x02, 0x01, 0x05, 0x04, 0x00]);
        let a = r.expect(tag::INTEGER, "a").unwrap();
        assert_eq!(a.value, &[5]);
        let b = r.read().unwrap();
        assert_eq!(b.tag, 0x04);
        assert!(b.value.is_empty());
        assert!(r.is_empty());
        // Long form that should be short.
        assert!(
            DerReader::new(&[0x04, 0x81, 0x05, 0, 0, 0, 0, 0])
                .read()
                .is_err()
        );
        // Indefinite.
        assert!(DerReader::new(&[0x30, 0x80, 0, 0]).read().is_err());
        // Truncated.
        assert!(DerReader::new(&[0x04, 0x05, 0]).read().is_err());
        // Long form OK.
        let mut v = vec![0x04, 0x81, 0x80];
        v.extend(std::iter::repeat_n(7u8, 0x80));
        assert_eq!(DerReader::new(&v).read().unwrap().value.len(), 0x80);
        // Trailing data.
        assert!(single(&[0x05, 0x00, 0x00], tag::NULL, "x").is_err());
    }

    #[test]
    fn integers() {
        assert_eq!(uint_u64(&[0x00], "x").unwrap(), 0);
        assert_eq!(uint_u64(&[0x7f], "x").unwrap(), 127);
        assert_eq!(uint_u64(&[0x00, 0x80], "x").unwrap(), 128);
        assert_eq!(
            uint_u64(&[0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], "x").unwrap(),
            u64::MAX
        );
        assert!(uint_u64(&[0x80], "x").is_err(), "negative");
        assert!(uint_u64(&[0x00, 0x01], "x").is_err(), "non-minimal");
        assert!(uint_u64(&[], "x").is_err());
        assert!(
            uint_u64(&[0x01, 0, 0, 0, 0, 0, 0, 0, 0], "x").is_err(),
            "too big"
        );
    }

    #[test]
    fn booleans() {
        assert!(!boolean(&[0], "b").unwrap());
        assert!(boolean(&[0xff], "b").unwrap());
        assert!(boolean(&[1], "b").is_err());
        assert!(boolean(&[], "b").is_err());
    }
}
