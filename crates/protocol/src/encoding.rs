// SPDX-License-Identifier: Apache-2.0

//! Binary framing helpers and hash shorthands.
//!
//! `lp(x)` = `u32be(len(x)) || x`. Integers are big-endian.

use sha2::{Digest as _, Sha256, Sha384, Sha512};

use crate::bytes::{Digest32, Digest48, Digest64};
use crate::error::{ProtocolError, Result};

/// Domain separation tags. Each ends with a NUL byte.
pub mod domain {
    /// Ledger event digest.
    pub const EVENT: &[u8] = b"vopenshell.ev.v1\0";
    /// SNP `REPORT_DATA` binding (rd).
    pub const RD: &[u8] = b"vopenshell.rd.v1\0";
    /// TPM quote qualifying data (qd).
    pub const QD: &[u8] = b"vopenshell.qd.v1\0";
    /// Owner signature over a deploy request (format v5; a signature over a
    /// request of an earlier format never verifies under this tag).
    pub const DEPLOY: &[u8] = b"vopenshell.deploy.v5\0";
    /// Caller signature over an agent call or WebSocket upgrade, scheme v2
    /// (restricted access mode; the owner key only if listed): the declared
    /// body length and hash, the kind and a nonce are signed, so the
    /// endpoint verifies before it reads the body.
    pub const CALL_V2: &[u8] = b"vopenshell.call.v2\0";
    /// Connection proof (design D.5.1): a caller key signs this TLS
    /// connection's own exporter value, so the endpoint may bind the
    /// connection to that key.
    pub const CONN_BIND: &[u8] = b"vopenshell.conn-bind.v1\0";
    /// Mock platform "SNP report".
    pub const MOCK_REPORT: &[u8] = b"vopenshell.mock.report.v1\0";
    /// Mock platform "quote".
    pub const MOCK_QUOTE: &[u8] = b"vopenshell.mock.quote.v1\0";
}

/// Appends `u32be(len(data)) || data` to `out`.
pub fn put_lp(out: &mut Vec<u8>, data: &[u8]) -> Result<()> {
    let len = u32::try_from(data.len()).map_err(|_| ProtocolError::TooLong(data.len()))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(data);
    Ok(())
}

/// Returns `u32be(len(data)) || data`.
pub fn lp(data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(4 + data.len());
    put_lp(&mut out, data)?;
    Ok(out)
}

/// Appends `u64be(v)`.
pub fn put_u64be(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_be_bytes());
}

/// SHA-256 of `data`.
pub fn sha256(data: &[u8]) -> Digest32 {
    Digest32(Sha256::digest(data).into())
}

/// SHA-256 over the concatenation of `parts`.
pub fn sha256_parts(parts: &[&[u8]]) -> Digest32 {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    Digest32(h.finalize().into())
}

/// SHA-384 of `data` (the TDX measurement registers' hash).
pub fn sha384(data: &[u8]) -> Digest48 {
    Digest48(Sha384::digest(data).into())
}

/// SHA-512 of `data`.
pub fn sha512(data: &[u8]) -> Digest64 {
    Digest64(Sha512::digest(data).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lp_vectors() {
        assert_eq!(lp(b"").unwrap(), vec![0, 0, 0, 0]);
        assert_eq!(lp(b"abc").unwrap(), vec![0, 0, 0, 3, b'a', b'b', b'c']);
        let big = vec![7u8; 300];
        let framed = lp(&big).unwrap();
        assert_eq!(&framed[..4], &[0, 0, 1, 44]);
        assert_eq!(framed.len(), 304);
    }

    #[test]
    fn hash_vectors() {
        // FIPS 180-2 "abc" vectors.
        assert_eq!(
            sha256(b"abc").to_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha384(b"abc").to_hex(),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded163\
             1a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        );
        assert_eq!(
            sha512(b"abc").to_hex(),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        assert_eq!(sha256_parts(&[b"a", b"", b"bc"]), sha256(b"abc"));
    }

    #[test]
    fn domain_tags_are_nul_terminated() {
        let tags = [
            domain::EVENT,
            domain::RD,
            domain::QD,
            domain::DEPLOY,
            domain::CALL_V2,
            domain::CONN_BIND,
            domain::MOCK_REPORT,
            domain::MOCK_QUOTE,
        ];
        for tag in tags {
            assert_eq!(tag.last(), Some(&0u8));
            assert!(tag.starts_with(b"vopenshell."));
            // Exactly one NUL, at the end: no tag is a prefix of another,
            // so a message under one domain never parses under another.
            assert_eq!(tag.iter().filter(|b| **b == 0).count(), 1);
        }
        for (i, a) in tags.iter().enumerate() {
            for (j, b) in tags.iter().enumerate() {
                assert!(i == j || !b.starts_with(a), "{a:?} prefixes {b:?}");
            }
        }
    }
}
