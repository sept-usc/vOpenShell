// SPDX-License-Identifier: Apache-2.0

//! Test-only helper: a minimal self-signed Ed25519 X.509 v3 certificate,
//! built with a few lines of DER so the tests need no certificate
//! generator. Keys are derived in memory from a fixed seed; nothing is
//! written to disk. Shared by unit tests (`#[cfg(test)]`) and the
//! integration tests (included with `#[path]`).

#![allow(dead_code)]

use ed25519_dalek::pkcs8::EncodePrivateKey as _;
use ed25519_dalek::{Signer as _, SigningKey};

/// A generated certificate and its key.
pub struct TestCert {
    /// Certificate (DER).
    pub cert_der: Vec<u8>,
    /// SubjectPublicKeyInfo (DER) inside the certificate.
    pub spki_der: Vec<u8>,
    /// PKCS#8 v2 private key (DER).
    pub key_pkcs8_der: Vec<u8>,
}

fn der_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    der_len(content.len(), &mut out);
    out.extend_from_slice(content);
    out
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

const OID_ED25519: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x70];

fn name(cn: &str) -> Vec<u8> {
    let attr = seq(&[&[0x06, 0x03, 0x55, 0x04, 0x03], &tlv(0x0c, cn.as_bytes())]);
    seq(&[&tlv(0x31, &attr)])
}

impl TestCert {
    /// Builds a certificate for the key derived from `seed`.
    pub fn generate(seed: [u8; 32]) -> Self {
        let key = SigningKey::from_bytes(&seed);
        let pk = key.verifying_key().to_bytes();
        let alg = seq(&[OID_ED25519]);
        let mut bits = vec![0u8];
        bits.extend_from_slice(&pk);
        let spki_der = seq(&[&alg, &tlv(0x03, &bits)]);
        let version = tlv(0xa0, &tlv(0x02, &[2]));
        let serial = tlv(0x02, &[0x01]);
        let validity = seq(&[&tlv(0x17, b"200101000000Z"), &tlv(0x17, b"491231235959Z")]);
        let n = name("vopenshell-test");
        let tbs = seq(&[&version, &serial, &alg, &n, &validity, &n, &spki_der]);
        let sig = key.sign(&tbs).to_bytes();
        let mut sig_bits = vec![0u8];
        sig_bits.extend_from_slice(&sig);
        let cert_der = seq(&[&tbs, &alg, &tlv(0x03, &sig_bits)]);
        let key_pkcs8_der = key
            .to_pkcs8_der()
            .expect("pkcs8 encoding")
            .as_bytes()
            .to_vec();
        Self {
            cert_der,
            spki_der,
            key_pkcs8_der,
        }
    }
}
