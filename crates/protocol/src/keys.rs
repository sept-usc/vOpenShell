// SPDX-License-Identifier: Apache-2.0

//! Ed25519 public keys and signatures as the protocol uses them.
//!
//! Owner and caller keys are raw 32-byte Ed25519 public keys. A key is
//! accepted only if it decodes to a curve point, is not of small order
//! (`is_weak`) and is canonically encoded (re-encoding gives the same
//! bytes), so every accepted key has exactly one encoding and no key
//! accepts forged signatures over arbitrary messages. Signatures are
//! checked with `verify_strict`.

use ed25519_dalek::{Signature, VerifyingKey};

use crate::error::{ProtocolError, Result};

/// Length of a raw Ed25519 public key.
pub const PUBLIC_KEY_LEN: usize = 32;
/// Length of an Ed25519 signature.
pub const SIGNATURE_LEN: usize = 64;

fn invalid(what: &'static str, reason: impl Into<String>) -> ProtocolError {
    ProtocolError::Invalid {
        what,
        reason: reason.into(),
    }
}

/// Parses `bytes` as a canonical, non-weak Ed25519 public key. `what` names
/// the key in errors (for example `owner key` or `caller key`).
pub fn parse_public_key(what: &'static str, bytes: &[u8]) -> Result<VerifyingKey> {
    let arr: [u8; PUBLIC_KEY_LEN] = bytes.try_into().map_err(|_| ProtocolError::Length {
        what,
        expected: PUBLIC_KEY_LEN,
        actual: bytes.len(),
    })?;
    let key = VerifyingKey::from_bytes(&arr)
        .map_err(|_| invalid(what, "not a valid Ed25519 public key"))?;
    if key.is_weak() {
        return Err(invalid(what, "a weak (small-order) Ed25519 key"));
    }
    // ed25519-dalek keeps the given bytes (`key.to_bytes()` returns them
    // unchanged) and the decoder reduces y modulo p, so only re-encoding the
    // decoded point shows a second encoding such as `y + p`.
    if key.to_edwards().compress().to_bytes() != arr {
        return Err(invalid(what, "not canonically encoded"));
    }
    Ok(key)
}

/// Checks `sig` over `msg` with `verify_strict` against `key` (which must
/// pass [`parse_public_key`]). `what` names the signature in errors.
pub fn verify_signature(what: &'static str, key: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
    let key = parse_public_key("public key", key)?;
    let sig: [u8; SIGNATURE_LEN] = sig.try_into().map_err(|_| ProtocolError::Length {
        what,
        expected: SIGNATURE_LEN,
        actual: sig.len(),
    })?;
    key.verify_strict(msg, &Signature::from_bytes(&sig))
        .map_err(|_| invalid(what, "does not verify"))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    /// A deterministic signing key for tests.
    pub(crate) fn signing_key(label: u8) -> SigningKey {
        SigningKey::from_bytes(&[label; 32])
    }

    /// The raw public key of [`signing_key`].
    pub(crate) fn public_key(label: u8) -> [u8; 32] {
        signing_key(label).verifying_key().to_bytes()
    }

    #[test]
    fn accepts_valid_keys_and_signatures() {
        let sk = signing_key(7);
        let pk = sk.verifying_key().to_bytes();
        parse_public_key("owner key", &pk).unwrap();
        let sig = sk.sign(b"msg").to_bytes();
        verify_signature("signature", &pk, b"msg", &sig).unwrap();
        // Another message, another key, a flipped bit and a short signature fail.
        assert!(verify_signature("signature", &pk, b"other", &sig).is_err());
        assert!(verify_signature("signature", &public_key(8), b"msg", &sig).is_err());
        let mut bad = sig;
        bad[0] ^= 1;
        assert!(verify_signature("signature", &pk, b"msg", &bad).is_err());
        assert!(verify_signature("signature", &pk, b"msg", &sig[..63]).is_err());
    }

    #[test]
    fn rejects_bad_keys() {
        // Wrong length.
        assert!(parse_public_key("owner key", &[1; 31]).is_err());
        // The identity point (small order).
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let e = parse_public_key("owner key", &identity).unwrap_err();
        assert!(e.to_string().contains("weak"), "{e}");
        // A non-canonical encoding of a point: y = p (2^255 - 19) encodes y = 0.
        let mut non_canonical = [0xffu8; 32];
        non_canonical[0] = 0xed;
        non_canonical[31] = 0x7f;
        assert!(parse_public_key("owner key", &non_canonical).is_err());
        // The all-zero key is weak.
        assert!(parse_public_key("owner key", &[0; 32]).is_err());
    }

    /// A non-canonical encoding `y + p` of a point that decodes and is not
    /// of small order, so only the canonical-encoding rule can refuse it.
    pub(crate) fn non_canonical_key() -> [u8; 32] {
        for y in 2u8..19 {
            let mut b = [0xffu8; 32];
            b[0] = 0xed + y;
            b[31] = 0x7f;
            if let Ok(k) = VerifyingKey::from_bytes(&b)
                && !k.is_weak()
            {
                return b;
            }
        }
        panic!("no non-canonical test key found");
    }

    #[test]
    fn rejects_non_weak_non_canonical_keys() {
        let key = non_canonical_key();
        // The library accepts the encoding and keeps its bytes, so the
        // weak-key rule and a comparison with the stored bytes both pass it.
        let decoded = VerifyingKey::from_bytes(&key).unwrap();
        assert!(!decoded.is_weak());
        assert_eq!(decoded.to_bytes(), key);
        let e = parse_public_key("caller key", &key).unwrap_err();
        assert!(e.to_string().contains("not canonically encoded"), "{e}");
        // The canonical encoding of the same point is accepted.
        let canonical = decoded.to_edwards().compress().to_bytes();
        assert_ne!(canonical, key);
        parse_public_key("caller key", &canonical).unwrap();
        // verify_signature refuses the non-canonical key before verifying.
        assert!(verify_signature("signature", &key, b"msg", &[0; 64]).is_err());
    }
}
