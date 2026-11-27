// SPDX-License-Identifier: Apache-2.0

//! Owner and caller key files. Private keys are PKCS#8 PEM, mode 0600,
//! created with `O_EXCL`; public keys are shared as standard base64 of the
//! raw 32 bytes (the instance metadata format, and the form of `callers` in
//! a deploy request). A private key file readable by group or others is
//! refused, as ssh does. Public keys are accepted only if they are valid,
//! not of small order and canonically encoded, as the protocol requires of
//! owner and caller keys.

use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use ed25519_dalek::pkcs8::spki::der::pem::LineEnding;
use ed25519_dalek::pkcs8::{DecodePrivateKey as _, EncodePrivateKey as _};
pub use ed25519_dalek::{SigningKey, VerifyingKey};
use zeroize::{Zeroize as _, Zeroizing};

/// Maximum size of a key file.
const MAX_KEY_FILE_BYTES: u64 = 16 * 1024;

/// Path of the public key file written next to a private key.
pub fn public_key_path(private_key_path: &Path) -> PathBuf {
    let mut s = private_key_path.as_os_str().to_owned();
    s.push(".pub");
    PathBuf::from(s)
}

/// Generates a new owner key at `path` (refuses to overwrite), writes the
/// base64 public key to `<path>.pub`, and returns the public key.
pub fn generate(path: &Path) -> anyhow::Result<VerifyingKey> {
    let pub_path = public_key_path(path);
    anyhow::ensure!(
        !path.exists(),
        "{} already exists; refusing to overwrite",
        path.display()
    );
    anyhow::ensure!(
        !pub_path.exists(),
        "{} already exists; refusing to overwrite",
        pub_path.display()
    );
    if let Some(dir) = path.parent()
        && !dir.as_os_str().is_empty()
        && !dir.exists()
    {
        crate::state::ensure_private_dir(dir)?;
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    crate::evidence::os_random(seed.as_mut())?;
    let key = SigningKey::from_bytes(&seed);
    let pem = key
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| anyhow::anyhow!("cannot encode the key: {e}"))?;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| anyhow::anyhow!("cannot create {}: {e}", path.display()))?;
    f.write_all(pem.as_bytes())?;
    f.sync_all()?;
    let public = key.verifying_key();
    let mut pf = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&pub_path)
        .map_err(|e| anyhow::anyhow!("cannot create {}: {e}", pub_path.display()))?;
    writeln!(pf, "{}", public_key_b64(&public))?;
    Ok(public)
}

/// Loads a private key (PKCS#8 PEM). Refuses files readable by group or
/// others.
pub fn load_signing_key(path: &Path) -> anyhow::Result<SigningKey> {
    let meta = std::fs::metadata(path)
        .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", path.display()))?;
    anyhow::ensure!(meta.is_file(), "{} is not a file", path.display());
    let mode = meta.permissions().mode() & 0o777;
    anyhow::ensure!(
        mode & 0o077 == 0,
        "{} has mode {mode:o}; a private key must not be accessible by group or others (chmod 600)",
        path.display()
    );
    anyhow::ensure!(
        meta.len() <= MAX_KEY_FILE_BYTES,
        "{} is too large to be a key",
        path.display()
    );
    let mut bytes =
        std::fs::read(path).map_err(|e| anyhow::anyhow!("cannot read {}: {e}", path.display()))?;
    let text = match std::str::from_utf8(&bytes) {
        Ok(t) => Zeroizing::new(t.to_string()),
        Err(_) => {
            bytes.zeroize();
            anyhow::bail!("{} is not a PEM file", path.display());
        }
    };
    bytes.zeroize();
    SigningKey::from_pkcs8_pem(&text).map_err(|e| {
        anyhow::anyhow!(
            "{} is not an Ed25519 PKCS#8 PEM private key: {e}",
            path.display()
        )
    })
}

/// Parses a public key given as base64 (raw 32 bytes) or a path to a file
/// containing it. The key must be a valid Ed25519 point that is not of
/// small order and is canonically encoded ([`check_public_key`]).
pub fn parse_public_key(value: &str) -> anyhow::Result<[u8; 32]> {
    let v = value.trim();
    if let Ok(bytes) = vopenshell_protocol::bytes::b64_decode(v)
        && bytes.len() == 32
    {
        return check_point(&bytes);
    }
    let path = Path::new(v);
    if path.is_file() {
        let bytes = crate::state::read_bounded(path, MAX_KEY_FILE_BYTES)?;
        let text = String::from_utf8(bytes)
            .map_err(|_| anyhow::anyhow!("{} is not text", path.display()))?;
        let raw = vopenshell_protocol::bytes::b64_decode(text.trim()).map_err(|e| {
            anyhow::anyhow!("{} does not hold a base64 public key: {e}", path.display())
        })?;
        anyhow::ensure!(
            raw.len() == 32,
            "{} holds {} bytes, expected a 32-byte Ed25519 public key",
            path.display(),
            raw.len()
        );
        return check_point(&raw);
    }
    anyhow::bail!("a public key must be base64 of 32 raw bytes, or a file holding that (got {v:?})")
}

fn check_point(bytes: &[u8]) -> anyhow::Result<[u8; 32]> {
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("public key must be 32 bytes"))?;
    check_public_key(&arr)?;
    Ok(arr)
}

/// Checks a raw Ed25519 public key as the protocol requires of owner and
/// caller keys: it decodes to a curve point, is not of small order, and is
/// canonically encoded (re-encoding the decoded point gives the same
/// bytes, so every accepted key has exactly one encoding).
pub fn check_public_key(key: &[u8; 32]) -> anyhow::Result<()> {
    let vk = vopenshell_protocol::keys::parse_public_key("public key", key)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    anyhow::ensure!(
        vk.to_edwards().compress().to_bytes() == *key,
        "public key is not canonically encoded"
    );
    Ok(())
}

/// Base64 of the raw public key.
pub fn public_key_b64(key: &VerifyingKey) -> String {
    vopenshell_protocol::bytes::b64_encode(key.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir() -> PathBuf {
        let mut r = [0u8; 8];
        crate::evidence::os_random(&mut r).unwrap();
        std::env::temp_dir().join(format!("vos-client-keys-{}", hex::encode(r)))
    }

    #[test]
    fn generate_load_parse() {
        let dir = tmpdir();
        let key_path = dir.join("sub").join("owner.key");
        let public = generate(&key_path).unwrap();
        let mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        // No overwrite.
        assert!(generate(&key_path).is_err());
        let loaded = load_signing_key(&key_path).unwrap();
        assert_eq!(loaded.verifying_key(), public);
        let b64 = public_key_b64(&public);
        assert_eq!(parse_public_key(&b64).unwrap(), public.to_bytes());
        let pub_path = public_key_path(&key_path);
        assert_eq!(
            parse_public_key(pub_path.to_str().unwrap()).unwrap(),
            public.to_bytes()
        );
        // Wide permissions are refused.
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_signing_key(&key_path).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A non-canonical encoding of a point that is not of small order:
    /// `y + p` for a small `y` (the decoder reduces it).
    fn non_canonical_key() -> [u8; 32] {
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
    fn bad_public_keys() {
        assert!(parse_public_key("AAAA").is_err());
        assert!(parse_public_key("/nonexistent/owner.pub").is_err());
        assert!(parse_public_key(&vopenshell_protocol::bytes::b64_encode(&[1; 31])).is_err());
        // The identity point (small order) and the all-zero key are weak.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let e = parse_public_key(&vopenshell_protocol::bytes::b64_encode(&identity)).unwrap_err();
        assert!(format!("{e:#}").contains("weak"), "{e:#}");
        assert!(parse_public_key(&vopenshell_protocol::bytes::b64_encode(&[0; 32])).is_err());
        // A non-canonical encoding of a valid, non-weak point.
        let e = parse_public_key(&vopenshell_protocol::bytes::b64_encode(&non_canonical_key()))
            .unwrap_err();
        assert!(format!("{e:#}").contains("canonically"), "{e:#}");
        // A valid key passes.
        let ok = SigningKey::from_bytes(&[3; 32]).verifying_key().to_bytes();
        check_public_key(&ok).unwrap();
    }
}
