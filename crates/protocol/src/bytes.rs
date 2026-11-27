// SPDX-License-Identifier: Apache-2.0

//! Byte newtypes with strict text encodings for JSON.
//!
//! Wire conventions (normative for v0):
//! - Fixed-size digests and identifiers ([`Digest32`], [`Digest48`],
//!   [`Digest64`], [`BootId`]) are **lowercase hex** without a prefix. Uppercase or
//!   wrong-length input is rejected, so every value has exactly one encoding.
//! - Variable-length binary blobs ([`Base64Bytes`]) are **standard base64
//!   with padding** (RFC 4648 section 4). Non-canonical trailing bits are
//!   rejected.

use std::fmt;
use std::str::FromStr;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::de::{self, Deserializer, Visitor};
use serde::{Deserialize, Serialize, Serializer};

use crate::error::{ProtocolError, Result};

/// Decodes strict lowercase hex of exactly `N` bytes.
pub fn decode_hex_exact<const N: usize>(what: &'static str, s: &str) -> Result<[u8; N]> {
    if s.len() != N * 2 {
        return Err(ProtocolError::Hex {
            what,
            reason: format!("expected {} hex chars, got {}", N * 2, s.len()),
        });
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ProtocolError::Hex {
            what,
            reason: "only lowercase hex digits are allowed".to_string(),
        });
    }
    let mut out = [0u8; N];
    hex::decode_to_slice(s, &mut out).map_err(|e| ProtocolError::Hex {
        what,
        reason: e.to_string(),
    })?;
    Ok(out)
}

/// Encodes bytes as standard padded base64.
pub fn b64_encode(data: &[u8]) -> String {
    STANDARD.encode(data)
}

/// Decodes standard padded base64, rejecting non-canonical input.
pub fn b64_decode(s: &str) -> Result<Vec<u8>> {
    STANDARD
        .decode(s)
        .map_err(|e| ProtocolError::Base64(e.to_string()))
}

macro_rules! hex_newtype {
    ($(#[$meta:meta])* $name:ident, $len:expr, $what:expr) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(pub [u8; $len]);

        impl $name {
            /// Length in bytes.
            pub const LEN: usize = $len;
            /// The all-zero value.
            pub const ZERO: Self = Self([0u8; $len]);

            /// Parses strict lowercase hex.
            pub fn from_hex(s: &str) -> Result<Self> {
                decode_hex_exact::<$len>($what, s).map(Self)
            }

            /// Lowercase hex encoding.
            pub fn to_hex(&self) -> String {
                hex::encode(self.0)
            }

            /// Copies from a slice of exactly the right length.
            pub fn from_slice(bytes: &[u8]) -> Result<Self> {
                let arr: [u8; $len] = bytes.try_into().map_err(|_| ProtocolError::Length {
                    what: $what,
                    expected: $len,
                    actual: bytes.len(),
                })?;
                Ok(Self(arr))
            }

            /// The raw bytes.
            pub fn as_bytes(&self) -> &[u8; $len] {
                &self.0
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::ZERO
            }
        }

        impl From<[u8; $len]> for $name {
            fn from(value: [u8; $len]) -> Self {
                Self(value)
            }
        }

        impl AsRef<[u8]> for $name {
            fn as_ref(&self) -> &[u8] {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.to_hex())
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), self.to_hex())
            }
        }

        impl FromStr for $name {
            type Err = ProtocolError;
            fn from_str(s: &str) -> Result<Self> {
                Self::from_hex(s)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
                serializer.serialize_str(&self.to_hex())
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
                struct V;
                impl Visitor<'_> for V {
                    type Value = $name;
                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        write!(f, "{} lowercase hex characters", $len * 2)
                    }
                    fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<$name, E> {
                        $name::from_hex(v).map_err(E::custom)
                    }
                }
                deserializer.deserialize_str(V)
            }
        }
    };
}

hex_newtype!(
    /// A 32-byte digest (SHA-256 output, PCR value, ledger head), lowercase hex on the wire.
    Digest32,
    32,
    "32-byte digest"
);

hex_newtype!(
    /// A 48-byte value (SHA-384 output, TDX `MRTD` or `RTMR`), lowercase hex on the wire.
    Digest48,
    48,
    "48-byte digest"
);

hex_newtype!(
    /// A 64-byte value (SHA-512 output, SNP `REPORT_DATA`), lowercase hex on the wire.
    Digest64,
    64,
    "64-byte digest"
);

hex_newtype!(
    /// The kernel boot ID (`/proc/sys/kernel/random/boot_id`) as 16 raw bytes,
    /// 32 lowercase hex characters (no dashes) on the wire.
    BootId,
    16,
    "boot id"
);

impl BootId {
    /// Parses the kernel's UUID text form (`8-4-4-4-12` hex digits, either
    /// case, optional trailing newline) as found in
    /// `/proc/sys/kernel/random/boot_id`.
    pub fn from_uuid_str(s: &str) -> Result<Self> {
        let s = s.strip_suffix('\n').unwrap_or(s);
        let bytes = s.as_bytes();
        let dashes_ok = bytes.len() == 36
            && [8usize, 13, 18, 23].iter().all(|&i| bytes[i] == b'-')
            && bytes
                .iter()
                .enumerate()
                .all(|(i, b)| [8usize, 13, 18, 23].contains(&i) || b.is_ascii_hexdigit());
        if !dashes_ok {
            return Err(ProtocolError::Hex {
                what: "boot id",
                reason: "expected UUID text form xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx".to_string(),
            });
        }
        let compact: String = s
            .chars()
            .filter(|c| *c != '-')
            .collect::<String>()
            .to_ascii_lowercase();
        Self::from_hex(&compact)
    }
}

/// A variable-length binary blob, standard padded base64 on the wire.
///
/// `Debug` prints only the length so that large evidence blobs do not flood
/// logs. Do not use this type for secrets.
#[derive(Clone, PartialEq, Eq, Hash, Default)]
pub struct Base64Bytes(pub Vec<u8>);

impl Base64Bytes {
    /// Wraps bytes.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self(bytes.into())
    }

    /// Parses standard padded base64.
    pub fn from_b64(s: &str) -> Result<Self> {
        b64_decode(s).map(Self)
    }

    /// Standard padded base64 encoding.
    pub fn to_b64(&self) -> String {
        b64_encode(&self.0)
    }

    /// The raw bytes.
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// Consumes the wrapper.
    pub fn into_inner(self) -> Vec<u8> {
        self.0
    }

    /// Length in bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// True when empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<Vec<u8>> for Base64Bytes {
    fn from(value: Vec<u8>) -> Self {
        Self(value)
    }
}

impl From<&[u8]> for Base64Bytes {
    fn from(value: &[u8]) -> Self {
        Self(value.to_vec())
    }
}

impl AsRef<[u8]> for Base64Bytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Base64Bytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Base64Bytes({} bytes)", self.0.len())
    }
}

impl Serialize for Base64Bytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        // The text is zeroized once written, so bytes that are secret
        // leave no copy of their encoding behind.
        serializer.serialize_str(&zeroize::Zeroizing::new(self.to_b64()))
    }
}

impl<'de> Deserialize<'de> for Base64Bytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = Base64Bytes;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("standard padded base64")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Base64Bytes, E> {
                Base64Bytes::from_b64(v).map_err(E::custom)
            }
        }
        deserializer.deserialize_str(V)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest32_hex_roundtrip_and_strictness() {
        let d = Digest32([0xab; 32]);
        let s = serde_json::to_string(&d).unwrap();
        assert_eq!(s, format!("\"{}\"", "ab".repeat(32)));
        let back: Digest32 = serde_json::from_str(&s).unwrap();
        assert_eq!(back, d);
        // Uppercase is rejected.
        assert!(Digest32::from_hex(&"AB".repeat(32)).is_err());
        // Wrong length is rejected.
        assert!(Digest32::from_hex(&"ab".repeat(31)).is_err());
        assert!(serde_json::from_str::<Digest32>("\"00\"").is_err());
        // Prefixes are rejected.
        assert!(Digest32::from_hex(&format!("0x{}", "ab".repeat(31))).is_err());
    }

    #[test]
    fn digest48_hex_roundtrip_and_strictness() {
        let d = Digest48([0xcd; 48]);
        let s = serde_json::to_string(&d).unwrap();
        assert_eq!(s, format!("\"{}\"", "cd".repeat(48)));
        assert_eq!(serde_json::from_str::<Digest48>(&s).unwrap(), d);
        assert_eq!(Digest48::LEN, 48);
        assert!(Digest48::from_hex(&"CD".repeat(48)).is_err());
        assert!(Digest48::from_hex(&"cd".repeat(47)).is_err());
        assert!(Digest48::from_hex(&"cd".repeat(49)).is_err());
        assert!(Digest48::from_slice(&[0; 32]).is_err());
        assert_eq!(Digest48::from_slice(&[0; 48]).unwrap(), Digest48::ZERO);
    }

    #[test]
    fn boot_id_from_uuid() {
        let b = BootId::from_uuid_str("0123ABCD-4567-89ab-cdef-0123456789ab\n").unwrap();
        assert_eq!(b.to_hex(), "0123abcd456789abcdef0123456789ab");
        assert!(BootId::from_uuid_str("0123abcd456789abcdef0123456789ab").is_err());
        assert!(BootId::from_uuid_str("0123abcd-4567-89ab-cdef-0123456789az").is_err());
        assert!(BootId::from_uuid_str("0123abcd-4567-89ab-cdef_0123456789ab").is_err());
    }

    #[test]
    fn base64_roundtrip_and_strictness() {
        let b = Base64Bytes::new(b"hello".to_vec());
        let s = serde_json::to_string(&b).unwrap();
        assert_eq!(s, "\"aGVsbG8=\"");
        assert_eq!(serde_json::from_str::<Base64Bytes>(&s).unwrap(), b);
        // Missing padding is rejected.
        assert!(Base64Bytes::from_b64("aGVsbG8").is_err());
        // URL-safe alphabet is rejected.
        assert!(Base64Bytes::from_b64("-_8=").is_err());
        // Non-canonical trailing bits are rejected.
        assert!(Base64Bytes::from_b64("aGVsbG9=").is_err());
        assert_eq!(format!("{b:?}"), "Base64Bytes(5 bytes)");
    }
}
