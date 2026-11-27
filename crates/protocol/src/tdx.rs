// SPDX-License-Identifier: Apache-2.0

//! Intel TDX values shared by the release manifest, the verifier and the
//! client: the TD attributes policy ([`check_td_attributes`]), 64-bit TD
//! report fields in hex ([`HexU64`]), and the MROWNER value Google Cloud's
//! host sets for an instance ([`GceInstance::mrowner`]).

use std::fmt;
use std::str::FromStr;

use serde::de::{self, Deserializer, Visitor};
use serde::{Deserialize, Serialize, Serializer};
use sha2::{Digest as _, Sha384};

use crate::bytes::{Digest48, decode_hex_exact};
use crate::error::{ProtocolError, Result};

/// TD_ATTRIBUTES bit 0: the TD is debuggable.
pub const TD_ATTR_DEBUG: u64 = 1;
/// TD_ATTRIBUTES bit 28: EPT violations are not converted to #VE.
pub const TD_ATTR_SEPT_VE_DISABLE: u64 = 1 << 28;
/// TD_ATTRIBUTES bit 30: protection keys for supervisor pages.
pub const TD_ATTR_PKS: u64 = 1 << 30;
/// TD_ATTRIBUTES bit 31: key locker.
pub const TD_ATTR_KL: u64 = 1 << 31;
/// TD_ATTRIBUTES bit 63: perfmon.
pub const TD_ATTR_PERFMON: u64 = 1 << 63;
/// Reserved TD_ATTRIBUTES bits that must be zero: 1..=27, 29, 32..=62.
pub const TD_ATTR_RESERVED: u64 = 0x0fff_fffe | (1 << 29) | 0x7fff_ffff_0000_0000;

/// The TD attributes policy: DEBUG (bit 0) clear, the reserved bits
/// ([`TD_ATTR_RESERVED`]) clear and SEPT_VE_DISABLE (bit 28) set; PKS, KL
/// and PERFMON may be set. The verifier applies it to the quote's
/// TD_ATTRIBUTES, and [`crate::manifest::ReleaseManifest::validate`] to the
/// TD attributes recorded for each host, so a host entry never names a
/// value the quote check refuses. The error is the reason, which names the
/// value.
pub fn check_td_attributes(attributes: u64) -> std::result::Result<(), String> {
    if attributes & TD_ATTR_DEBUG != 0 {
        return Err(format!(
            "TD_ATTRIBUTES 0x{attributes:016x}: the TD is debuggable (DEBUG bit 0 set)"
        ));
    }
    let reserved = attributes & TD_ATTR_RESERVED;
    if reserved != 0 {
        return Err(format!(
            "TD_ATTRIBUTES 0x{attributes:016x}: reserved bits 0x{reserved:016x} set"
        ));
    }
    if attributes & TD_ATTR_SEPT_VE_DISABLE == 0 {
        return Err(format!(
            "TD_ATTRIBUTES 0x{attributes:016x}: SEPT_VE_DISABLE (bit 28) is not set"
        ));
    }
    Ok(())
}

/// A 64-bit TD report field (TD_ATTRIBUTES, XFAM) as 16 lowercase hex
/// characters, most significant digit first: TD_ATTRIBUTES with only
/// SEPT_VE_DISABLE set is `"0000000010000000"`. The quote stores these
/// fields little-endian, so its eight bytes in hex are not this text: read
/// the field with `u64::from_le_bytes` and compare numbers. As for the
/// digests of [`crate::bytes`], uppercase,
/// a prefix or another length is refused, so every value has exactly one
/// encoding.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct HexU64(pub u64);

impl HexU64 {
    /// Parses 16 lowercase hex characters.
    pub fn from_hex(s: &str) -> Result<Self> {
        decode_hex_exact::<8>("64-bit hex value", s).map(|b| Self(u64::from_be_bytes(b)))
    }

    /// The 16 lowercase hex characters.
    pub fn to_hex(&self) -> String {
        format!("{:016x}", self.0)
    }
}

impl From<u64> for HexU64 {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl fmt::Display for HexU64 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for HexU64 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HexU64({})", self.to_hex())
    }
}

impl FromStr for HexU64 {
    type Err = ProtocolError;
    fn from_str(s: &str) -> Result<Self> {
        Self::from_hex(s)
    }
}

impl Serialize for HexU64 {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for HexU64 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = HexU64;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("16 lowercase hex characters")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<HexU64, E> {
                HexU64::from_hex(v).map_err(E::custom)
            }
        }
        deserializer.deserialize_str(V)
    }
}

/// A Compute Engine instance as Google's host names it in a TD's MROWNER:
/// the project number, the zone and the instance ID. Google's AK
/// certificate names the same three values. The text form, as a command
/// line takes it, is `PROJECT_NUMBER/ZONE/INSTANCE_ID`.
///
/// Parsing either form validates the value ([`GceInstance::validate`]), so
/// a recorded expectation that fails the rules never parses. A value built
/// in code is checked when [`GceInstance::mrowner`] uses it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "GceInstanceFields")]
pub struct GceInstance {
    /// The numeric project ID (project number).
    pub project_number: u64,
    /// The zone, for example `us-central1-a`.
    pub zone: String,
    /// The numeric instance ID.
    pub instance_id: u64,
}

/// The JSON members of a [`GceInstance`], before validation.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GceInstanceFields {
    project_number: u64,
    zone: String,
    instance_id: u64,
}

impl TryFrom<GceInstanceFields> for GceInstance {
    type Error = ProtocolError;

    fn try_from(fields: GceInstanceFields) -> Result<Self> {
        let instance = GceInstance {
            project_number: fields.project_number,
            zone: fields.zone,
            instance_id: fields.instance_id,
        };
        instance.validate()?;
        Ok(instance)
    }
}

impl GceInstance {
    /// Checks that both numbers are non-zero and that the zone is a
    /// Compute Engine resource name: 1 to 63 lowercase letters, digits and
    /// `-`, starting with a letter and not ending with `-`. Such a zone
    /// needs no escaping in [`Self::mrowner_json`].
    pub fn validate(&self) -> Result<()> {
        let invalid = |reason: String| ProtocolError::Invalid {
            what: "GCE instance",
            reason,
        };
        if self.project_number == 0 {
            return Err(invalid("the project number is zero".into()));
        }
        if self.instance_id == 0 {
            return Err(invalid("the instance ID is zero".into()));
        }
        let z = self.zone.as_bytes();
        let zone_ok = (1..=63).contains(&z.len())
            && z[0].is_ascii_lowercase()
            && z[z.len() - 1] != b'-'
            && z.iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-');
        if !zone_ok {
            return Err(invalid(format!(
                "zone {:?} is not 1 to 63 lowercase letters, digits and '-', starting with a letter and not ending with '-'",
                self.zone
            )));
        }
        Ok(())
    }

    /// The JSON whose SHA-384 is [`Self::mrowner`]: compact, with the
    /// members in this order,
    /// `{"instanceId":N,"numericalProjectId":N,"zone":"Z"}`.
    pub fn mrowner_json(&self) -> Result<String> {
        self.validate()?;
        Ok(format!(
            r#"{{"instanceId":{},"numericalProjectId":{},"zone":"{}"}}"#,
            self.instance_id, self.project_number, self.zone
        ))
    }

    /// The MROWNER that Google's host sets for this instance: SHA-384 of
    /// [`Self::mrowner_json`].
    ///
    /// The formula is observed, not taken from a Google specification
    /// (**To verify**): it gives the quoted MROWNER of all six committed
    /// gcp-tdx reports (`tests/fixtures/reports/gcp-tdx-*.md`) from the
    /// instance their AK certificate names. MROWNER is set by the host, not
    /// measured by the TD, so equality shows which instance the host named,
    /// under the assumption that the host is honest; it does not show that
    /// the TD runs on Google Cloud.
    pub fn mrowner(&self) -> Result<Digest48> {
        let json = self.mrowner_json()?;
        Ok(Digest48(Sha384::digest(json.as_bytes()).into()))
    }
}

impl fmt::Display for GceInstance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}/{}/{}",
            self.project_number, self.zone, self.instance_id
        )
    }
}

impl FromStr for GceInstance {
    type Err = ProtocolError;

    /// Parses `PROJECT_NUMBER/ZONE/INSTANCE_ID`. The numbers are decimal
    /// digits without a sign or leading zeros, so each value has one text
    /// form; the result is validated ([`GceInstance::validate`]).
    fn from_str(s: &str) -> Result<Self> {
        let invalid = |reason: String| ProtocolError::Invalid {
            what: "GCE instance",
            reason,
        };
        let parts: Vec<&str> = s.split('/').collect();
        let [project, zone, instance] = parts[..] else {
            return Err(invalid(format!(
                "{s:?} is not PROJECT_NUMBER/ZONE/INSTANCE_ID"
            )));
        };
        let number = |what: &str, v: &str| -> Result<u64> {
            let digits = !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit());
            if !digits || (v.len() > 1 && v.starts_with('0')) {
                return Err(invalid(format!(
                    "{what} {v:?} is not decimal digits without a sign or leading zeros"
                )));
            }
            v.parse()
                .map_err(|_| invalid(format!("{what} {v} does not fit in 64 bits")))
        };
        let instance = GceInstance {
            project_number: number("project number", project)?,
            zone: zone.to_string(),
            instance_id: number("instance ID", instance)?,
        };
        instance.validate()?;
        Ok(instance)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bytes::b64_decode;

    /// The instance of `tests/fixtures/reports/gcp-tdx-20261009-private-final.md`,
    /// as its AK certificate names it, and its quote's MROWNER (bytes
    /// 280..328).
    fn private_final() -> (GceInstance, &'static str) {
        (
            GceInstance {
                project_number: 472_298_266_701,
                zone: "us-central1-a".into(),
                instance_id: 5_112_158_352_635_638_038,
            },
            "0d2acd33f6acb437d5622d4fc75471427fe8cb6cd1e4dae9b96f0fc9c1d886a198e96b5d4f9f7ad274ec9b2cf5938aa7",
        )
    }

    #[test]
    fn mrowner_vector() {
        let (id, mrowner) = private_final();
        assert_eq!(
            id.mrowner_json().unwrap(),
            r#"{"instanceId":5112158352635638038,"numericalProjectId":472298266701,"zone":"us-central1-a"}"#
        );
        assert_eq!(id.mrowner().unwrap().to_hex(), mrowner);
        // Each input changes the value.
        for other in [
            GceInstance {
                project_number: id.project_number + 1,
                ..id.clone()
            },
            GceInstance {
                zone: "us-central1-b".into(),
                ..id.clone()
            },
            GceInstance {
                instance_id: id.instance_id + 1,
                ..id.clone()
            },
        ] {
            assert_ne!(other.mrowner().unwrap().to_hex(), mrowner, "{other}");
        }
    }

    /// The formula re-derived from the committed real-hardware reports: in
    /// each gcp-tdx report, the quote's MROWNER (bytes 280..328) equals the
    /// formula over the instance its AK certificate names, as the report's
    /// derived values give it.
    #[test]
    fn mrowner_matches_the_committed_reports() {
        let dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/reports");
        let mut checked = Vec::new();
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if !(name.starts_with("gcp-tdx-") && name.ends_with(".md")) {
                continue;
            }
            let report = std::fs::read_to_string(&path).unwrap();
            let field = |key: &str| -> &str {
                let start = report.find(key).unwrap_or_else(|| panic!("{name}: {key}")) + key.len();
                let rest = &report[start..];
                &rest[..rest.find([',', '"', '\n']).unwrap()]
            };
            let quote = b64_decode(field(r#""quote_b64": ""#)).unwrap();
            let id = GceInstance {
                project_number: field(r#""project_number": "#).parse().unwrap(),
                zone: field(r#""zone": ""#).to_string(),
                instance_id: field(r#""instance_id": "#).parse().unwrap(),
            };
            assert_eq!(
                id.mrowner().unwrap().as_bytes()[..],
                quote[280..328],
                "{name}"
            );
            if name == "gcp-tdx-20261009-private-final.md" {
                assert_eq!(id, private_final().0);
            }
            checked.push(name);
        }
        checked.sort();
        assert!(checked.len() >= 6, "{checked:?}");
        assert!(checked.contains(&"gcp-tdx-20261009-private-final.md".to_string()));
    }

    #[test]
    fn instance_text_form() {
        let (id, _) = private_final();
        let text = "472298266701/us-central1-a/5112158352635638038";
        assert_eq!(id.to_string(), text);
        assert_eq!(text.parse::<GceInstance>().unwrap(), id);
        let refused = [
            ("", "is not PROJECT_NUMBER/ZONE/INSTANCE_ID"),
            ("1/us-central1-a", "is not PROJECT_NUMBER/ZONE/INSTANCE_ID"),
            (
                "1/us-central1-a/2/3",
                "is not PROJECT_NUMBER/ZONE/INSTANCE_ID",
            ),
            ("+1/us-central1-a/2", "not decimal digits"),
            ("01/us-central1-a/2", "not decimal digits"),
            ("1/us-central1-a/-2", "not decimal digits"),
            ("1/us-central1-a/0x2", "not decimal digits"),
            ("1/us-central1-a/", "not decimal digits"),
            (
                "1/us-central1-a/18446744073709551616",
                "does not fit in 64 bits",
            ),
            ("0/us-central1-a/2", "the project number is zero"),
            ("1/us-central1-a/0", "the instance ID is zero"),
            ("1//2", "zone"),
            ("1/US-central1-a/2", "zone"),
            ("1/1us-central1-a/2", "zone"),
            ("1/us-central1-/2", "zone"),
            ("1/us central1-a/2", "zone"),
            ("1/us-central1-a\"/2", "zone"),
        ];
        for (text, want) in refused {
            let e = text.parse::<GceInstance>().unwrap_err().to_string();
            assert!(e.contains(want), "{text:?}: {e}");
        }
        let longest = format!("a{}", "-0".repeat(31));
        assert_eq!(longest.len(), 63);
        format!("1/{longest}/2").parse::<GceInstance>().unwrap();
        assert!(format!("1/{longest}b/2").parse::<GceInstance>().is_err());
        let max = format!("1/a/{}", u64::MAX).parse::<GceInstance>().unwrap();
        assert_eq!(max.instance_id, u64::MAX);
    }

    #[test]
    fn instance_validation_guards_the_formula() {
        let (id, _) = private_final();
        id.validate().unwrap();
        // A zone that would need escaping, or zero numbers, give no value.
        for bad in [
            GceInstance {
                zone: "a\"b".into(),
                ..id.clone()
            },
            GceInstance {
                zone: String::new(),
                ..id.clone()
            },
            GceInstance {
                project_number: 0,
                ..id.clone()
            },
            GceInstance {
                instance_id: 0,
                ..id.clone()
            },
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
            assert!(bad.mrowner_json().is_err(), "{bad:?}");
            assert!(bad.mrowner().is_err(), "{bad:?}");
        }
        // The JSON form refuses unknown members and values that fail
        // validation.
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(
            json,
            r#"{"project_number":472298266701,"zone":"us-central1-a","instance_id":5112158352635638038}"#
        );
        let back: GceInstance = serde_json::from_str(&json).unwrap();
        assert_eq!(back, id);
        for (v, want) in [
            (
                serde_json::json!({
                    "project_number": 1, "zone": "a", "instance_id": 2, "name": "x"
                }),
                "unknown field `name`",
            ),
            (
                serde_json::json!({"project_number": 0, "zone": "a", "instance_id": 2}),
                "invalid GCE instance: the project number is zero",
            ),
            (
                serde_json::json!({"project_number": 1, "zone": "a", "instance_id": 0}),
                "invalid GCE instance: the instance ID is zero",
            ),
            (
                serde_json::json!({"project_number": 1, "zone": "a\"b", "instance_id": 2}),
                r#"invalid GCE instance: zone "a\"b" is not 1 to 63"#,
            ),
            (
                serde_json::json!({"project_number": 1, "zone": "a"}),
                "missing field `instance_id`",
            ),
        ] {
            let e = serde_json::from_str::<GceInstance>(&v.to_string())
                .unwrap_err()
                .to_string();
            assert!(e.contains(want), "{v}: want {want:?}: {e}");
            let e = serde_json::from_value::<GceInstance>(v)
                .unwrap_err()
                .to_string();
            assert!(e.contains(want), "want {want:?}: {e}");
        }
    }

    #[test]
    fn hex_u64_encoding() {
        let v = HexU64(TD_ATTR_SEPT_VE_DISABLE);
        assert_eq!(serde_json::to_string(&v).unwrap(), r#""0000000010000000""#);
        assert_eq!(
            serde_json::from_str::<HexU64>(r#""00000000000602e7""#).unwrap(),
            HexU64(0x602e7)
        );
        assert_eq!(HexU64(u64::MAX).to_hex(), "ffffffffffffffff");
        assert_eq!(format!("{v:?}"), "HexU64(0000000010000000)");
        assert_eq!(
            "8000000000000001".parse::<HexU64>().unwrap(),
            HexU64(1 | (1 << 63))
        );
        for bad in [
            "10000000",
            "000000000010000000",
            "00000000000602E7",
            "0x00000000602e7",
            "000000000006 2e7",
        ] {
            assert!(HexU64::from_hex(bad).is_err(), "{bad}");
            assert!(
                serde_json::from_str::<HexU64>(&format!("\"{bad}\"")).is_err(),
                "{bad}"
            );
        }
        assert!(serde_json::from_str::<HexU64>("268435456").is_err());
    }

    #[test]
    fn td_attribute_policy() {
        check_td_attributes(TD_ATTR_SEPT_VE_DISABLE).unwrap();
        check_td_attributes(TD_ATTR_SEPT_VE_DISABLE | TD_ATTR_PKS | TD_ATTR_KL | TD_ATTR_PERFMON)
            .unwrap();
        let bad = |a: u64, want: &str| match check_td_attributes(a) {
            Err(m) => assert!(m.contains(want), "{a:#x}: {m}"),
            Ok(()) => panic!("{a:#x} accepted"),
        };
        assert_eq!(
            check_td_attributes(TD_ATTR_SEPT_VE_DISABLE | TD_ATTR_DEBUG).unwrap_err(),
            "TD_ATTRIBUTES 0x0000000010000001: the TD is debuggable (DEBUG bit 0 set)"
        );
        for bit in [1u32, 7, 8, 27, 29, 32, 45, 62] {
            bad(TD_ATTR_SEPT_VE_DISABLE | (1u64 << bit), "reserved bits");
        }
        assert_eq!(
            check_td_attributes(TD_ATTR_SEPT_VE_DISABLE | (1 << 29)).unwrap_err(),
            "TD_ATTRIBUTES 0x0000000030000000: reserved bits 0x0000000020000000 set"
        );
        assert_eq!(
            check_td_attributes(0).unwrap_err(),
            "TD_ATTRIBUTES 0x0000000000000000: SEPT_VE_DISABLE (bit 28) is not set"
        );
        bad(TD_ATTR_PKS, "SEPT_VE_DISABLE");
        // Every bit is classified exactly once.
        let allowed =
            TD_ATTR_DEBUG | TD_ATTR_SEPT_VE_DISABLE | TD_ATTR_PKS | TD_ATTR_KL | TD_ATTR_PERFMON;
        assert_eq!(allowed & TD_ATTR_RESERVED, 0);
        assert_eq!(allowed | TD_ATTR_RESERVED, u64::MAX);
    }
}
