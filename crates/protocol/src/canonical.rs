// SPDX-License-Identifier: Apache-2.0

//! Canonical JSON.
//!
//! The canonical form (normative for v0) is:
//! - compact: no whitespace anywhere;
//! - object members sorted by key, comparing the UTF-8 bytes of the keys
//!   (equivalently, Unicode code point order);
//! - numbers are integers only (`i64` or `u64` range), written in shortest
//!   decimal form; floats are rejected;
//! - strings use serde_json's escaping: `"` and `\` are escaped, control
//!   characters below U+0020 use `\b \f \n \r \t` or `\u00xx` (lowercase hex),
//!   and everything else, including non-ASCII and `/`, is written as is.
//!
//! This writer sorts keys itself, so the result does not depend on whether
//! some other crate in the build enables serde_json's `preserve_order`
//! feature.
//!
//! Typed parsing ([`from_canonical_slice`]) also requires the typed value to
//! re-encode to exactly the input bytes. serde's derived `Deserialize`
//! accepts a struct as a JSON array of its fields in declaration order, and
//! such an array is canonical JSON, so without this check two encodings
//! would parse to the same value. JSON that is not canonical but carries
//! signed or attested data (an evidence bundle, an attestd line) is parsed
//! with [`from_typed_json_slice`], which requires the same of the value.

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::error::{ProtocolError, Result};

/// Serializes any `Serialize` value to canonical JSON bytes.
pub fn to_canonical_vec<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>> {
    let v = serde_json::to_value(value)?;
    canonical_bytes(&v)
}

/// Serializes any `Serialize` value to a canonical JSON string.
pub fn to_canonical_string<T: Serialize + ?Sized>(value: &T) -> Result<String> {
    let bytes = to_canonical_vec(value)?;
    // The writer only emits valid UTF-8.
    String::from_utf8(bytes).map_err(|_| ProtocolError::NotCanonical)
}

/// Writes a JSON value in canonical form.
pub fn canonical_bytes(value: &Value) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(128);
    write_value(&mut out, value)?;
    Ok(out)
}

/// Parses bytes that must already be canonical JSON.
///
/// Fails if the input is not valid JSON, contains floats, duplicate keys,
/// whitespace, unsorted keys or any other non-canonical encoding.
pub fn parse_canonical(bytes: &[u8]) -> Result<Value> {
    let value: Value = serde_json::from_slice(bytes)?;
    let again = canonical_bytes(&value)?;
    if again != bytes {
        return Err(ProtocolError::NotCanonical);
    }
    Ok(value)
}

/// Parses canonical JSON bytes into a typed value that re-encodes to
/// exactly `bytes` (`canonical(parse(x)) == x`): a struct sent as an array
/// of its fields, an explicit `null` for an omitted optional field, or any
/// other second encoding of the same value is refused.
pub fn from_canonical_slice<T: DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T> {
    let value = parse_canonical(bytes)?;
    let typed: T = serde_json::from_value(value)?;
    if to_canonical_vec(&typed)? != bytes {
        return Err(ProtocolError::NotTypedCanonical(type_name::<T>()));
    }
    Ok(typed)
}

/// Checks that `typed`, parsed from `value`, re-encodes to `value`: the
/// typed counterpart of [`parse_canonical`]'s check (see
/// [`from_canonical_slice`]).
pub fn ensure_typed_canonical<T: Serialize>(typed: &T, value: &Value) -> Result<()> {
    if serde_json::to_value(typed)? != *value {
        return Err(ProtocolError::NotTypedCanonical(type_name::<T>()));
    }
    Ok(())
}

/// Parses JSON that need not be canonical (any key order and whitespace,
/// such as an evidence bundle or an attestd line) into a typed value that
/// re-encodes to the same JSON value ([`ensure_typed_canonical`]): a struct
/// sent as an array of its fields, an explicit `null` or empty list for a
/// field the type omits, or any other second encoding of the same value is
/// refused. The typed parse refuses a struct field given twice.
pub fn from_typed_json_slice<T: DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T> {
    let typed: T = serde_json::from_slice(bytes)?;
    let value: Value = serde_json::from_slice(bytes)?;
    ensure_typed_canonical(&typed, &value)?;
    Ok(typed)
}

/// The last path segment of `T`'s name, for errors.
fn type_name<T>() -> &'static str {
    let name = std::any::type_name::<T>();
    name.rsplit("::").next().unwrap_or(name)
}

/// Checks that a value contains no floats (so it has a canonical form).
pub fn ensure_canonicalizable(value: &Value) -> Result<()> {
    match value {
        Value::Number(n) => {
            if n.is_i64() || n.is_u64() {
                Ok(())
            } else {
                Err(ProtocolError::NonIntegerNumber(n.to_string()))
            }
        }
        Value::Array(items) => items.iter().try_for_each(ensure_canonicalizable),
        Value::Object(map) => map.values().try_for_each(ensure_canonicalizable),
        Value::Null | Value::Bool(_) | Value::String(_) => Ok(()),
    }
}

fn write_value(out: &mut Vec<u8>, value: &Value) -> Result<()> {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.extend_from_slice(i.to_string().as_bytes());
            } else if let Some(u) = n.as_u64() {
                out.extend_from_slice(u.to_string().as_bytes());
            } else {
                return Err(ProtocolError::NonIntegerNumber(n.to_string()));
            }
        }
        Value::String(s) => write_string(out, s)?,
        Value::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_value(out, item)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
            out.push(b'{');
            for (i, (k, v)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_string(out, k)?;
                out.push(b':');
                write_value(out, v)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

fn write_string(out: &mut Vec<u8>, s: &str) -> Result<()> {
    serde_json::to_writer(&mut *out, s)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sorts_keys_recursively_and_is_compact() {
        let v = json!({"b": 1, "a": {"z": [3, 2, 1], "y": null}, "A": true});
        let s = String::from_utf8(canonical_bytes(&v).unwrap()).unwrap();
        assert_eq!(s, r#"{"A":true,"a":{"y":null,"z":[3,2,1]},"b":1}"#);
    }

    #[test]
    fn key_order_is_utf8_byte_order() {
        // "é" (U+00E9) sorts after "z"; "Z" sorts before "a".
        let v = json!({"é": 1, "z": 2, "a": 3, "Z": 4, "aa": 5});
        let s = String::from_utf8(canonical_bytes(&v).unwrap()).unwrap();
        assert_eq!(s, r#"{"Z":4,"a":3,"aa":5,"z":2,"é":1}"#);
    }

    #[test]
    fn escapes_like_serde_json() {
        let v = json!({"k": "a\"b\\c\n\t\u{1}/é"});
        let s = String::from_utf8(canonical_bytes(&v).unwrap()).unwrap();
        assert_eq!(s, "{\"k\":\"a\\\"b\\\\c\\n\\t\\u0001/é\"}");
    }

    #[test]
    fn integers_ok_floats_rejected() {
        let v = json!({"neg": -5, "big": u64::MAX, "min": i64::MIN});
        let s = String::from_utf8(canonical_bytes(&v).unwrap()).unwrap();
        assert_eq!(
            s,
            r#"{"big":18446744073709551615,"min":-9223372036854775808,"neg":-5}"#
        );
        assert!(matches!(
            canonical_bytes(&json!({"f": 1.5})),
            Err(ProtocolError::NonIntegerNumber(_))
        ));
        assert!(ensure_canonicalizable(&json!([1, {"x": 0.25}])).is_err());
        assert!(ensure_canonicalizable(&json!([1, {"x": 2}])).is_ok());
    }

    #[test]
    fn parse_canonical_accepts_only_canonical() {
        assert!(parse_canonical(br#"{"a":1,"b":[true,null]}"#).is_ok());
        // Whitespace.
        assert!(parse_canonical(br#"{"a": 1}"#).is_err());
        // Unsorted.
        assert!(parse_canonical(br#"{"b":1,"a":2}"#).is_err());
        // Duplicate keys.
        assert!(parse_canonical(br#"{"a":1,"a":2}"#).is_err());
        // Float and float-looking integers.
        assert!(parse_canonical(br#"{"a":1.0}"#).is_err());
        assert!(parse_canonical(br#"{"a":1e2}"#).is_err());
        // Negative zero.
        assert!(parse_canonical(br#"{"a":-0}"#).is_err());
        // Escaped forms that serde_json would not produce.
        assert!(parse_canonical(b"{\"a\":\"\\u0041\"}").is_err());
        assert!(parse_canonical(br#"{"a":"\/"}"#).is_err());
    }

    #[test]
    fn typed_roundtrip() {
        #[derive(Serialize, serde::Deserialize, PartialEq, Debug)]
        struct T {
            z: u32,
            a: String,
        }
        let t = T {
            z: 7,
            a: "x".into(),
        };
        let bytes = to_canonical_vec(&t).unwrap();
        assert_eq!(bytes, br#"{"a":"x","z":7}"#);
        let back: T = from_canonical_slice(&bytes).unwrap();
        assert_eq!(back, t);
    }

    /// serde accepts a struct as an array of its fields; that canonical but
    /// second encoding is refused, at the top level and nested.
    #[test]
    fn positional_arrays_are_refused() {
        #[derive(Serialize, serde::Deserialize, PartialEq, Debug)]
        #[serde(deny_unknown_fields)]
        struct Inner {
            n: u32,
        }
        #[derive(Serialize, serde::Deserialize, PartialEq, Debug)]
        #[serde(deny_unknown_fields)]
        struct Outer {
            a: String,
            inner: Inner,
        }
        let ok: Outer = from_canonical_slice(br#"{"a":"x","inner":{"n":1}}"#).unwrap();
        // serde_json alone takes both arrays.
        for array in [&br#"["x",{"n":1}]"#[..], br#"{"a":"x","inner":[1]}"#] {
            assert_eq!(serde_json::from_slice::<Outer>(array).unwrap(), ok);
            let e = from_canonical_slice::<Outer>(array).unwrap_err();
            assert!(
                matches!(e, ProtocolError::NotTypedCanonical("Outer")),
                "{e}"
            );
            let value: Value = serde_json::from_slice(array).unwrap();
            let typed: Outer = serde_json::from_value(value.clone()).unwrap();
            assert!(ensure_typed_canonical(&typed, &value).is_err());
        }
        let value = serde_json::to_value(&ok).unwrap();
        ensure_typed_canonical(&ok, &value).unwrap();

        // An explicit null for a field that is omitted when absent.
        #[derive(Serialize, serde::Deserialize, PartialEq, Debug)]
        #[serde(deny_unknown_fields)]
        struct Opt {
            #[serde(default, skip_serializing_if = "Option::is_none")]
            o: Option<u32>,
        }
        from_canonical_slice::<Opt>(br#"{}"#).unwrap();
        from_canonical_slice::<Opt>(br#"{"o":1}"#).unwrap();
        assert!(from_canonical_slice::<Opt>(br#"{"o":null}"#).is_err());
    }

    /// [`from_typed_json_slice`] takes any key order and whitespace, and
    /// refuses the second encodings serde accepts.
    #[test]
    fn typed_json_refuses_second_encodings() {
        #[derive(Serialize, serde::Deserialize, PartialEq, Debug)]
        #[serde(deny_unknown_fields)]
        struct Inner {
            n: u32,
        }
        #[derive(Serialize, serde::Deserialize, PartialEq, Debug)]
        #[serde(deny_unknown_fields)]
        struct Outer {
            a: String,
            inner: Inner,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            o: Option<u32>,
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            v: Vec<u32>,
        }
        let ok = Outer {
            a: "x".into(),
            inner: Inner { n: 1 },
            o: None,
            v: Vec::new(),
        };
        let parsed: Outer =
            from_typed_json_slice(b"{ \"inner\": {\"n\": 1},\n  \"a\": \"x\" }\n").unwrap();
        assert_eq!(parsed, ok);
        for second in [
            &br#"["x",{"n":1}]"#[..],
            br#"{"a":"x","inner":[1]}"#,
            br#"{"a":"x","inner":{"n":1},"o":null}"#,
            br#"{"a":"x","inner":{"n":1},"v":[]}"#,
        ] {
            assert_eq!(serde_json::from_slice::<Outer>(second).unwrap(), ok);
            let e = from_typed_json_slice::<Outer>(second).unwrap_err();
            assert!(
                matches!(e, ProtocolError::NotTypedCanonical("Outer")),
                "{e}"
            );
        }
        // A field given twice is refused by the typed parse.
        assert!(matches!(
            from_typed_json_slice::<Outer>(br#"{"a":"x","a":"y","inner":{"n":1}}"#),
            Err(ProtocolError::Json(_))
        ));
    }
}
