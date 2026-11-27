// SPDX-License-Identifier: Apache-2.0

//! Authentication of agent calls in the `restricted` access mode (`public`
//! calls carry no signature).
//!
//! # Scheme v2
//!
//! The caller signs what it declares about the body instead of the body,
//! so the endpoint verifies the signature before it reads a byte of the
//! body, and it signs the kind of request, so a signed call cannot be used
//! as a WebSocket upgrade or the reverse. Headers: `x-vos-ts` (unix
//! seconds, decimal; [`parse_call_ts`]), `x-vos-sig` (standard base64 of a
//! 64-byte Ed25519 signature), optionally `x-vos-key` (the base64 32-byte
//! key that signed; absent means the owner key), `x-vos-body-len` (decimal,
//! no sign, no leading zeros; [`parse_body_len`]), `x-vos-body-sha256` (64
//! lowercase hex; [`parse_body_sha256`]) and `x-vos-nonce` (16 random bytes
//! as 32 lowercase hex; [`parse_nonce`]). The signed message
//! ([`call_v2_signing_message`]) is
//!
//! ```text
//! "vopenshell.call.v2\0" || kind || "\0" || method || "\0" || path || "\0"
//!   || body_len (decimal ASCII) || "\0" || body_sha256[32] || "\0" || nonce[16]
//!   || "\0" || ts (decimal ASCII) || "\0" || endpoint_spki_sha256[32]
//! ```
//!
//! with `kind` `request` or `websocket` ([`CallKind`]). The endpoint
//! derives `kind` from how it classifies the request, never from a header.
//! A WebSocket upgrade is a `GET` with an empty body: `body_len` 0 and
//! `body_sha256 = SHA-256("")`. `method` is the uppercase HTTP method;
//! `path` is the request target in origin form exactly as sent (path plus
//! optional `?query`). The path includes `/agent/<sandbox>[--<service>]/`,
//! so a signature binds one sandbox route and cannot be replayed against
//! another. The endpoint accepts `|now - ts| <= 300` seconds and verifies
//! (`verify_strict`) with exactly the selected key, which must be an
//! effective caller key of the closed deployment, the owner key only if the
//! deployment lists it ([`crate::tracker::LedgerTracker::call_key_allowed`]).
//! The nonce makes two identical calls in the same second distinct
//! signatures; the endpoint keys its replay cache by key and signature and
//! gives every key the same quota, the owner's included: the owner has no
//! reserved capacity.

use crate::bytes::{Digest32, decode_hex_exact};
use crate::encoding::{domain, sha256};
use crate::error::{ProtocolError, Result};

/// Allowed clock skew for `x-vos-ts`, in seconds.
pub const CALL_MAX_SKEW_SECS: u64 = 300;

/// Checks `|now - ts| <= CALL_MAX_SKEW_SECS`.
pub fn check_call_skew(ts: u64, now: u64) -> Result<()> {
    if ts.abs_diff(now) > CALL_MAX_SKEW_SECS {
        return Err(ProtocolError::Invalid {
            what: "x-vos-ts",
            reason: format!("timestamp {ts} is more than {CALL_MAX_SKEW_SECS}s from {now}"),
        });
    }
    Ok(())
}

/// Parses an `x-vos-ts` header value (decimal, no sign, no leading zeros).
pub fn parse_call_ts(value: &str) -> Result<u64> {
    parse_decimal("x-vos-ts", "expected decimal unix seconds", value)
}

/// Parses a decimal `u64` with no sign and no leading zeros.
fn parse_decimal(what: &'static str, expected: &str, value: &str) -> Result<u64> {
    let bad = || ProtocolError::Invalid {
        what,
        reason: expected.to_string(),
    };
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    if value.len() > 1 && value.starts_with('0') {
        return Err(bad());
    }
    value.parse().map_err(|_| bad())
}

/// `method` is uppercase ASCII letters; `path` is origin form without NUL.
fn check_method_and_path(method: &str, path: &str) -> Result<()> {
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(ProtocolError::Invalid {
            what: "call method",
            reason: "must be an uppercase HTTP method".to_string(),
        });
    }
    if !path.starts_with('/') || path.contains('\0') {
        return Err(ProtocolError::Invalid {
            what: "call path",
            reason: "must be origin-form and contain no NUL".to_string(),
        });
    }
    Ok(())
}

/// What a v2 call signature authorizes. The endpoint takes it from its
/// own classification of the request, never from a header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CallKind {
    /// An ordinary HTTP request: one request, one response.
    Request,
    /// A WebSocket upgrade: a session authorized once, at its start.
    Websocket,
}

impl CallKind {
    /// The word in the signed message: `request` or `websocket`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Websocket => "websocket",
        }
    }
}

/// Length of the `x-vos-nonce` value in bytes (32 hex characters on the
/// wire).
pub const CALL_NONCE_LEN: usize = 16;

/// The fields of a v2 call signature other than the endpoint's SPKI hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallV2<'a> {
    /// What the signature authorizes.
    pub kind: CallKind,
    /// The uppercase HTTP method; `GET` for [`CallKind::Websocket`].
    pub method: &'a str,
    /// The request target in origin form exactly as sent (path plus
    /// optional `?query`), including `/agent/<sandbox>[--<service>]/`.
    pub path: &'a str,
    /// The declared body length (`x-vos-body-len`); 0 for
    /// [`CallKind::Websocket`].
    pub body_len: u64,
    /// The declared body SHA-256 (`x-vos-body-sha256`); `SHA-256("")` for
    /// [`CallKind::Websocket`].
    pub body_sha256: Digest32,
    /// The caller's random nonce (`x-vos-nonce`).
    pub nonce: [u8; CALL_NONCE_LEN],
    /// Unix seconds (`x-vos-ts`).
    pub ts: u64,
}

impl CallV2<'_> {
    /// The signed message (see [`call_v2_signing_message`]).
    pub fn signing_message(&self, endpoint_spki_sha256: &Digest32) -> Result<Vec<u8>> {
        call_v2_signing_message(self, endpoint_spki_sha256)
    }
}

/// Builds the message the owner or a caller signs for an agent call or
/// WebSocket upgrade under scheme v2 (module docs). Refuses a method that
/// is not uppercase ASCII letters, a path that is not origin form or holds
/// a NUL, and a WebSocket upgrade that is not a `GET` with an empty body.
pub fn call_v2_signing_message(
    call: &CallV2<'_>,
    endpoint_spki_sha256: &Digest32,
) -> Result<Vec<u8>> {
    check_method_and_path(call.method, call.path)?;
    if call.kind == CallKind::Websocket
        && (call.method != "GET" || call.body_len != 0 || call.body_sha256 != sha256(b""))
    {
        return Err(ProtocolError::Invalid {
            what: "call kind",
            reason: "a WebSocket upgrade is a GET with an empty body".to_string(),
        });
    }
    let kind = call.kind.as_str();
    let len_text = call.body_len.to_string();
    let ts_text = call.ts.to_string();
    let mut msg = Vec::with_capacity(
        domain::CALL_V2.len() + kind.len() + call.method.len() + call.path.len() + 150,
    );
    msg.extend_from_slice(domain::CALL_V2);
    msg.extend_from_slice(kind.as_bytes());
    msg.push(0);
    msg.extend_from_slice(call.method.as_bytes());
    msg.push(0);
    msg.extend_from_slice(call.path.as_bytes());
    msg.push(0);
    msg.extend_from_slice(len_text.as_bytes());
    msg.push(0);
    msg.extend_from_slice(&call.body_sha256.0);
    msg.push(0);
    msg.extend_from_slice(&call.nonce);
    msg.push(0);
    msg.extend_from_slice(ts_text.as_bytes());
    msg.push(0);
    msg.extend_from_slice(&endpoint_spki_sha256.0);
    Ok(msg)
}

/// The TLS exporter label of the connection proof (design D.5.1): an
/// application label of this protocol, used with an empty context and a
/// 32-byte output (the shape of RFC 9266's `tls-exporter`, not its
/// binding type, whose label is `EXPORTER-Channel-Binding`).
pub const CONN_BIND_EXPORTER_LABEL: &[u8] = b"EXPORTER-vopenshell-conn-bind";
/// Length of the exporter value the connection proof signs.
pub const CONN_BIND_EXPORTER_LEN: usize = 32;

/// The message a caller key signs as its connection proof (design D.5.1,
/// header `x-vos-conn-sig`): the domain, the endpoint SPKI hash and the
/// exporter value ([`CONN_BIND_EXPORTER_LABEL`]) of the TLS 1.3 connection
/// the proof is sent on. The exporter value is unique to one handshake, so
/// the proof is worth nothing on any other connection.
pub fn conn_bind_signing_message(
    endpoint_spki_sha256: &Digest32,
    exporter: &[u8; CONN_BIND_EXPORTER_LEN],
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(domain::CONN_BIND.len() + 32 + CONN_BIND_EXPORTER_LEN);
    msg.extend_from_slice(domain::CONN_BIND);
    msg.extend_from_slice(&endpoint_spki_sha256.0);
    msg.extend_from_slice(exporter);
    msg
}

/// Parses an `x-vos-body-len` value: decimal, no sign, no leading zeros,
/// at most `u64::MAX`.
pub fn parse_body_len(value: &str) -> Result<u64> {
    parse_decimal("x-vos-body-len", "expected the decimal body length", value)
}

/// Parses an `x-vos-body-sha256` value: exactly 64 lowercase hex characters.
pub fn parse_body_sha256(value: &str) -> Result<Digest32> {
    decode_hex_exact::<32>("x-vos-body-sha256", value).map(Digest32)
}

/// Parses an `x-vos-nonce` value: exactly 32 lowercase hex characters.
pub fn parse_nonce(value: &str) -> Result<[u8; CALL_NONCE_LEN]> {
    decode_hex_exact::<CALL_NONCE_LEN>("x-vos-nonce", value)
}

/// Formats an `x-vos-body-sha256` value.
pub fn format_body_sha256(digest: &Digest32) -> String {
    digest.to_hex()
}

/// Formats an `x-vos-nonce` value.
pub fn format_nonce(nonce: &[u8; CALL_NONCE_LEN]) -> String {
    hex::encode(nonce)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conn_bind_message_layout() {
        let spki = Digest32([0x11; 32]);
        let exporter = [0x22; CONN_BIND_EXPORTER_LEN];
        let msg = conn_bind_signing_message(&spki, &exporter);
        let mut want = b"vopenshell.conn-bind.v1\0".to_vec();
        want.extend_from_slice(&[0x11; 32]);
        want.extend_from_slice(&[0x22; 32]);
        assert_eq!(msg, want);
        // Not a call message under any kind: the domains differ.
        assert!(!msg.starts_with(domain::CALL_V2));
        assert_eq!(CONN_BIND_EXPORTER_LABEL, b"EXPORTER-vopenshell-conn-bind");
    }

    fn v2_request() -> CallV2<'static> {
        CallV2 {
            kind: CallKind::Request,
            method: "POST",
            path: "/agent/demo--api/run?x=1",
            body_len: 7,
            body_sha256: sha256(br#"{"q":1}"#),
            nonce: std::array::from_fn(|i| i as u8),
            ts: 1_760_000_000,
        }
    }

    #[test]
    fn v2_message_layout() {
        let spki = Digest32([0x5a; 32]);
        let call = v2_request();
        let msg = call.signing_message(&spki).unwrap();
        assert_eq!(msg, call_v2_signing_message(&call, &spki).unwrap());
        let mut manual = Vec::new();
        manual.extend_from_slice(
            b"vopenshell.call.v2\0request\0POST\0/agent/demo--api/run?x=1\x007\0",
        );
        manual.extend_from_slice(&sha256(br#"{"q":1}"#).0);
        manual.push(0);
        manual.extend_from_slice(&(0u8..16).collect::<Vec<u8>>());
        manual.extend_from_slice(b"\x001760000000\0");
        manual.extend_from_slice(&[0x5a; 32]);
        assert_eq!(msg, manual);
        // Each field changes the message.
        let ws = CallV2 {
            kind: CallKind::Websocket,
            method: "GET",
            body_len: 0,
            body_sha256: sha256(b""),
            ..v2_request()
        };
        let as_request = CallV2 {
            kind: CallKind::Request,
            ..ws.clone()
        };
        assert_ne!(
            ws.signing_message(&spki).unwrap(),
            as_request.signing_message(&spki).unwrap()
        );
        let mut other_nonce = v2_request();
        other_nonce.nonce[0] = 1;
        assert_ne!(other_nonce.signing_message(&spki).unwrap(), msg);
        assert!(msg.starts_with(domain::CALL_V2));
        assert_eq!(CallKind::Request.as_str(), "request");
        assert_eq!(CallKind::Websocket.as_str(), "websocket");
    }

    #[test]
    fn v2_rejects_bad_inputs() {
        let spki = Digest32::ZERO;
        let bad = |call: CallV2<'_>| {
            call_v2_signing_message(&call, &spki)
                .unwrap_err()
                .to_string()
        };
        assert!(
            bad(CallV2 {
                method: "post",
                ..v2_request()
            })
            .contains("uppercase")
        );
        assert!(
            bad(CallV2 {
                method: "",
                ..v2_request()
            })
            .contains("uppercase")
        );
        assert!(
            bad(CallV2 {
                path: "agent/x",
                ..v2_request()
            })
            .contains("origin-form")
        );
        assert!(
            bad(CallV2 {
                path: "/a\0",
                ..v2_request()
            })
            .contains("origin-form")
        );
        let ws = CallV2 {
            kind: CallKind::Websocket,
            method: "GET",
            body_len: 0,
            body_sha256: sha256(b""),
            ..v2_request()
        };
        call_v2_signing_message(&ws, &spki).unwrap();
        for wrong in [
            CallV2 {
                method: "POST",
                ..ws.clone()
            },
            CallV2 {
                body_len: 1,
                ..ws.clone()
            },
            CallV2 {
                body_sha256: Digest32::ZERO,
                ..ws.clone()
            },
        ] {
            assert!(bad(wrong).contains("a WebSocket upgrade is a GET with an empty body"));
        }
    }

    #[test]
    fn v2_header_values() {
        assert_eq!(parse_body_len("0").unwrap(), 0);
        assert_eq!(parse_body_len("4194304").unwrap(), 4_194_304);
        assert_eq!(parse_body_len("18446744073709551615").unwrap(), u64::MAX);
        for bad in [
            "",
            "01",
            "+1",
            "-1",
            " 1",
            "1 ",
            "1.0",
            "0x10",
            "18446744073709551616",
            "١",
        ] {
            let e = parse_body_len(bad).unwrap_err().to_string();
            assert!(e.contains("x-vos-body-len"), "{bad}: {e}");
        }
        let d = sha256(b"abc");
        assert_eq!(parse_body_sha256(&format_body_sha256(&d)).unwrap(), d);
        for bad in [
            d.to_hex().to_uppercase(),
            d.to_hex()[1..].to_string(),
            format!("{}0", d.to_hex()),
            format!("sha256:{}", d.to_hex()),
            String::new(),
            format!("{}g", &d.to_hex()[1..]),
        ] {
            let e = parse_body_sha256(&bad).unwrap_err().to_string();
            assert!(e.contains("x-vos-body-sha256"), "{bad}: {e}");
        }
        let nonce: [u8; 16] = std::array::from_fn(|i| 0xf0 + i as u8);
        let text = format_nonce(&nonce);
        assert_eq!(text, "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
        assert_eq!(parse_nonce(&text).unwrap(), nonce);
        for bad in [
            text.to_uppercase(),
            text[2..].to_string(),
            format!("{text}00"),
            String::new(),
            "z".repeat(32),
        ] {
            let e = parse_nonce(&bad).unwrap_err().to_string();
            assert!(e.contains("x-vos-nonce"), "{bad}: {e}");
        }
    }

    #[test]
    fn skew_and_ts_parse() {
        assert!(check_call_skew(1000, 1300).is_ok());
        assert!(check_call_skew(1300, 1000).is_ok());
        assert!(check_call_skew(1000, 1301).is_err());
        assert!(check_call_skew(1301, 1000).is_err());
        assert_eq!(parse_call_ts("1760000000").unwrap(), 1_760_000_000);
        assert_eq!(parse_call_ts("0").unwrap(), 0);
        assert!(parse_call_ts("+1").is_err());
        assert!(parse_call_ts("01").is_err());
        assert!(parse_call_ts("").is_err());
        assert!(parse_call_ts("99999999999999999999999").is_err());
    }
}
