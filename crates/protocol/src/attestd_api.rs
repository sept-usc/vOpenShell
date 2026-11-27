// SPDX-License-Identifier: Apache-2.0

//! attestd's Unix-socket API: one JSON object per line in each direction.
//!
//! Requests ([`AttestdRequest`]):
//! - `{"op":"append","kind":"ENDPOINT_KEY","body":{...},"token":"..."}` ->
//!   [`AppendResponse`] `{"ok":true,"seq":N,"head":"<hex>"}`
//! - `{"op":"evidence","nonce_b64":"..","endpoint_spki_sha256":"..","token":"..."}` ->
//!   [`EvidenceResponse`] `{"ok":true,"bundle":{...}}`; endpoint only.
//!   attestd collects the `live` record itself (see [`crate::live`]).
//! - `{"op":"ledger","token":"..."}` -> [`LedgerResponse`] (the events, no
//!   quote); endpoint and controller.
//! - `{"op":"live","token":"..."}` -> [`LiveResponse`] (the record READBACK
//!   embeds; refused while any container is unknown to the ledger, see
//!   [`crate::live::LiveState::ensure_classified`]); controller only.
//! - `{"op":"status"}` -> [`StatusResponse`]
//!
//! Any failure -> [`ErrorResponse`] `{"ok":false,"error":"..."}`.
//!
//! A writer identity is the `SO_PEERCRED` uid together with a per-service
//! token read from [`TOKEN_DIR`] (`endpoint.token`, `controller.token`):
//! the endpoint runs as its own unprivileged user and the controller as
//! root, so a token is only accepted from its service's uid. Appends are
//! further authorized by kind and ledger phase.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::bytes::{Base64Bytes, BootId, Digest32};
use crate::canonical::{ensure_typed_canonical, from_typed_json_slice};
use crate::common::{AccessMode, Platform};
use crate::error::{ProtocolError, Result};
use crate::evidence::EvidenceBundle;
use crate::ledger::{EventKind, LedgerEvent, Phase};
use crate::live::LiveState;

/// attestd socket path.
pub const ATTESTD_SOCKET: &str = "/run/vopenshell/attestd.sock";
/// Directory holding per-service writer tokens and the sockets (mode 0750,
/// group of the endpoint user, so the endpoint can reach its token; token
/// files 0600).
pub const TOKEN_DIR: &str = "/run/vopenshell";
/// Maximum length of one request or response line, in bytes. It bounds an
/// evidence reply, which carries the whole ledger
/// ([`crate::ledger::MAX_LEDGER_BYTES`] of bodies) plus the platform
/// evidence; see the worst-case test in [`crate::evidence`].
pub const MAX_LINE_BYTES: usize = 4 * 1024 * 1024;

/// A request line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum AttestdRequest {
    /// Append a ledger event.
    Append {
        /// Event kind.
        kind: EventKind,
        /// Event body (see [`crate::events`]).
        body: Value,
        /// The writer's token from [`TOKEN_DIR`].
        #[serde(default, skip_serializing_if = "Option::is_none")]
        token: Option<String>,
    },
    /// Produce an evidence bundle (endpoint only). attestd reads `live`
    /// itself and binds it into rd.
    Evidence {
        /// Verifier nonce.
        nonce_b64: Base64Bytes,
        /// SHA-256 of the endpoint TLS SPKI; must equal ENDPOINT_KEY.
        endpoint_spki_sha256: Digest32,
        /// The endpoint's token from [`TOKEN_DIR`].
        #[serde(default, skip_serializing_if = "Option::is_none")]
        token: Option<String>,
    },
    /// Return the ledger events (endpoint and controller).
    Ledger {
        /// The writer's token from [`TOKEN_DIR`].
        #[serde(default, skip_serializing_if = "Option::is_none")]
        token: Option<String>,
    },
    /// Read the `live` record now, with the same rules as evidence
    /// (controller only; READBACK embeds it).
    Live {
        /// The controller's token from [`TOKEN_DIR`].
        #[serde(default, skip_serializing_if = "Option::is_none")]
        token: Option<String>,
    },
    /// Report the ledger status. (A struct variant so that unknown fields
    /// are rejected.)
    Status {},
}

/// Reply to `append`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppendResponse {
    /// Always true.
    pub ok: bool,
    /// Sequence number of the appended event.
    pub seq: u64,
    /// New ledger head (PCR 8).
    pub head: Digest32,
}

/// Reply to `evidence`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceResponse {
    /// Always true.
    pub ok: bool,
    /// The bundle.
    pub bundle: EvidenceBundle,
}

/// Reply to `ledger`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerResponse {
    /// Always true.
    pub ok: bool,
    /// Every event, in order.
    pub events: Vec<LedgerEvent>,
}

/// Reply to `live`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveResponse {
    /// Always true.
    pub ok: bool,
    /// The record (default-deny masked, [`crate::live`]).
    pub live: LiveState,
}

/// Reply to `status`. The deployment fields come from attestd's
/// [`crate::tracker::LedgerTracker`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusResponse {
    /// Always true.
    pub ok: bool,
    /// Platform.
    pub platform: Platform,
    /// Boot ID.
    pub boot_id: BootId,
    /// Current ledger phase.
    pub phase: Phase,
    /// Number of events.
    pub ledger_len: u64,
    /// Ledger head.
    pub head: Digest32,
    /// Access mode from OWNER_KEY, once recorded.
    pub access: Option<AccessMode>,
    /// The ledger accepts ADMIT
    /// ([`crate::tracker::LedgerTracker::deploy_open`]).
    pub deploy_open: bool,
    /// The serving sandbox: the admitted one once CLOSED is recorded, none
    /// after a FAULT ([`crate::tracker::LedgerTracker::serving_sandbox`]).
    pub serving_sandbox: Option<String>,
}

/// Reply on any failure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorResponse {
    /// Always false.
    pub ok: bool,
    /// Reason; never contains secrets.
    pub error: String,
}

impl ErrorResponse {
    /// Builds an error reply.
    pub fn new(error: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: error.into(),
        }
    }
}

/// Decodes a request line. The request must re-encode to the same JSON
/// value ([`crate::canonical::from_typed_json_slice`]): serde also reads an
/// internally tagged request as an array that starts with its `op`, and a
/// struct as an array of its fields, and takes an explicit `null` for an
/// omitted token; such second encodings are refused.
pub fn decode_request(line: &[u8]) -> Result<AttestdRequest> {
    if line.len() > MAX_LINE_BYTES {
        return Err(ProtocolError::SizeLimit {
            what: "attestd request",
            actual: line.len(),
            limit: MAX_LINE_BYTES,
        });
    }
    from_typed_json_slice(line)
}

/// Decodes a reply line into `T`, mapping `{"ok":false}` to
/// [`ProtocolError::Remote`]. Like a request, the reply must re-encode to
/// the same JSON value ([`ensure_typed_canonical`]), so an evidence bundle,
/// a ledger event or a `live` record nested in it as an array of its fields
/// is refused.
pub fn decode_response<T: DeserializeOwned + Serialize>(line: &[u8]) -> Result<T> {
    if line.len() > MAX_LINE_BYTES {
        return Err(ProtocolError::SizeLimit {
            what: "attestd reply",
            actual: line.len(),
            limit: MAX_LINE_BYTES,
        });
    }
    let v: Value = serde_json::from_slice(line)?;
    match v.get("ok") {
        Some(Value::Bool(true)) => {
            let typed: T = serde_json::from_slice(line)?;
            ensure_typed_canonical(&typed, &v)?;
            Ok(typed)
        }
        Some(Value::Bool(false)) => {
            let e: ErrorResponse = serde_json::from_slice(line)?;
            ensure_typed_canonical(&e, &v)?;
            Err(ProtocolError::Remote(e.error))
        }
        _ => Err(ProtocolError::Invalid {
            what: "attestd reply",
            reason: "missing boolean ok".into(),
        }),
    }
}

/// Encodes a message as one line (compact JSON plus `\n`).
pub fn encode_line<T: Serialize>(msg: &T) -> Result<Vec<u8>> {
    let mut v = serde_json::to_vec(msg)?;
    v.push(b'\n');
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::live::LiveUnits;
    use serde_json::json;

    #[test]
    fn request_wire_format() {
        let r: AttestdRequest = serde_json::from_str(r#"{"op":"status"}"#).unwrap();
        assert_eq!(r, AttestdRequest::Status {});
        assert_eq!(serde_json::to_string(&r).unwrap(), r#"{"op":"status"}"#);
        let r: AttestdRequest = serde_json::from_str(
            r#"{"op":"append","kind":"ENDPOINT_KEY","body":{"spki_sha256":"00"},"token":"t"}"#,
        )
        .unwrap();
        assert!(matches!(
            r,
            AttestdRequest::Append {
                kind: EventKind::EndpointKey,
                ..
            }
        ));
        let r = AttestdRequest::Evidence {
            nonce_b64: Base64Bytes(vec![1; 32]),
            endpoint_spki_sha256: Digest32::ZERO,
            token: Some("t".into()),
        };
        let line = encode_line(&r).unwrap();
        assert_eq!(line.last(), Some(&b'\n'));
        let s = std::str::from_utf8(&line).unwrap();
        assert!(s.starts_with(r#"{"op":"evidence","#));
        let back: AttestdRequest = serde_json::from_str(s.trim_end()).unwrap();
        assert_eq!(back, r);
        // A peer can no longer supply `live`.
        assert!(
            serde_json::from_str::<AttestdRequest>(
                r#"{"op":"evidence","nonce_b64":"AQ==","endpoint_spki_sha256":"00","live":{}}"#
            )
            .is_err()
        );
        let r: AttestdRequest = serde_json::from_str(r#"{"op":"ledger","token":"t"}"#).unwrap();
        assert_eq!(
            r,
            AttestdRequest::Ledger {
                token: Some("t".into())
            }
        );
        let r: AttestdRequest = serde_json::from_str(r#"{"op":"live"}"#).unwrap();
        assert_eq!(r, AttestdRequest::Live { token: None });
        let live = LiveResponse {
            ok: true,
            live: LiveState {
                containers: vec![],
                units: LiveUnits {
                    dockerd: "a".into(),
                    openshell_gateway: "b".into(),
                    vopenshell_guest: "c".into(),
                },
            },
        };
        let back: LiveResponse =
            decode_response(serde_json::to_string(&live).unwrap().as_bytes()).unwrap();
        assert_eq!(back, live);
        // Unknown ops and fields are rejected.
        assert!(serde_json::from_str::<AttestdRequest>(r#"{"op":"reset"}"#).is_err());
        assert!(serde_json::from_str::<AttestdRequest>(r#"{"op":"status","x":1}"#).is_err());
    }

    #[test]
    fn status_wire_format() {
        let st = StatusResponse {
            ok: true,
            platform: Platform::Mock,
            boot_id: BootId([1; 16]),
            phase: Phase::Closed,
            ledger_len: 8,
            head: Digest32::ZERO,
            access: Some(AccessMode::Restricted),
            deploy_open: false,
            serving_sandbox: Some("demo".into()),
        };
        let line = encode_line(&st).unwrap();
        let back: StatusResponse = decode_response(&line[..line.len() - 1]).unwrap();
        assert_eq!(back, st);
        let mut v = serde_json::to_value(&st).unwrap();
        assert_eq!(v["phase"], "closed");
        v["scenario"] = json!("s1");
        assert!(serde_json::from_value::<StatusResponse>(v).is_err());
        let mut v = serde_json::to_value(&st).unwrap();
        v["rounds_sealed"] = json!(1);
        assert!(serde_json::from_value::<StatusResponse>(v).is_err());
    }

    #[test]
    fn response_decoding() {
        let ok = json!({"ok": true, "seq": 3, "head": "00".repeat(32)}).to_string();
        let r: AppendResponse = decode_response(ok.as_bytes()).unwrap();
        assert_eq!(r.seq, 3);
        let err = serde_json::to_string(&ErrorResponse::new("phase violation")).unwrap();
        match decode_response::<AppendResponse>(err.as_bytes()) {
            Err(ProtocolError::Remote(e)) => assert_eq!(e, "phase violation"),
            other => panic!("unexpected {other:?}"),
        }
        assert!(decode_response::<AppendResponse>(br#"{"seq":1}"#).is_err());
    }

    /// serde reads a request or a nested reply struct as an array of its
    /// fields, and an explicit `null` token as none; the line decoders
    /// refuse these second encodings and take the encoded forms.
    #[test]
    fn lines_refuse_second_encodings() {
        let refused = |e: ProtocolError, ty: &str| {
            assert!(
                matches!(&e, ProtocolError::NotTypedCanonical(t) if *t == ty),
                "{e}"
            );
        };
        // Requests.
        let append =
            r#"{"op":"append","kind":"ENDPOINT_KEY","body":{"spki_sha256":"00"},"token":"t"}"#;
        let r = decode_request(append.as_bytes()).unwrap();
        assert!(matches!(
            r,
            AttestdRequest::Append {
                kind: EventKind::EndpointKey,
                ..
            }
        ));
        for ok in [
            r#"{"op":"status"}"#,
            r#"{"op":"live"}"#,
            r#"{"token":"t","op":"ledger"}"#,
        ] {
            decode_request(ok.as_bytes()).unwrap();
        }
        for (second, object) in [
            (
                r#"["append","ENDPOINT_KEY",{"spki_sha256":"00"},"t"]"#,
                append,
            ),
            (r#"["ledger","t"]"#, r#"{"op":"ledger","token":"t"}"#),
            (r#"{"op":"ledger","token":null}"#, r#"{"op":"ledger"}"#),
        ] {
            // serde alone reads it as the encoded request.
            assert_eq!(
                serde_json::from_str::<AttestdRequest>(second).unwrap(),
                serde_json::from_str::<AttestdRequest>(object).unwrap()
            );
            refused(
                decode_request(second.as_bytes()).unwrap_err(),
                "AttestdRequest",
            );
        }
        // Replies: a `live` record, or its units, as an array of fields.
        let live = LiveResponse {
            ok: true,
            live: LiveState {
                containers: vec![],
                units: LiveUnits {
                    dockerd: "a".into(),
                    openshell_gateway: "b".into(),
                    vopenshell_guest: "c".into(),
                },
            },
        };
        for second in [
            r#"{"ok":true,"live":[[],{"dockerd":"a","openshell_gateway":"b","vopenshell_guest":"c"}]}"#,
            r#"{"ok":true,"live":{"containers":[],"units":["a","b","c"]}}"#,
        ] {
            assert_eq!(serde_json::from_str::<LiveResponse>(second).unwrap(), live);
            refused(
                decode_response::<LiveResponse>(second.as_bytes()).unwrap_err(),
                "LiveResponse",
            );
        }
        let encoded = encode_line(&live).unwrap();
        assert_eq!(decode_response::<LiveResponse>(&encoded).unwrap(), live);
    }
}
