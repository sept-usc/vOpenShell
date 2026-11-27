// SPDX-License-Identifier: Apache-2.0

//! Fetching evidence.

use std::time::Duration;

use bytes::Bytes;
use rand::TryRng as _;
use vopenshell_protocol::endpoint_api::{ApiError, EVIDENCE_BUSY, EvidenceRequest, PATH_EVIDENCE};
use vopenshell_protocol::{Base64Bytes, EvidenceBundle};

use crate::conn::{AttestedConnection, BufferedResponse, full_body};

/// Maximum evidence response size.
pub const MAX_EVIDENCE_BYTES: usize = 8 * 1024 * 1024;

/// How long the endpoint may take to produce evidence (attestd quotes the
/// vTPM and asks the AMD SP for a report), retries after a busy answer
/// included.
pub const EVIDENCE_TIMEOUT: Duration = Duration::from_secs(90);

/// How many times [`fetch_evidence`] sends its request in all while the
/// endpoint answers HTTP 503 [`EVIDENCE_BUSY`]: its evidence slots, or
/// this client IP's turns for them, stayed taken for the endpoint's whole
/// wait (10 seconds on the current guest).
pub const EVIDENCE_BUSY_ATTEMPTS: u32 = 5;

/// The pause before the first retry after a busy answer is at least this
/// and at most twice this; each later pause's bounds double, up to
/// [`EVIDENCE_BUSY_MAX_PAUSE`].
const EVIDENCE_BUSY_FIRST_PAUSE: Duration = Duration::from_millis(200);

/// The longest pause between two attempts after a busy answer.
const EVIDENCE_BUSY_MAX_PAUSE: Duration = Duration::from_secs(2);

/// Fills `buf` from the operating system's random number generator.
pub fn os_random(buf: &mut [u8]) -> anyhow::Result<()> {
    rand::rngs::SysRng
        .try_fill_bytes(buf)
        .map_err(|e| anyhow::anyhow!("OS random number generator failed: {e}"))
}

/// A fresh random 32-byte nonce from the OS RNG.
pub fn fresh_nonce() -> anyhow::Result<[u8; 32]> {
    let mut n = [0u8; 32];
    os_random(&mut n)?;
    Ok(n)
}

/// `POST /v1/evidence` with `nonce`; parses the bundle (unknown fields
/// rejected) and checks its shape. Does not appraise; the caller's own
/// copy of `nonce` is what appraisal uses, never the bundle's echo.
///
/// With `include_ccel` the request asks a gcp-tdx endpoint for the TD's CC
/// event log (`tdx.ccel_b64`). Set it exactly when the appraisal's release
/// manifest is gcp-tdx with RTMR references
/// ([`crate::tdx::has_rtmr_references`]): the endpoint of an earlier
/// release answers 400 to the field, and without it the request is the
/// one earlier clients sent, byte for byte.
///
/// An HTTP 503 whose error is [`EVIDENCE_BUSY`] produced no evidence, so
/// the same request is sent again on the same connection after a random
/// pause (200 ms to 2 s, growing), up to [`EVIDENCE_BUSY_ATTEMPTS`]
/// requests in all, all within [`EVIDENCE_TIMEOUT`]. Any other answer
/// that is not 200, and a failed connection, end the fetch at once.
pub async fn fetch_evidence(
    conn: &mut AttestedConnection,
    nonce: &[u8],
    include_ccel: bool,
) -> anyhow::Result<EvidenceBundle> {
    vopenshell_protocol::binding::check_nonce(nonce)?;
    let body = Bytes::from(evidence_request_body(nonce, include_ccel)?);
    let deadline = tokio::time::Instant::now() + EVIDENCE_TIMEOUT;
    let mut attempt = 1;
    loop {
        let req = http::Request::builder()
            .method(http::Method::POST)
            .uri(PATH_EVIDENCE)
            .header(http::header::CONTENT_TYPE, "application/json")
            .header(http::header::ACCEPT, "application/json")
            .body(full_body(body.clone()))?;
        let resp = tokio::time::timeout_at(deadline, conn.send(req, MAX_EVIDENCE_BYTES))
            .await
            .map_err(|_| anyhow::anyhow!("evidence request timed out"))??;
        if resp.status == http::StatusCode::OK {
            return parse_bundle(&resp.body);
        }
        let busy = is_evidence_busy(&resp);
        if busy && attempt < EVIDENCE_BUSY_ATTEMPTS {
            let pause = busy_pause(attempt - 1);
            if tokio::time::Instant::now() + pause < deadline {
                tracing::debug!(attempt, ?pause, "evidence is busy; retrying");
                tokio::time::sleep(pause).await;
                attempt += 1;
                continue;
            }
        }
        let tries = if busy && attempt > 1 {
            format!(" ({attempt} attempts)")
        } else {
            String::new()
        };
        anyhow::bail!("evidence request refused: {}{tries}", resp.error_reason());
    }
}

/// The JSON body of `POST /v1/evidence`: `{"nonce_b64": ...}`, with
/// `"include_ccel": true` only when asked.
fn evidence_request_body(nonce: &[u8], include_ccel: bool) -> anyhow::Result<Vec<u8>> {
    Ok(serde_json::to_vec(&EvidenceRequest {
        nonce_b64: Base64Bytes::new(nonce.to_vec()),
        include_ccel,
    })?)
}

/// Whether `resp` is the endpoint's HTTP 503 [`EVIDENCE_BUSY`], the one
/// refusal [`fetch_evidence`] retries.
fn is_evidence_busy(resp: &BufferedResponse) -> bool {
    resp.status == http::StatusCode::SERVICE_UNAVAILABLE
        && serde_json::from_slice::<ApiError>(&resp.body).is_ok_and(|e| e.error == EVIDENCE_BUSY)
}

/// The pause before retry `retry` (0 for the first) after a busy answer:
/// between `low` and `min(2 * low, EVIDENCE_BUSY_MAX_PAUSE)`, where `low`
/// is [`EVIDENCE_BUSY_FIRST_PAUSE`] doubled `retry` times, at most
/// [`EVIDENCE_BUSY_MAX_PAUSE`]. The random part spreads the retries of
/// clients that were refused together; if the OS random number generator
/// fails, the pause is `low`.
fn busy_pause(retry: u32) -> Duration {
    let low = EVIDENCE_BUSY_FIRST_PAUSE
        .saturating_mul(1 << retry.min(16))
        .min(EVIDENCE_BUSY_MAX_PAUSE);
    let high = low.saturating_mul(2).min(EVIDENCE_BUSY_MAX_PAUSE);
    let span = u64::try_from((high - low).as_millis()).unwrap_or(0);
    let mut r = [0u8; 8];
    let extra = match os_random(&mut r) {
        Ok(()) if span > 0 => u64::from_le_bytes(r) % (span + 1),
        _ => 0,
    };
    low + Duration::from_millis(extra)
}

/// Parses and shape-checks an evidence bundle (JSON, unknown fields
/// rejected). The bundle must re-encode to the same JSON value
/// ([`vopenshell_protocol::canonical::from_typed_json_slice`]): a struct
/// sent as an array of its fields, or another second encoding, is refused.
pub fn parse_bundle(bytes: &[u8]) -> anyhow::Result<EvidenceBundle> {
    let bundle: EvidenceBundle = vopenshell_protocol::canonical::from_typed_json_slice(bytes)
        .map_err(|e| anyhow::anyhow!("malformed evidence bundle: {e}"))?;
    bundle.check_shape()?;
    Ok(bundle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    #[test]
    fn nonces_are_fresh() {
        let a = fresh_nonce().unwrap();
        let b = fresh_nonce().unwrap();
        assert_ne!(a, b);
        assert!(vopenshell_protocol::binding::check_nonce(&a).is_ok());
    }

    /// Only the endpoint's 503 with exactly the busy reason is retried: not
    /// another status with that reason, another 503, a body that is not an
    /// `ApiError`, or one with more fields.
    #[test]
    fn only_the_busy_answer_is_retried() {
        let resp = |status: u16, body: &str| BufferedResponse {
            status: http::StatusCode::from_u16(status).unwrap(),
            headers: http::HeaderMap::new(),
            body: Bytes::from(body.to_string()),
        };
        let busy = json!({ "error": EVIDENCE_BUSY }).to_string();
        assert!(is_evidence_busy(&resp(503, &busy)));
        for (status, body) in [
            (500, busy.clone()),
            (429, busy.clone()),
            (503, json!({ "error": "shutting down" }).to_string()),
            (503, json!({ "error": "evidence unavailable" }).to_string()),
            (
                503,
                json!({ "error": "too many evidence responses in flight; retry later" })
                    .to_string(),
            ),
            (
                503,
                json!({ "error": EVIDENCE_BUSY, "retry": true }).to_string(),
            ),
            (503, EVIDENCE_BUSY.to_string()),
            (503, String::new()),
        ] {
            assert!(!is_evidence_busy(&resp(status, &body)), "{status} {body}");
        }
    }

    /// Each pause lies in its bounds (200 to 400, 400 to 800, 800 to 1600,
    /// 1600 to 2000 ms, then 2 s), so the four pauses between five
    /// attempts take at most 4.8 s of the evidence timeout.
    #[test]
    fn busy_pauses_grow_within_bounds() {
        let ms = Duration::from_millis;
        let bounds = [
            (ms(200), ms(400)),
            (ms(400), ms(800)),
            (ms(800), ms(1600)),
            (ms(1600), ms(2000)),
            (ms(2000), ms(2000)),
            (ms(2000), ms(2000)),
        ];
        for _ in 0..200 {
            for (retry, &(low, high)) in bounds.iter().enumerate() {
                let p = busy_pause(retry as u32);
                assert!(low <= p && p <= high, "retry {retry}: {p:?}");
            }
            assert_eq!(busy_pause(u32::MAX), EVIDENCE_BUSY_MAX_PAUSE);
        }
        let most: Duration = bounds[..EVIDENCE_BUSY_ATTEMPTS as usize - 1]
            .iter()
            .map(|b| b.1)
            .sum();
        assert_eq!(most, ms(4800));
        assert!(most < EVIDENCE_TIMEOUT);
        // The pauses are random: 200 draws of the first are not all equal.
        let first: std::collections::BTreeSet<Duration> = (0..200).map(|_| busy_pause(0)).collect();
        assert!(first.len() > 1);
    }

    /// Without `include_ccel` the request is the one earlier clients sent
    /// (an endpoint of an earlier release refuses the field); with it, the
    /// field is `true`.
    #[test]
    fn the_cc_event_log_is_asked_for_only_when_wanted() {
        let nonce = [7u8; 32];
        let b64 = vopenshell_protocol::bytes::b64_encode(&nonce);
        assert_eq!(
            String::from_utf8(evidence_request_body(&nonce, false).unwrap()).unwrap(),
            format!(r#"{{"nonce_b64":"{b64}"}}"#)
        );
        assert_eq!(
            String::from_utf8(evidence_request_body(&nonce, true).unwrap()).unwrap(),
            format!(r#"{{"nonce_b64":"{b64}","include_ccel":true}}"#)
        );
    }

    #[test]
    fn parse_bundle_rejects_garbage() {
        assert!(parse_bundle(b"{}").is_err());
        assert!(parse_bundle(b"not json").is_err());
    }

    /// serde accepts a struct as an array of its fields and an explicit
    /// `null` for an omitted section; `parse_bundle` refuses both, at the
    /// top level and nested, and still reads the bundle in any key order
    /// and layout.
    #[test]
    fn parse_bundle_refuses_second_encodings() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../verifier/tests/fixtures/mock/mock-restricted-predeploy.json"
        ))
        .unwrap();
        let b = fixture["bundle"].clone();
        let bundle = parse_bundle(&serde_json::to_vec(&b).unwrap()).unwrap();
        assert_eq!(
            parse_bundle(serde_json::to_string_pretty(&b).unwrap().as_bytes()).unwrap(),
            bundle
        );

        // The whole bundle, and its mock section, as arrays of their fields
        // in declaration order.
        let m = &b["mock"];
        let mock_array = json!([
            m["signer_pubkey_b64"],
            m["report_b64"],
            m["pcrs"],
            m["qd"],
            m["signature_b64"]
        ]);
        let bundle_array = json!([
            b["version"],
            b["platform"],
            b["nonce_b64"],
            b["boot_id"],
            b["endpoint_spki_sha256"],
            b["live"],
            b["ledger"],
            b["rd"],
            null, // tpm
            null, // snp
            null, // tdx
            m
        ]);
        let mut nested = b.clone();
        nested["mock"] = mock_array;
        let mut explicit_null = b.clone();
        explicit_null["tpm"] = Value::Null;
        for second in [bundle_array, nested, explicit_null] {
            // serde alone reads each as the same bundle.
            assert_eq!(
                serde_json::from_value::<EvidenceBundle>(second.clone()).unwrap(),
                bundle
            );
            let e = parse_bundle(&serde_json::to_vec(&second).unwrap()).unwrap_err();
            assert!(
                e.to_string()
                    .contains("not the canonical encoding of EvidenceBundle"),
                "{e}"
            );
        }
    }
}
