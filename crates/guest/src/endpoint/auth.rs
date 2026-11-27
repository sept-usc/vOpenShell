// SPDX-License-Identifier: Apache-2.0

//! Agent-call authentication in the `restricted` access mode
//! (`vopenshell_protocol::call`, scheme v2 only; design D.5). `public` calls
//! need no signature, and the endpoint reads none there: the owner has no
//! reserve, its requests count for their client IP like anyone's (see
//! [`super::activity`]).
//!
//! The caller signs `call_v2_signing_message(kind, method, path,
//! body_len, body_sha256, nonce, ts, endpoint_spki_sha256)`. The path is
//! the request target exactly as received (including
//! `/agent/<sandbox>[--<service>]/` and any query), so a signature binds
//! one route; `kind` is the endpoint's own classification of the request,
//! so a call signature cannot open a WebSocket session or the reverse; the
//! declared body length and SHA-256 let the endpoint verify before it reads
//! a byte of the body. `x-vos-key` selects the signing key (absent: the
//! owner key); the endpoint verifies against exactly that key, which must
//! be allowed by the ledger ([`LedgerTracker::call_key_allowed`]: a caller
//! key of the closed deployment, the owner key only if listed). Binding the
//! endpoint SPKI hash stops a signature from
//! being replayed against another boot or endpoint; within this boot the
//! endpoint accepts each (key, signature) once
//! (`super::limits::ReplayCache`, for the timestamp window).
//!
//! Every signature header is read with `super::routes::text_header`: one
//! that is present but malformed or repeated is refused, never read as
//! absent (an absent `x-vos-key` selects the owner key).

use anyhow::{anyhow, bail};
use vopenshell_protocol::call::{
    CALL_NONCE_LEN, CONN_BIND_EXPORTER_LEN, CallKind, CallV2, call_v2_signing_message,
    check_call_skew, conn_bind_signing_message, parse_body_len, parse_body_sha256, parse_call_ts,
    parse_nonce,
};
use vopenshell_protocol::endpoint_api::{
    HDR_BODY_LEN, HDR_BODY_SHA256, HDR_CONN_SIG, HDR_KEY, HDR_NONCE, HDR_SIG, HDR_TS,
    parse_key_header,
};
use vopenshell_protocol::keys::verify_signature;
use vopenshell_protocol::{Digest32, LedgerTracker};

use super::routes::text_header;

/// The v2 signature headers of a call, parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallHeaders {
    /// `x-vos-ts`.
    pub ts: u64,
    /// `x-vos-sig`, 64 bytes.
    pub sig: [u8; 64],
    /// The selected key (`x-vos-key`, or the owner key when absent).
    pub key: [u8; 32],
    /// `x-vos-body-len`.
    pub body_len: u64,
    /// `x-vos-body-sha256`.
    pub body_sha256: Digest32,
    /// `x-vos-nonce`.
    pub nonce: [u8; CALL_NONCE_LEN],
}

/// Reads the signature headers. `Ok(None)` if the request carries none of
/// them; an error if any is malformed or repeated, or if a required one is
/// missing.
/// `owner` is the key an absent `x-vos-key` selects.
pub fn read_headers(
    headers: &http::HeaderMap,
    owner: &[u8; 32],
) -> anyhow::Result<Option<CallHeaders>> {
    let ts = text_header(headers, HDR_TS)?;
    let sig = text_header(headers, HDR_SIG)?;
    let key = text_header(headers, HDR_KEY)?;
    let len = text_header(headers, HDR_BODY_LEN)?;
    let sha = text_header(headers, HDR_BODY_SHA256)?;
    let nonce = text_header(headers, HDR_NONCE)?;
    if [ts, sig, key, len, sha, nonce].iter().all(Option::is_none) {
        return Ok(None);
    }
    fn need<'a>(v: Option<&'a str>, name: &str) -> anyhow::Result<&'a str> {
        v.ok_or_else(|| anyhow!("missing {name}"))
    }
    let (ts, sig, len, sha, nonce) = (
        need(ts, HDR_TS)?,
        need(sig, HDR_SIG)?,
        need(len, HDR_BODY_LEN)?,
        need(sha, HDR_BODY_SHA256)?,
        need(nonce, HDR_NONCE)?,
    );
    if sig.len() > 128 {
        bail!("{HDR_SIG} is too long");
    }
    let sig = vopenshell_protocol::bytes::b64_decode(sig)
        .map_err(|_| anyhow!("{HDR_SIG} is not base64"))?;
    let sig: [u8; 64] = sig
        .try_into()
        .map_err(|_| anyhow!("{HDR_SIG} must be 64 bytes"))?;
    let key = match key {
        None => *owner,
        Some(k) if k.len() > 64 => bail!("{HDR_KEY} is too long"),
        Some(k) => parse_key_header(k).map_err(|e| anyhow!("{e}"))?,
    };
    Ok(Some(CallHeaders {
        ts: parse_call_ts(ts)?,
        sig,
        key,
        body_len: parse_body_len(len)?,
        body_sha256: parse_body_sha256(sha)?,
        nonce: parse_nonce(nonce)?,
    }))
}

/// Why a signed call was refused before its body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallRefusal {
    /// The timestamp is outside the allowed skew.
    Expired,
    /// The ledger does not allow the key to call.
    KeyNotAllowed,
    /// The signature does not verify (or the call cannot be signed: a
    /// WebSocket upgrade that declares a body).
    BadSignature(String),
}

/// The checks of a signed call that read no body, at `now`: the timestamp
/// within `CALL_MAX_SKEW_SECS`, the selected key allowed by the ledger,
/// and the signature over the v2 message for this request (`kind` from
/// the endpoint's classification, the method and the target as received).
/// The caller must still admit the signature to the replay cache.
pub fn check_call(
    h: &CallHeaders,
    tracker: &LedgerTracker,
    kind: CallKind,
    method: &str,
    path_and_query: &str,
    endpoint_spki_sha256: &Digest32,
    now: u64,
) -> Result<(), CallRefusal> {
    if check_call_skew(h.ts, now).is_err() {
        return Err(CallRefusal::Expired);
    }
    if !tracker.call_key_allowed(&h.key) {
        return Err(CallRefusal::KeyNotAllowed);
    }
    verify_call(h, kind, method, path_and_query, endpoint_spki_sha256)
        .map_err(|e| CallRefusal::BadSignature(format!("{e:#}")))
}

/// Checks a connection proof (design D.5.1, `x-vos-conn-sig`, the header's
/// value as read): standard base64 of a 64-byte Ed25519 signature by `key`
/// (the key that signed the call, already verified) over
/// [`conn_bind_signing_message`] with this connection's own exporter value.
/// `exporter` is `None` on a connection that has none (TLS 1.2): no proof
/// is valid there.
pub fn check_conn_proof(
    value: &str,
    key: &[u8; 32],
    endpoint_spki_sha256: &Digest32,
    exporter: Option<&[u8; CONN_BIND_EXPORTER_LEN]>,
) -> anyhow::Result<()> {
    let Some(exporter) = exporter else {
        bail!("this connection cannot be bound (TLS 1.3 only)");
    };
    if value.len() > 128 {
        bail!("{HDR_CONN_SIG} is too long");
    }
    let sig = vopenshell_protocol::bytes::b64_decode(value)
        .map_err(|_| anyhow!("{HDR_CONN_SIG} is not base64"))?;
    let sig: [u8; 64] = sig
        .try_into()
        .map_err(|_| anyhow!("{HDR_CONN_SIG} must be 64 bytes"))?;
    let msg = conn_bind_signing_message(endpoint_spki_sha256, exporter);
    verify_signature("connection proof", key, &msg, &sig)
        .map_err(|_| anyhow!("the connection proof does not verify"))
}

/// Verifies the signature with `verify_strict` against exactly `h.key`.
pub fn verify_call(
    h: &CallHeaders,
    kind: CallKind,
    method: &str,
    path_and_query: &str,
    endpoint_spki_sha256: &Digest32,
) -> anyhow::Result<()> {
    let msg = call_v2_signing_message(
        &CallV2 {
            kind,
            method,
            path: path_and_query,
            body_len: h.body_len,
            body_sha256: h.body_sha256,
            nonce: h.nonce,
            ts: h.ts,
        },
        endpoint_spki_sha256,
    )?;
    verify_signature("call signature", &h.key, &msg, &h.sig)
        .map_err(|_| anyhow!("the call signature does not verify"))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::testing::{LedgerBuilder, caller_key, other_key, owner_key, public, sample_request};
    use ed25519_dalek::{Signer as _, SigningKey};
    use http::{HeaderMap, HeaderValue};
    use vopenshell_protocol::call::{format_body_sha256, format_nonce};
    use vopenshell_protocol::endpoint_api::format_key_header;
    use vopenshell_protocol::{AccessMode, Base64Bytes, sha256};

    /// The v2 signature headers (`x-vos-ts`, `x-vos-sig`,
    /// `x-vos-body-len`, `x-vos-body-sha256`, `x-vos-nonce`) of a call
    /// signed by `key`, with a fresh random nonce. `x-vos-key` is not
    /// included.
    pub(crate) fn sign_call(
        key: &SigningKey,
        kind: CallKind,
        method: &str,
        path: &str,
        body: &[u8],
        ts: u64,
        spki: &Digest32,
    ) -> Vec<(&'static str, String)> {
        let mut nonce = [0u8; CALL_NONCE_LEN];
        crate::os_random(&mut nonce).unwrap();
        sign_call_with(
            key,
            &CallV2 {
                kind,
                method,
                path,
                body_len: body.len() as u64,
                body_sha256: sha256(body),
                nonce,
                ts,
            },
            spki,
        )
    }

    /// [`sign_call`] with every signed value given.
    pub(crate) fn sign_call_with(
        key: &SigningKey,
        call: &CallV2<'_>,
        spki: &Digest32,
    ) -> Vec<(&'static str, String)> {
        let msg = call_v2_signing_message(call, spki).unwrap();
        vec![
            (HDR_TS, call.ts.to_string()),
            (
                HDR_SIG,
                vopenshell_protocol::bytes::b64_encode(&key.sign(&msg).to_bytes()),
            ),
            (HDR_BODY_LEN, call.body_len.to_string()),
            (HDR_BODY_SHA256, format_body_sha256(&call.body_sha256)),
            (HDR_NONCE, format_nonce(&call.nonce)),
        ]
    }

    fn header_map(headers: &[(&'static str, String)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in headers {
            h.append(*k, HeaderValue::from_str(v).unwrap());
        }
        h
    }

    /// A ledger in `access` mode with the deployment closed; in restricted
    /// mode the request lists the owner key and [`caller_key`].
    pub(crate) fn closed(access: AccessMode) -> LedgerTracker {
        let callers = match access {
            AccessMode::Restricted => vec![owner_key(), caller_key()],
            AccessMode::Public => vec![],
        };
        closed_with(access, &callers)
    }

    /// A ledger in `access` mode with the deployment closed, the request
    /// listing exactly `callers`.
    pub(crate) fn closed_with(access: AccessMode, callers: &[SigningKey]) -> LedgerTracker {
        let mut l = LedgerBuilder::new(access);
        l.gateway_ready();
        let mut req = sample_request(access);
        req.callers = callers
            .iter()
            .map(|k| Base64Bytes(public(k).to_vec()))
            .collect();
        l.deploy(&req);
        l.facts().tracker
    }

    #[test]
    fn verifies_and_rejects() {
        let spki = Digest32([3; 32]);
        let owner = public(&owner_key());
        let now = 1_760_000_000u64;
        let path = "/agent/demo/run?x=1";
        let t = closed(AccessMode::Restricted);
        let signed = sign_call(
            &owner_key(),
            CallKind::Request,
            "POST",
            path,
            b"{}",
            now,
            &spki,
        );
        let h = read_headers(&header_map(&signed), &owner).unwrap().unwrap();
        assert_eq!(h.key, owner);
        assert_eq!((h.body_len, h.body_sha256), (2, sha256(b"{}")));
        check_call(&h, &t, CallKind::Request, "POST", path, &spki, now).unwrap();
        check_call(&h, &t, CallKind::Request, "POST", path, &spki, now + 300).unwrap();
        // Skew.
        assert_eq!(
            check_call(&h, &t, CallKind::Request, "POST", path, &spki, now + 301),
            Err(CallRefusal::Expired)
        );
        // Another endpoint key, kind, method, sandbox or route.
        for (kind, method, p, s) in [
            (CallKind::Request, "POST", path, Digest32([4; 32])),
            (CallKind::Websocket, "POST", path, spki),
            (CallKind::Request, "PUT", path, spki),
            (CallKind::Request, "POST", "/agent/demo/run?x=2", spki),
            (CallKind::Request, "POST", "/agent/other/run?x=1", spki),
            (CallKind::Request, "POST", "/agent/demo--svc/run?x=1", spki),
        ] {
            assert!(
                matches!(
                    check_call(&h, &t, kind, method, p, &s, now),
                    Err(CallRefusal::BadSignature(_))
                ),
                "{kind:?} {method} {p}"
            );
        }
        // Another signer.
        let other = CallHeaders {
            key: public(&other_key()),
            ..h
        };
        assert!(verify_call(&other, CallKind::Request, "POST", path, &spki).is_err());
        // Each declared value is signed.
        for tampered in [
            CallHeaders { body_len: 3, ..h },
            CallHeaders {
                body_sha256: sha256(b"{ }"),
                ..h
            },
            CallHeaders {
                nonce: [9; 16],
                ..h
            },
            CallHeaders { ts: now + 1, ..h },
        ] {
            assert!(verify_call(&tampered, CallKind::Request, "POST", path, &spki).is_err());
        }
        // A WebSocket upgrade: a GET with an empty body.
        let ws = sign_call(
            &owner_key(),
            CallKind::Websocket,
            "GET",
            path,
            b"",
            now,
            &spki,
        );
        let hw = read_headers(&header_map(&ws), &owner).unwrap().unwrap();
        check_call(&hw, &t, CallKind::Websocket, "GET", path, &spki, now).unwrap();
        assert!(check_call(&hw, &t, CallKind::Request, "GET", path, &spki, now).is_err());
        // A WebSocket kind that declares a body cannot verify.
        let bad = CallHeaders {
            body_len: 2,
            body_sha256: sha256(b"{}"),
            ..hw
        };
        assert!(check_call(&bad, &t, CallKind::Websocket, "GET", path, &spki, now).is_err());
    }

    #[test]
    fn headers_are_strict() {
        let owner = public(&owner_key());
        let spki = Digest32([3; 32]);
        let good = sign_call(
            &owner_key(),
            CallKind::Request,
            "GET",
            "/agent/demo/",
            b"",
            1,
            &spki,
        );
        assert!(read_headers(&HeaderMap::new(), &owner).unwrap().is_none());
        // Each required header missing, malformed, repeated or not text.
        for i in 0..good.len() {
            let mut missing = good.clone();
            missing.remove(i);
            let e = read_headers(&header_map(&missing), &owner).unwrap_err();
            let text = e.to_string();
            assert!(text.contains("missing"), "{text}");
            let mut repeated = good.clone();
            repeated.push(good[i].clone());
            let e = read_headers(&header_map(&repeated), &owner).unwrap_err();
            assert!(e.to_string().contains("more than once"), "{e}");
            let mut bad = good.clone();
            bad[i].1 = format!("0{}", bad[i].1);
            assert!(
                read_headers(&header_map(&bad), &owner).is_err(),
                "{:?}",
                bad[i]
            );
            let mut raw = header_map(&good);
            raw.insert(good[i].0, HeaderValue::from_bytes(b"\x80").unwrap());
            let e = read_headers(&raw, &owner).unwrap_err();
            assert!(e.to_string().contains("not visible ASCII"), "{e}");
        }
        // A timestamp and signature alone are not a signature.
        let partial = header_map(&good[..2]);
        let e = read_headers(&partial, &owner).unwrap_err();
        assert!(e.to_string().contains("missing"), "{e}");
        // A lone key selector is not "no signature".
        let mut lone = HeaderMap::new();
        lone.insert(HDR_KEY, HeaderValue::from_static("AAAA"));
        assert!(read_headers(&lone, &owner).is_err());
        // A malformed or weak key selector.
        for bad in [
            "AAAA",
            &"A".repeat(100),
            "not base64!",
            &format_key_header(&[0; 32]),
        ] {
            let mut h = header_map(&good);
            h.insert(HDR_KEY, HeaderValue::from_str(bad).unwrap());
            assert!(read_headers(&h, &owner).is_err(), "{bad}");
        }
        let mut h = header_map(&good);
        h.insert(HDR_SIG, HeaderValue::from_static("AAAA"));
        assert!(read_headers(&h, &owner).is_err());
        h.insert(HDR_SIG, HeaderValue::from_str(&"A".repeat(200)).unwrap());
        assert!(read_headers(&h, &owner).is_err());
        // An uppercase hash is malformed.
        let mut h = header_map(&good);
        let upper = good[3].1.to_uppercase();
        h.insert(HDR_BODY_SHA256, HeaderValue::from_str(&upper).unwrap());
        assert!(read_headers(&h, &owner).is_err());
    }

    #[test]
    fn keys_allowed_per_access_mode() {
        let now = 1_760_000_000u64;
        let spki = Digest32([3; 32]);
        let path = "/agent/demo/";
        let check = |t: &LedgerTracker, key: &SigningKey, explicit: bool| {
            let mut signed = sign_call(key, CallKind::Request, "GET", path, b"", now, &spki);
            if explicit {
                signed.push((HDR_KEY, format_key_header(&public(key))));
            }
            let owner = t.owner_pubkey().unwrap();
            let h = read_headers(&header_map(&signed), &owner).unwrap().unwrap();
            check_call(&h, t, CallKind::Request, "GET", path, &spki, now).map(|()| h.key)
        };
        // Restricted, owner only: the owner key, absent or explicit.
        let t = closed_with(AccessMode::Restricted, &[owner_key()]);
        assert_eq!(
            check(&t, &owner_key(), false).unwrap(),
            public(&owner_key())
        );
        check(&t, &owner_key(), true).unwrap();
        assert_eq!(
            check(&t, &caller_key(), true),
            Err(CallRefusal::KeyNotAllowed)
        );
        // A caller's signature without x-vos-key is verified as the owner's.
        assert!(matches!(
            check(&t, &caller_key(), false),
            Err(CallRefusal::BadSignature(_))
        ));
        // Restricted, the owner and a caller listed: both.
        let t = closed(AccessMode::Restricted);
        check(&t, &owner_key(), false).unwrap();
        assert_eq!(
            check(&t, &caller_key(), true).unwrap(),
            public(&caller_key())
        );
        assert_eq!(
            check(&t, &other_key(), true),
            Err(CallRefusal::KeyNotAllowed)
        );
        // Restricted, the owner not listed: the owner key is refused,
        // absent or explicit; the listed caller is accepted.
        let t = closed_with(AccessMode::Restricted, &[caller_key()]);
        assert_eq!(
            check(&t, &owner_key(), false),
            Err(CallRefusal::KeyNotAllowed)
        );
        assert_eq!(
            check(&t, &owner_key(), true),
            Err(CallRefusal::KeyNotAllowed)
        );
        assert_eq!(
            check(&t, &caller_key(), true).unwrap(),
            public(&caller_key())
        );
        // Callers of a deployment not yet closed are not effective.
        let mut l = LedgerBuilder::new(AccessMode::Restricted);
        l.gateway_ready();
        let mut req = sample_request(AccessMode::Restricted);
        req.callers = vec![Base64Bytes(public(&caller_key()).to_vec())];
        let mut events = l.events();
        let tracker = l.facts().tracker;
        let bodies = crate::testing::deployment_bodies(&tracker, &req);
        // ADMIT, IMAGE and READBACK, without CLOSED.
        for b in &bodies[..3] {
            events.push((b.kind(), b.to_value().unwrap()));
        }
        let t = crate::facts::LedgerFacts::from_bundle(&crate::testing::bundle_with(events))
            .unwrap()
            .tracker;
        assert!(t.phase().is_deploying());
        assert_eq!(
            check(&t, &caller_key(), true),
            Err(CallRefusal::KeyNotAllowed)
        );
        assert_eq!(
            check(&t, &owner_key(), false),
            Err(CallRefusal::KeyNotAllowed),
            "nobody calls before CLOSED, the owner included"
        );
        // Public: no key is "allowed" (the endpoint authorizes nobody).
        let t = closed(AccessMode::Public);
        assert_eq!(
            check(&t, &owner_key(), false),
            Err(CallRefusal::KeyNotAllowed)
        );
    }
}
