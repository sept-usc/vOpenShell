// SPDX-License-Identifier: Apache-2.0

//! The boot ledger: event kinds, event digests, PCR 8 extension, the phase
//! machine and replay.
//!
//! Normative formats:
//! - event digest = `SHA-256("vopenshell.ev.v1\0" || u64be(seq) || lp(kind) || lp(canonical(body)))`
//!   where `kind` is the wire name (for example `GENESIS`);
//! - PCR extend: `new = SHA-256(old || digest)`, SHA-256 bank of PCR
//!   [`LEDGER_PCR`](crate::LEDGER_PCR);
//! - the ledger starts from an all-zero PCR 8 ([`LEDGER_INITIAL`]), and the
//!   first event has `seq` 0.
//!
//! The ledger of a boot is linear: `GENESIS, OWNER_KEY, ENDPOINT_KEY,
//! GATEWAY_READY, ADMIT, IMAGE, READBACK, CLOSED`, in this order, each at
//! most once, and a FAULT may end it after GENESIS. [`Phase::next`] is the
//! kind-level machine (a pure function of the phase and the event kind, so
//! [`replay`] needs no bodies). It is the single barrier for "one
//! deployment per boot": ADMIT is legal only in [`Phase::GatewayReady`].
//! What each event must say, and how it binds to earlier events, is decided
//! by the body-aware [`crate::tracker::LedgerTracker`].
//!
//! Every kind has a static cap on its canonical body size
//! ([`EventKind::max_body_bytes`]), and the caps of a whole ledger fit
//! [`MAX_LEDGER_BYTES`] (checked at compile time), so a deploy request
//! that passes [`crate::deploy::DeployRequest::validate`] always fits.
//!
//! attestd uses [`Phase::next`] and the tracker to authorize appends; the
//! verifier uses [`replay`] and the same tracker to check them again.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::bytes::Digest32;
use crate::canonical::canonical_bytes;
use crate::common::Writer;
use crate::deploy::MAX_REQUEST_CANONICAL_BYTES;
use crate::encoding::{domain, put_lp, put_u64be, sha256, sha256_parts};
use crate::error::{ProtocolError, Result};

/// PCR 8 value at boot, before any ledger event. attestd refuses to start
/// otherwise.
pub const LEDGER_INITIAL: Digest32 = Digest32::ZERO;

/// Upper bound on the canonical size of one event body.
pub const MAX_EVENT_BODY_BYTES: usize = 1024 * 1024;

/// Upper bound on the number of events in one boot's ledger: the eight
/// events of a deployment and a FAULT.
pub const MAX_LEDGER_EVENTS: usize = 9;

/// Upper bound on the sum of the canonical body sizes of every event except
/// FAULT (whose reason is length-bounded), so that an evidence bundle
/// carrying the whole ledger stays within attestd's line limit
/// ([`crate::attestd_api::MAX_LINE_BYTES`]). The per-kind caps of a whole
/// ledger fit it.
pub const MAX_LEDGER_BYTES: usize = 3 * 1024 * 1024;

/// Cap on the canonical body of each boot event (GENESIS, OWNER_KEY,
/// ENDPOINT_KEY, GATEWAY_READY).
pub const MAX_BOOT_BODY_BYTES: usize = 4 * 1024;
/// Cap on the canonical ADMIT body: the largest request
/// ([`MAX_REQUEST_CANONICAL_BYTES`]) plus 1 KiB for its digest, the
/// signature and the framing.
pub const MAX_ADMIT_BODY_BYTES: usize = MAX_REQUEST_CANONICAL_BYTES + 1024;
/// Cap on the canonical IMAGE body.
pub const MAX_IMAGE_BODY_BYTES: usize = 4 * 1024;
/// Cap on the canonical READBACK body. The tracker also bounds it by what
/// the admitted sandbox can need ([`crate::tracker::readback_bound`]).
pub const MAX_READBACK_BODY_BYTES: usize = MAX_EVENT_BODY_BYTES;
/// Cap on the canonical CLOSED body: 4 KiB for the body with one sandbox
/// state, plus [`CLOSED_EXTRA_STATE_BYTES`] for each further state of a
/// per-caller deployment
/// ([`crate::deploy::MAX_PER_CALLER_SANDBOXES`]).
pub const MAX_CLOSED_BODY_BYTES: usize =
    4 * 1024 + (crate::deploy::MAX_PER_CALLER_SANDBOXES - 1) * CLOSED_EXTRA_STATE_BYTES;
/// Room for one more sandbox state in CLOSED: its name (at most 19 bytes),
/// two admission strings of at most 128 bytes each (at most 6 canonical
/// bytes per byte when escaped), three integers, three base64 digests and
/// the keys and framing.
pub const CLOSED_EXTRA_STATE_BYTES: usize = 2 * 1024;
const _: () = assert!(
    19 + 2 * 6 * crate::events::MAX_ADMISSION_STRING_BYTES + 3 * 20 + 3 * 44 + 256
        <= CLOSED_EXTRA_STATE_BYTES
);

// The caps of every event a ledger can hold besides FAULT fit the ledger
// budget, so no event of a valid deployment is refused for lack of room.
const _: () = assert!(
    4 * MAX_BOOT_BODY_BYTES
        + MAX_ADMIT_BODY_BYTES
        + MAX_IMAGE_BODY_BYTES
        + MAX_READBACK_BODY_BYTES
        + MAX_CLOSED_BODY_BYTES
        <= MAX_LEDGER_BYTES
);
const _: () = assert!(MAX_ADMIT_BODY_BYTES <= MAX_EVENT_BODY_BYTES);

/// Ledger event kinds (design section 2), in ledger order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EventKind {
    /// First event: boot id, release id, PCR 8 start value, attestd version.
    Genesis,
    /// Owner Ed25519 public key and access mode, from instance metadata.
    OwnerKey,
    /// SHA-256 of the endpoint's per-boot TLS SPKI.
    EndpointKey,
    /// Gateway configured and running; the CA private key is destroyed.
    GatewayReady,
    /// The owner-signed deploy request (without secrets).
    Admit,
    /// The identity of the loaded image.
    Image,
    /// Read-back of what OpenShell accepted for the sandbox.
    Readback,
    /// The closing step: the provisioning identity destroyed, the barrier
    /// probed and the sandbox re-read.
    Closed,
    /// Terminal failure.
    Fault,
}

impl EventKind {
    /// All kinds, in ledger order.
    pub const ALL: [EventKind; 9] = [
        EventKind::Genesis,
        EventKind::OwnerKey,
        EventKind::EndpointKey,
        EventKind::GatewayReady,
        EventKind::Admit,
        EventKind::Image,
        EventKind::Readback,
        EventKind::Closed,
        EventKind::Fault,
    ];

    /// Wire name, as hashed into the event digest.
    pub fn as_str(self) -> &'static str {
        match self {
            EventKind::Genesis => "GENESIS",
            EventKind::OwnerKey => "OWNER_KEY",
            EventKind::EndpointKey => "ENDPOINT_KEY",
            EventKind::GatewayReady => "GATEWAY_READY",
            EventKind::Admit => "ADMIT",
            EventKind::Image => "IMAGE",
            EventKind::Readback => "READBACK",
            EventKind::Closed => "CLOSED",
            EventKind::Fault => "FAULT",
        }
    }

    /// Parses a wire name.
    pub fn from_wire(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == s)
    }

    /// Whether `writer` may append this kind (design section 2). GENESIS and
    /// OWNER_KEY come only from attestd, ENDPOINT_KEY only from the
    /// endpoint, every deployment event only from the controller, and FAULT
    /// from anyone.
    pub fn may_be_written_by(self, writer: Writer) -> bool {
        match self {
            EventKind::Genesis | EventKind::OwnerKey => writer == Writer::Attestd,
            EventKind::EndpointKey => writer == Writer::Endpoint,
            EventKind::GatewayReady
            | EventKind::Admit
            | EventKind::Image
            | EventKind::Readback
            | EventKind::Closed => writer == Writer::Controller,
            EventKind::Fault => true,
        }
    }

    /// The cap on the canonical body size of this kind. FAULT has only the
    /// event cap ([`MAX_EVENT_BODY_BYTES`]): its reason is length-bounded
    /// ([`crate::events::MAX_FAULT_REASON_BYTES`]) and it is exempt from
    /// [`MAX_LEDGER_BYTES`].
    pub fn max_body_bytes(self) -> usize {
        match self {
            EventKind::Genesis
            | EventKind::OwnerKey
            | EventKind::EndpointKey
            | EventKind::GatewayReady => MAX_BOOT_BODY_BYTES,
            EventKind::Admit => MAX_ADMIT_BODY_BYTES,
            EventKind::Image => MAX_IMAGE_BODY_BYTES,
            EventKind::Readback => MAX_READBACK_BODY_BYTES,
            EventKind::Closed => MAX_CLOSED_BODY_BYTES,
            EventKind::Fault => MAX_EVENT_BODY_BYTES,
        }
    }

    /// Fails if a canonical body of `len` bytes is over this kind's cap
    /// ([`Self::max_body_bytes`]).
    pub fn check_body_len(self, len: usize) -> Result<()> {
        let limit = self.max_body_bytes();
        if len > limit {
            return Err(ProtocolError::SizeLimit {
                what: self.body_what(),
                actual: len,
                limit,
            });
        }
        Ok(())
    }

    fn body_what(self) -> &'static str {
        match self {
            EventKind::Genesis => "GENESIS body",
            EventKind::OwnerKey => "OWNER_KEY body",
            EventKind::EndpointKey => "ENDPOINT_KEY body",
            EventKind::GatewayReady => "GATEWAY_READY body",
            EventKind::Admit => "ADMIT body",
            EventKind::Image => "IMAGE body",
            EventKind::Readback => "READBACK body",
            EventKind::Closed => "CLOSED body",
            EventKind::Fault => "FAULT body",
        }
    }
}

impl fmt::Display for EventKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Ledger phase: the state after the last appended event.
///
/// The kind-level machine ([`Phase::next`]) is linear:
///
/// ```text
/// Empty -GENESIS-> Genesis -OWNER_KEY-> OwnerKey -ENDPOINT_KEY-> EndpointKey
///   -GATEWAY_READY-> GatewayReady -ADMIT-> Admitted -IMAGE-> ImageLoaded
///   -READBACK-> ReadBack -CLOSED-> Closed
/// ```
///
/// FAULT is accepted in every phase except [`Phase::Empty`] and
/// [`Phase::Faulted`], including [`Phase::Closed`] (a FAULT after CLOSED
/// still ends the boot), and leads to [`Phase::Faulted`], which is
/// terminal. Closed accepts only FAULT. ADMIT is accepted only in
/// [`Phase::GatewayReady`], so a boot admits exactly one deployment. (The
/// controller must wait for ENDPOINT_KEY before writing GATEWAY_READY.)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// No events yet.
    Empty,
    /// After GENESIS.
    Genesis,
    /// After OWNER_KEY.
    OwnerKey,
    /// After ENDPOINT_KEY.
    EndpointKey,
    /// After GATEWAY_READY: ready for the deploy request.
    GatewayReady,
    /// After ADMIT.
    Admitted,
    /// After IMAGE.
    ImageLoaded,
    /// After READBACK.
    ReadBack,
    /// After CLOSED: the sandbox serves (only FAULT may follow).
    Closed,
    /// After FAULT (terminal).
    Faulted,
}

impl Phase {
    /// All phases, in order.
    pub const ALL: [Phase; 10] = [
        Phase::Empty,
        Phase::Genesis,
        Phase::OwnerKey,
        Phase::EndpointKey,
        Phase::GatewayReady,
        Phase::Admitted,
        Phase::ImageLoaded,
        Phase::ReadBack,
        Phase::Closed,
        Phase::Faulted,
    ];

    /// Wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            Phase::Empty => "empty",
            Phase::Genesis => "genesis",
            Phase::OwnerKey => "owner_key",
            Phase::EndpointKey => "endpoint_key",
            Phase::GatewayReady => "gateway_ready",
            Phase::Admitted => "admitted",
            Phase::ImageLoaded => "image_loaded",
            Phase::ReadBack => "read_back",
            Phase::Closed => "closed",
            Phase::Faulted => "faulted",
        }
    }

    /// The phase after appending `kind`, or an error if not allowed.
    pub fn next(self, kind: EventKind) -> Result<Phase> {
        use EventKind as K;
        use Phase as P;
        let next = match (self, kind) {
            (P::Empty, K::Genesis) => Some(P::Genesis),
            (P::Genesis, K::OwnerKey) => Some(P::OwnerKey),
            (P::OwnerKey, K::EndpointKey) => Some(P::EndpointKey),
            (P::EndpointKey, K::GatewayReady) => Some(P::GatewayReady),
            (P::GatewayReady, K::Admit) => Some(P::Admitted),
            (P::Admitted, K::Image) => Some(P::ImageLoaded),
            (P::ImageLoaded, K::Readback) => Some(P::ReadBack),
            (P::ReadBack, K::Closed) => Some(P::Closed),
            (P::Empty | P::Faulted, K::Fault) => None,
            (_, K::Fault) => Some(P::Faulted),
            _ => None,
        };
        next.ok_or(ProtocolError::PhaseViolation {
            kind: kind.as_str(),
            phase: self.as_str(),
        })
    }

    /// True once FAULT has been recorded.
    pub fn is_terminal_fault(self) -> bool {
        self == Phase::Faulted
    }

    /// True while the deployment is in progress: after ADMIT, before
    /// CLOSED, without a FAULT.
    pub fn is_deploying(self) -> bool {
        matches!(self, Phase::Admitted | Phase::ImageLoaded | Phase::ReadBack)
    }
}

impl fmt::Display for Phase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One ledger event as carried in evidence.
///
/// `digest` is what the writer claims; [`replay`] recomputes it and fails on
/// any mismatch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerEvent {
    /// Position in the ledger, starting at 0.
    pub seq: u64,
    /// Event kind.
    pub kind: EventKind,
    /// Event body (canonicalizable JSON; see [`crate::events`] for schemas).
    pub body: Value,
    /// The event digest.
    pub digest: Digest32,
}

impl LedgerEvent {
    /// Builds an event and computes its digest.
    pub fn new(seq: u64, kind: EventKind, body: Value) -> Result<Self> {
        let digest = event_digest(seq, kind, &body)?;
        Ok(Self {
            seq,
            kind,
            body,
            digest,
        })
    }
}

/// Computes the event digest over a JSON body (canonicalized here).
pub fn event_digest(seq: u64, kind: EventKind, body: &Value) -> Result<Digest32> {
    let canonical = canonical_bytes(body)?;
    event_digest_canonical(seq, kind.as_str(), &canonical)
}

/// Computes the event digest over an already-canonical body.
pub fn event_digest_canonical(seq: u64, kind: &str, canonical_body: &[u8]) -> Result<Digest32> {
    if canonical_body.len() > MAX_EVENT_BODY_BYTES {
        return Err(ProtocolError::SizeLimit {
            what: "event body",
            actual: canonical_body.len(),
            limit: MAX_EVENT_BODY_BYTES,
        });
    }
    let mut buf = Vec::with_capacity(domain::EVENT.len() + 16 + kind.len() + canonical_body.len());
    buf.extend_from_slice(domain::EVENT);
    put_u64be(&mut buf, seq);
    put_lp(&mut buf, kind.as_bytes())?;
    put_lp(&mut buf, canonical_body)?;
    Ok(sha256(&buf))
}

/// PCR extend: `SHA-256(old || digest)`.
pub fn pcr_extend(old: &Digest32, digest: &Digest32) -> Digest32 {
    sha256_parts(&[&old.0, &digest.0])
}

/// Result of a successful replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayOutcome {
    /// Number of events.
    pub len: u64,
    /// Sum of the canonical body sizes of every event except FAULT (at most
    /// [`MAX_LEDGER_BYTES`]).
    pub ledger_bytes: u64,
    /// The PCR 8 value after extending every event digest from
    /// [`LEDGER_INITIAL`].
    pub head: Digest32,
    /// The phase after the last event.
    pub phase: Phase,
}

/// Replays a ledger from [`LEDGER_INITIAL`].
///
/// Checks, failing closed on the first problem:
/// - at most [`MAX_LEDGER_EVENTS`] events;
/// - `seq` equals the position;
/// - each digest equals the recomputed digest;
/// - the kinds follow the [`Phase`] machine;
/// - each canonical body is within its kind's cap
///   ([`EventKind::max_body_bytes`]);
/// - the canonical bodies of every event except FAULT total at most
///   [`MAX_LEDGER_BYTES`].
///
/// It does not check body schemas or the rules that relate events; see
/// [`crate::events::EventBody::from_event`] and
/// [`crate::tracker::LedgerTracker`].
pub fn replay(events: &[LedgerEvent]) -> Result<ReplayOutcome> {
    if events.len() > MAX_LEDGER_EVENTS {
        return Err(ProtocolError::SizeLimit {
            what: "ledger",
            actual: events.len(),
            limit: MAX_LEDGER_EVENTS,
        });
    }
    let mut head = LEDGER_INITIAL;
    let mut phase = Phase::Empty;
    let mut ledger_bytes = 0usize;
    for (index, ev) in events.iter().enumerate() {
        if ev.seq != index as u64 {
            return Err(ProtocolError::Sequence { index, seq: ev.seq });
        }
        let canonical = canonical_bytes(&ev.body)?;
        let recomputed = event_digest_canonical(ev.seq, ev.kind.as_str(), &canonical)?;
        if recomputed != ev.digest {
            return Err(ProtocolError::DigestMismatch { seq: ev.seq });
        }
        phase = phase.next(ev.kind)?;
        ev.kind.check_body_len(canonical.len())?;
        if ev.kind != EventKind::Fault {
            ledger_bytes += canonical.len();
            if ledger_bytes > MAX_LEDGER_BYTES {
                return Err(ProtocolError::SizeLimit {
                    what: "ledger bodies",
                    actual: ledger_bytes,
                    limit: MAX_LEDGER_BYTES,
                });
            }
        }
        head = pcr_extend(&head, &recomputed);
    }
    Ok(ReplayOutcome {
        len: events.len() as u64,
        ledger_bytes: ledger_bytes as u64,
        head,
        phase,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn kind_wire_names_roundtrip() {
        for k in EventKind::ALL {
            let s = serde_json::to_string(&k).unwrap();
            assert_eq!(s, format!("\"{}\"", k.as_str()));
            assert_eq!(EventKind::from_wire(k.as_str()), Some(k));
        }
        assert_eq!(EventKind::from_wire("genesis"), None);
    }

    #[test]
    fn writer_authorization() {
        use EventKind as K;
        let all = [Writer::Attestd, Writer::Endpoint, Writer::Controller];
        let only = |k: EventKind, w: Writer| {
            for x in all {
                assert_eq!(k.may_be_written_by(x), x == w, "{k} by {x}");
            }
        };
        only(K::Genesis, Writer::Attestd);
        only(K::OwnerKey, Writer::Attestd);
        only(K::EndpointKey, Writer::Endpoint);
        for k in [K::GatewayReady, K::Admit, K::Image, K::Readback, K::Closed] {
            only(k, Writer::Controller);
        }
        for w in all {
            assert!(K::Fault.may_be_written_by(w));
        }
    }

    fn run(kinds: &[EventKind]) -> Result<Phase> {
        kinds.iter().try_fold(Phase::Empty, |p, k| p.next(*k))
    }

    /// The one legal ledger without a FAULT, in order.
    const LEDGER: [EventKind; 8] = [
        EventKind::Genesis,
        EventKind::OwnerKey,
        EventKind::EndpointKey,
        EventKind::GatewayReady,
        EventKind::Admit,
        EventKind::Image,
        EventKind::Readback,
        EventKind::Closed,
    ];

    #[test]
    fn phase_machine_is_linear() {
        use EventKind as K;
        assert_eq!(run(&LEDGER).unwrap(), Phase::Closed);
        // Each prefix ends in the phase of its length; exactly the next kind
        // of the ledger and (past GENESIS, CLOSED included) FAULT move the
        // machine on.
        for n in 0..=LEDGER.len() {
            let p = run(&LEDGER[..n]).unwrap();
            assert_eq!(p, Phase::ALL[n], "{:?}", &LEDGER[..n]);
            for k in EventKind::ALL {
                let want = (k == K::Fault && n > 0) || (n < LEDGER.len() && k == LEDGER[n]);
                assert_eq!(p.next(k).is_ok(), want, "{k} after {:?}", &LEDGER[..n]);
            }
        }
        let mut kinds = LEDGER.to_vec();
        kinds.push(K::Fault);
        assert_eq!(kinds.len(), MAX_LEDGER_EVENTS);
        assert_eq!(run(&kinds).unwrap(), Phase::Faulted);
        // Every phase has a wire name and a matching serde name.
        for p in Phase::ALL {
            assert_eq!(
                serde_json::to_string(&p).unwrap(),
                format!("\"{}\"", p.as_str())
            );
        }
        assert_eq!(Phase::Closed.as_str(), "closed");
        assert!(Phase::Admitted.is_deploying() && Phase::ReadBack.is_deploying());
        for p in [
            Phase::Empty,
            Phase::GatewayReady,
            Phase::Closed,
            Phase::Faulted,
        ] {
            assert!(!p.is_deploying(), "{p}");
        }
    }

    #[test]
    fn phase_machine_refuses() {
        use EventKind as K;
        use Phase as P;
        // FAULT is terminal and needs GENESIS first.
        for k in EventKind::ALL {
            assert!(P::Faulted.next(k).is_err(), "{k}");
        }
        assert!(P::Empty.next(K::Fault).is_err());
        // Closed accepts only FAULT.
        for k in EventKind::ALL {
            assert_eq!(P::Closed.next(k).is_ok(), k == K::Fault, "{k}");
        }
        // ADMIT only in GatewayReady: a second deployment is a phase
        // violation in every later phase.
        for p in [P::Admitted, P::ImageLoaded, P::ReadBack, P::Closed] {
            let e = p.next(K::Admit).unwrap_err().to_string();
            assert_eq!(e, format!("event ADMIT is not allowed in phase {p}"));
        }
        // No skipping or repeating.
        assert!(P::Genesis.next(K::EndpointKey).is_err());
        assert!(P::GatewayReady.next(K::GatewayReady).is_err());
        assert!(P::GatewayReady.next(K::Closed).is_err());
        assert!(P::EndpointKey.next(K::Admit).is_err());
        assert!(P::Admitted.next(K::Readback).is_err());
        assert!(P::Admitted.next(K::Closed).is_err());
        assert!(P::ImageLoaded.next(K::Image).is_err());
        assert!(P::ImageLoaded.next(K::Closed).is_err());
        assert!(P::ReadBack.next(K::Readback).is_err());
        assert!(P::Closed.next(K::Closed).is_err());
    }

    #[test]
    fn extend_vector() {
        // SHA-256(32 zero bytes || 32 zero bytes).
        assert_eq!(
            pcr_extend(&Digest32::ZERO, &Digest32::ZERO).to_hex(),
            "f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b"
        );
    }

    fn sample_events() -> Vec<LedgerEvent> {
        vec![
            LedgerEvent::new(0, EventKind::Genesis, json!({"b": 2, "a": "x"})).unwrap(),
            LedgerEvent::new(1, EventKind::OwnerKey, json!({"k": [1, 2]})).unwrap(),
        ]
    }

    #[test]
    fn replay_ok_and_order_independent_of_key_order() {
        let events = sample_events();
        let out = replay(&events).unwrap();
        assert_eq!(out.len, 2);
        assert_eq!(out.phase, Phase::OwnerKey);
        assert_eq!(
            out.ledger_bytes,
            (canonical_bytes(&events[0].body).unwrap().len()
                + canonical_bytes(&events[1].body).unwrap().len()) as u64
        );
        let expected = pcr_extend(
            &pcr_extend(&LEDGER_INITIAL, &events[0].digest),
            &events[1].digest,
        );
        assert_eq!(out.head, expected);
        // Same body with a different in-memory key order gives the same digest.
        let mut m = serde_json::Map::new();
        m.insert("a".into(), json!("x"));
        m.insert("b".into(), json!(2));
        assert_eq!(
            event_digest(0, EventKind::Genesis, &Value::Object(m)).unwrap(),
            events[0].digest
        );
        assert_eq!(replay(&[]).unwrap().head, LEDGER_INITIAL);
    }

    #[test]
    fn replay_rejects_tampering() {
        let mut events = sample_events();
        events[1].body = json!({"k": [1, 3]});
        assert!(matches!(
            replay(&events),
            Err(ProtocolError::DigestMismatch { seq: 1 })
        ));

        let mut events = sample_events();
        events[1].seq = 2;
        assert!(matches!(
            replay(&events),
            Err(ProtocolError::Sequence { index: 1, seq: 2 })
        ));

        let mut events = sample_events();
        events.swap(0, 1);
        events[0].seq = 0;
        events[1].seq = 1;
        assert!(replay(&events).is_err());

        // A digest recomputed with the right seq but out-of-order kind fails the phase check.
        let events = vec![LedgerEvent::new(0, EventKind::OwnerKey, json!({})).unwrap()];
        assert!(matches!(
            replay(&events),
            Err(ProtocolError::PhaseViolation { .. })
        ));

        // Floats are rejected.
        assert!(LedgerEvent::new(0, EventKind::Genesis, json!({"f": 0.5})).is_err());
    }

    /// Each body is within its kind's cap, and FAULT is exempt from the
    /// ledger budget.
    #[test]
    fn per_kind_caps_and_fault_exemption() {
        // `{"s":"..."}` is 8 bytes plus the filler.
        let filler = |n: usize| json!({ "s": "x".repeat(n) });
        let genesis = |n: usize| LedgerEvent::new(0, EventKind::Genesis, filler(n)).unwrap();
        let out = replay(&[genesis(MAX_BOOT_BODY_BYTES - 8)]).unwrap();
        assert_eq!(out.ledger_bytes as usize, MAX_BOOT_BODY_BYTES);
        let e = replay(&[genesis(MAX_BOOT_BODY_BYTES - 7)])
            .unwrap_err()
            .to_string();
        assert_eq!(e, "GENESIS body is 4097 bytes, limit is 4096");
        // A FAULT counts in no budget, only against its event cap.
        let events = vec![
            genesis(8),
            LedgerEvent::new(1, EventKind::Fault, filler(512 * 1024)).unwrap(),
        ];
        let out = replay(&events).unwrap();
        assert_eq!(out.phase, Phase::Faulted);
        assert_eq!(out.ledger_bytes, 16);
        // The caps, in ledger order.
        let caps: Vec<usize> = EventKind::ALL.iter().map(|k| k.max_body_bytes()).collect();
        assert_eq!(
            caps,
            [
                4096,
                4096,
                4096,
                4096,
                769 * 1024,
                4096,
                1024 * 1024,
                4096 + 7 * 2048,
                1024 * 1024
            ]
        );
        assert!(caps[..8].iter().sum::<usize>() <= MAX_LEDGER_BYTES);
        for k in EventKind::ALL {
            k.check_body_len(k.max_body_bytes()).unwrap();
            let e = k.check_body_len(k.max_body_bytes() + 1).unwrap_err();
            assert!(e.to_string().starts_with(&format!("{k} body is ")), "{e}");
        }
    }

    #[test]
    fn body_size_limit() {
        let big = "x".repeat(MAX_EVENT_BODY_BYTES);
        assert!(matches!(
            event_digest(0, EventKind::Genesis, &json!({ "s": big })),
            Err(ProtocolError::SizeLimit { .. })
        ));
    }
}
