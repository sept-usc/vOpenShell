// SPDX-License-Identifier: Apache-2.0

//! The in-memory ledger mirrored into PCR 8.
//!
//! `append` order:
//! 1. refuse if the ledger is poisoned;
//! 2. `kind.may_be_written_by(writer)`, `phase.next(kind)` and the cap on
//!    the number of events;
//! 3. parse the body with `EventBody::from_event` (unknown fields, floats,
//!    a second encoding of the body such as a struct sent as an array of its
//!    fields, and the rules each body has on its own), then the rules only
//!    attestd checks:
//!    - GENESIS: platform equals the backend's;
//!    - OWNER_KEY: the key is the canonical encoding of its point
//!      ([`ensure_canonical_key`]);
//!    - ADMIT: the provisioning certificate GATEWAY_READY records is still
//!      valid by attestd's clock (the host influences the guest clock, so
//!      this bound relies on it), and every caller key is the canonical
//!      encoding of its point;
//!    - READBACK: `live` is normalized (containers sorted by ID);
//!    - FAULT: the body's `writer` is the authenticated writer;
//! 4. every rule that relates the event to earlier events, through
//!    [`LedgerTracker`], the one implementation the verifier and the guest
//!    share (see `vopenshell_protocol::tracker`): for ADMIT the boot, the
//!    OWNER_KEY access mode, the owner signature (`verify_strict`) and
//!    well-formed non-weak caller keys (the owner key among them if it is
//!    listed); for
//!    READBACK the admitted
//!    sandbox running IMAGE's image ID, its routes and workspace root, the
//!    bound the sandbox can need, and a `live` whose units and containers
//!    run and whose containers are exactly the sandbox's workload and
//!    supervisor; for CLOSED the sandbox state and global settings READBACK
//!    recorded; each kind's body cap and [`MAX_LEDGER_BYTES`] of bodies
//!    (FAULT exempt). The tracker comes from
//!    `vopenshell_policy_check::ledger_tracker`, which decides from the
//!    admitted policy whether READBACK must record a workspace root. It
//!    runs on a copy that replaces the ledger's only once the event is
//!    recorded;
//! 5. store the typed body re-serialized (so the ledger holds exactly what
//!    verifiers parse), compute the event digest, extend PCR 8 through the
//!    platform, and require the read-back to equal
//!    `pcr_extend(old_head, digest)`. Only then is the event recorded.
//!
//! GENESIS and OWNER_KEY can only be written by [`Writer::Attestd`], which
//! is never assigned to a socket peer; ENDPOINT_KEY only by the endpoint;
//! GATEWAY_READY, ADMIT, IMAGE, READBACK and CLOSED only by the controller;
//! FAULT by any writer, naming itself. The ledger is linear: ADMIT is
//! accepted only right after GATEWAY_READY, so a boot records exactly one
//! deployment, and a second ADMIT is refused in every later phase. CLOSED
//! is how the controller reports that the closing step is done (the
//! provisioning identity destroyed and the barrier probed); after it only
//! FAULT may follow, and FAULT is terminal.
//!
//! A read-back mismatch, or an extend failure after which PCR 8 matches
//! neither the old nor the new head, poisons the ledger: every later
//! operation fails and the daemon exits.
//!
//! [`MAX_LEDGER_BYTES`]: vopenshell_protocol::ledger::MAX_LEDGER_BYTES

use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::VerifyingKey;
use serde_json::Value;
use vopenshell_protocol::ledger::{LEDGER_INITIAL, MAX_LEDGER_EVENTS};
use vopenshell_protocol::{
    AccessMode, AppendResponse, BootId, Digest32, EventBody, EventKind, LedgerEvent, LedgerTracker,
    LiveMask, Phase, Writer, event_digest, pcr_extend,
};

use crate::error::AttestdError;
use crate::platform::AttestationPlatform;

/// Reads the current Unix time in whole seconds; `None` if the clock cannot
/// be read.
pub type Clock = fn() -> Option<u64>;

/// The system clock (`None` before the Unix epoch). On a CVM the host
/// influences it.
pub fn system_clock() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

/// Refuses `bytes` unless they are the canonical encoding of the Ed25519
/// point they decode to. `what` names the key in the error.
///
/// `vopenshell_protocol::keys::parse_public_key`, which every component
/// runs (attestd too, through `EventBody::from_event` and the ledger
/// tracker), makes the same check. attestd repeats it here as defense in
/// depth at the in-CVM gate, so the ledger never records a second encoding
/// of a key (which would count one caller twice and give it a second
/// identity toward the endpoint's per-key limits) even if the shared check
/// regressed. ed25519-dalek keeps the given bytes, so the check re-encodes
/// the decoded point rather than comparing the stored bytes.
pub fn ensure_canonical_key(what: &str, bytes: &[u8]) -> Result<(), String> {
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| format!("{what} must be 32 bytes, got {}", bytes.len()))?;
    let key = VerifyingKey::from_bytes(&arr)
        .map_err(|_| format!("{what} is not a valid Ed25519 public key"))?;
    if key.to_edwards().compress().to_bytes() != arr {
        return Err(format!("{what} is not canonically encoded"));
    }
    Ok(())
}

/// The ledger.
#[derive(Debug, Clone)]
pub struct Ledger {
    events: Vec<LedgerEvent>,
    head: Digest32,
    tracker: LedgerTracker,
    clock: Clock,
    poisoned: Option<String>,
}

impl Default for Ledger {
    fn default() -> Self {
        Self::new()
    }
}

impl Ledger {
    /// An empty ledger (head = zero, phase Empty) on the system clock.
    pub fn new() -> Self {
        Self {
            events: Vec::new(),
            head: LEDGER_INITIAL,
            tracker: vopenshell_policy_check::ledger_tracker(),
            clock: system_clock,
            poisoned: None,
        }
    }

    /// The same ledger reading the time from `clock` (tests).
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    /// Appends an event (see module docs).
    pub fn append(
        &mut self,
        platform: &dyn AttestationPlatform,
        writer: Writer,
        kind: EventKind,
        body: Value,
    ) -> Result<AppendResponse, AttestdError> {
        self.check_usable()?;
        if !kind.may_be_written_by(writer) {
            return Err(AttestdError::rejected(format!(
                "{writer} may not append {kind}"
            )));
        }
        self.tracker
            .phase()
            .next(kind)
            .map_err(AttestdError::rejected)?;
        if self.events.len() >= MAX_LEDGER_EVENTS {
            return Err(AttestdError::rejected("ledger is full"));
        }
        let typed = EventBody::from_event(kind, &body).map_err(AttestdError::rejected)?;
        let typed = self.check_context(platform, writer, typed)?;
        let mut tracker = self.tracker.clone();
        tracker.apply(&typed).map_err(AttestdError::rejected)?;
        let normalized = typed.to_value().map_err(AttestdError::rejected)?;
        // The stored body must parse back to the same typed value.
        let reparsed = EventBody::from_event(kind, &normalized).map_err(AttestdError::rejected)?;
        if reparsed != typed {
            return Err(AttestdError::rejected("body does not round-trip"));
        }
        let seq = self.events.len() as u64;
        let digest = event_digest(seq, kind, &normalized).map_err(AttestdError::rejected)?;
        let expected = pcr_extend(&self.head, &digest);

        match platform.extend_ledger_pcr(&digest) {
            Ok(read_back) if read_back == expected => {}
            Ok(read_back) => {
                return Err(self.poison(format!(
                    "PCR 8 read-back {read_back} after {kind} does not equal the expected head {expected}"
                )));
            }
            Err(e) => match platform.read_ledger_pcr() {
                Ok(now) if now == self.head => {
                    return Err(AttestdError::platform(format!(
                        "PCR 8 extend for {kind} failed (PCR 8 unchanged): {e:#}"
                    )));
                }
                Ok(now) if now == expected => {
                    tracing::warn!(%kind, error = %format!("{e:#}"),
                        "PCR 8 extend reported an error but PCR 8 holds the new head; recording the event");
                }
                Ok(now) => {
                    return Err(self.poison(format!(
                        "PCR 8 extend for {kind} failed and PCR 8 is now {now}, neither the old nor the new head: {e:#}"
                    )));
                }
                Err(e2) => {
                    return Err(self.poison(format!(
                        "PCR 8 extend for {kind} failed ({e:#}) and PCR 8 cannot be read ({e2:#})"
                    )));
                }
            },
        }

        self.tracker = tracker;
        self.events.push(LedgerEvent {
            seq,
            kind,
            body: normalized,
            digest,
        });
        self.head = expected;
        tracing::info!(seq, %kind, %writer, head = %expected, "ledger event appended");
        Ok(AppendResponse {
            ok: true,
            seq,
            head: expected,
        })
    }

    fn check_usable(&self) -> Result<(), AttestdError> {
        match &self.poisoned {
            Some(reason) => Err(AttestdError::fatal(format!("ledger is poisoned: {reason}"))),
            None => Ok(()),
        }
    }

    /// Marks the ledger unusable and returns the matching fatal error.
    pub fn poison(&mut self, reason: String) -> AttestdError {
        tracing::error!(%reason, "FAULT: ledger poisoned");
        if self.poisoned.is_none() {
            self.poisoned = Some(reason.clone());
        }
        AttestdError::Fatal(reason)
    }

    /// The poison reason, if any.
    pub fn poisoned(&self) -> Option<&str> {
        self.poisoned.as_deref()
    }

    /// Fails with a fatal error if the ledger is poisoned.
    pub fn ensure_usable(&self) -> Result<(), AttestdError> {
        self.check_usable()
    }

    /// The rules only attestd can check (see the module docs); everything
    /// else is the tracker's.
    fn check_context(
        &self,
        platform: &dyn AttestationPlatform,
        writer: Writer,
        typed: EventBody,
    ) -> Result<EventBody, AttestdError> {
        Ok(match typed {
            EventBody::Genesis(b) => {
                if b.platform != platform.kind() {
                    return Err(AttestdError::rejected(format!(
                        "GENESIS platform {} does not match the backend {}",
                        b.platform,
                        platform.kind()
                    )));
                }
                EventBody::Genesis(b)
            }
            EventBody::OwnerKey(b) => {
                ensure_canonical_key("owner key", b.owner_pubkey_b64.as_slice())
                    .map_err(|e| AttestdError::rejected(format!("OWNER_KEY refused: {e}")))?;
                EventBody::OwnerKey(b)
            }
            EventBody::Admit(b) => {
                let now = (self.clock)().ok_or_else(|| {
                    AttestdError::rejected("ADMIT refused: the system clock cannot be read")
                })?;
                self.tracker
                    .check_provision_cert(now)
                    .map_err(AttestdError::rejected)?;
                for c in &b.request.callers {
                    ensure_canonical_key("caller key", c.as_slice())
                        .map_err(|e| AttestdError::rejected(format!("ADMIT refused: {e}")))?;
                }
                EventBody::Admit(b)
            }
            EventBody::Readback(mut b) => {
                b.live.normalize();
                EventBody::Readback(b)
            }
            EventBody::Fault(b) => {
                if b.writer != writer {
                    return Err(AttestdError::rejected(format!(
                        "FAULT body names writer {} but the request came from {writer}",
                        b.writer
                    )));
                }
                EventBody::Fault(b)
            }
            other @ (EventBody::EndpointKey(_)
            | EventBody::GatewayReady(_)
            | EventBody::Image(_)
            | EventBody::Closed(_)) => other,
        })
    }

    /// The ledger tracker after the last recorded event.
    pub fn tracker(&self) -> &LedgerTracker {
        &self.tracker
    }

    /// The ledger's part of the `live` mask ([`LedgerTracker::live_mask`]):
    /// the admitted sandbox and the image ID IMAGE records for it, once
    /// both are recorded. The pinned supervisor image comes from attestd's
    /// configuration ([`crate::live::LiveCollector`]).
    pub fn live_mask(&self) -> LiveMask {
        self.tracker.live_mask()
    }

    /// All events.
    pub fn events(&self) -> &[LedgerEvent] {
        &self.events
    }

    /// Current head.
    pub fn head(&self) -> Digest32 {
        self.head
    }

    /// Current phase.
    pub fn phase(&self) -> Phase {
        self.tracker.phase()
    }

    /// Number of events.
    pub fn len(&self) -> u64 {
        self.events.len() as u64
    }

    /// True if no events.
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// Boot ID from GENESIS, once recorded.
    pub fn boot_id(&self) -> Option<BootId> {
        self.tracker.boot_id()
    }

    /// Access mode from OWNER_KEY, once recorded.
    pub fn access(&self) -> Option<AccessMode> {
        self.tracker.access()
    }

    /// The ENDPOINT_KEY SPKI hash, once recorded.
    pub fn endpoint_spki_sha256(&self) -> Option<Digest32> {
        self.tracker.endpoint_spki_sha256()
    }

    /// The OWNER_KEY public key, once recorded.
    pub fn owner_pubkey(&self) -> Option<[u8; 32]> {
        self.tracker.owner_pubkey()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::platform::mock::MockPlatform;
    use crate::testutil::{
        self, ScriptedPlatform, admit_for, body_for, caller_key, closed_body, container_id, fault,
        finish_deployment, image_body, image_id_for, ledger_bodies, live_entry, public_b64,
        readback_body, request, sample_request, upload, writer_for,
    };
    use ed25519_dalek::SigningKey;
    use serde_json::json;
    use std::collections::BTreeMap;
    use vopenshell_policy_check::parse_ledger;
    use vopenshell_protocol::events::MAX_FAULT_REASON_BYTES;
    use vopenshell_protocol::live::UNKNOWN_IMAGE_ID;
    use vopenshell_protocol::{
        Base64Bytes, ContainerRole, DeployRequest, EventKind as K, Platform, canonical_bytes,
        replay, sha256,
    };

    const WRITERS: [Writer; 3] = [Writer::Attestd, Writer::Endpoint, Writer::Controller];

    fn rejected(r: Result<AppendResponse, AttestdError>) -> String {
        match r {
            Err(AttestdError::Rejected(m)) => m,
            other => panic!("expected a rejection, got {other:?}"),
        }
    }

    /// Appends `body` as `writer` and expects a refusal that contains
    /// `want`, with nothing recorded: the same events, head, tracker and
    /// PCR 8.
    fn refused_from(
        l: &mut Ledger,
        p: &dyn AttestationPlatform,
        writer: Writer,
        kind: K,
        body: Value,
        want: &str,
    ) {
        let before = (l.len(), l.head(), l.tracker().clone());
        let m = rejected(l.append(p, writer, kind, body));
        assert!(
            m.contains(want),
            "{kind} by {writer}: want {want:?} in {m:?}"
        );
        assert_eq!((l.len(), l.head(), l.tracker().clone()), before);
        assert_eq!(p.read_ledger_pcr().unwrap(), l.head());
    }

    /// [`refused_from`] as the writer of `kind`.
    fn refused(l: &mut Ledger, p: &dyn AttestationPlatform, kind: K, body: Value, want: &str) {
        refused_from(l, p, writer_for(kind), kind, body, want);
    }

    fn ok(l: &mut Ledger, p: &dyn AttestationPlatform, kind: K, body: Value) {
        if let Err(e) = l.append(p, writer_for(kind), kind, body) {
            panic!("{kind} refused: {e}");
        }
    }

    /// The ledger replays, as a verifier replays it, to the tracker attestd
    /// keeps, and PCR 8 holds its head.
    fn replays(l: &Ledger, p: &dyn AttestationPlatform) {
        let parsed = parse_ledger(l.events()).unwrap();
        assert_eq!(&parsed.tracker, l.tracker());
        assert_eq!(parsed.outcome.head, l.head());
        assert_eq!(parsed.outcome.len, l.len());
        assert_eq!(p.read_ledger_pcr().unwrap(), l.head());
    }

    /// A non-canonical encoding of a point that is not of small order:
    /// `y + p` for a small `y` (the decoder reduces it). Small-order points
    /// have other `y` values.
    pub(crate) fn non_canonical_key() -> [u8; 32] {
        for y in 2u8..19 {
            let mut b = [0xffu8; 32];
            b[0] = 0xed + y;
            b[31] = 0x7f;
            if let Ok(k) = VerifyingKey::from_bytes(&b)
                && !k.is_weak()
            {
                assert_ne!(k.to_edwards().compress().to_bytes(), b);
                return b;
            }
        }
        panic!("no non-canonical test key found");
    }

    #[test]
    fn canonical_keys() {
        let owner = testutil::owner_key().verifying_key().to_bytes();
        ensure_canonical_key("owner key", &owner).unwrap();
        let e = ensure_canonical_key("caller key", &non_canonical_key()).unwrap_err();
        assert!(e.contains("caller key is not canonically encoded"), "{e}");
        // ed25519-dalek keeps the given bytes, so the stored encoding alone
        // cannot show this.
        let k = VerifyingKey::from_bytes(&non_canonical_key()).unwrap();
        assert_eq!(k.to_bytes(), non_canonical_key());
        assert!(ensure_canonical_key("owner key", &[1; 31]).is_err());
        // Not a point: some y has no x on the curve.
        let not_a_point = (0u8..=255)
            .map(|b| [b; 32])
            .find(|k| VerifyingKey::from_bytes(k).is_err())
            .unwrap();
        let e = ensure_canonical_key("owner key", &not_a_point).unwrap_err();
        assert!(e.contains("not a valid"), "{e}");
    }

    #[test]
    fn deployment_matches_replay_and_pcr() {
        let p = MockPlatform::new(None).unwrap();
        let owner = testutil::owner_key();
        let mut l = testutil::closed_ledger(&p, &owner, AccessMode::Restricted);
        assert_eq!(l.phase(), Phase::Closed);
        assert_eq!(l.len(), 8);
        let out = replay(l.events()).unwrap();
        assert_eq!(out.head, l.head());
        assert_eq!(out.phase, Phase::Closed);
        assert_eq!(out.len, 8);
        replays(&l, &p);
        // Every stored body parses (as the verifier will).
        for ev in l.events() {
            EventBody::from_ledger_event(ev).unwrap();
        }
        assert_eq!(l.access(), Some(AccessMode::Restricted));
        assert_eq!(l.owner_pubkey(), Some(owner.verifying_key().to_bytes()));
        assert_eq!(l.endpoint_spki_sha256(), Some(testutil::spki_hash()));
        assert_eq!(l.boot_id(), Some(testutil::BOOT_ID));
        let t = l.tracker();
        assert!(t.is_closed() && !t.deploy_open());
        assert_eq!(t.serving_sandbox().map(|s| s.name.as_str()), Some("demo"));
        // The ledger's part of the live mask: the sandbox and the image ID
        // IMAGE recorded for it.
        let mask = l.live_mask();
        assert_eq!(mask.supervisor_image_id, None);
        assert_eq!(
            mask.sandbox_images,
            BTreeMap::from([(
                "demo".to_string(),
                image_id_for(&sample_request(AccessMode::Restricted))
            )])
        );

        // After CLOSED nothing but FAULT, each kind from the writer allowed
        // to write it.
        for kind in K::ALL {
            if kind != K::Fault {
                refused(
                    &mut l,
                    &p,
                    kind,
                    body_for(kind, &owner),
                    "not allowed in phase closed",
                );
            }
        }
        // A FAULT after CLOSED still ends the boot: nothing serves.
        let r = l
            .append(&p, Writer::Endpoint, K::Fault, fault(Writer::Endpoint))
            .unwrap();
        assert_eq!(r.seq, 8);
        assert_eq!(l.phase(), Phase::Faulted);
        let t = l.tracker();
        assert!(t.serving_sandbox().is_none() && !t.deploy_open());
        // FAULT is terminal.
        for kind in K::ALL {
            refused(
                &mut l,
                &p,
                kind,
                body_for(kind, &owner),
                "not allowed in phase faulted",
            );
        }
        replays(&l, &p);
    }

    #[test]
    fn a_boot_admits_one_deployment() {
        let p = MockPlatform::new(None).unwrap();
        let owner = testutil::owner_key();
        let mut l = testutil::gateway_ready_ledger(&p, &owner, AccessMode::Restricted);
        let req = sample_request(AccessMode::Restricted);
        let first = admit_for(&owner, req.clone());
        // Another request of this boot, validly signed by the owner: on its
        // own it would be admitted.
        let mut other = request(AccessMode::Restricted, upload());
        other.sandbox.name = "other".into();
        let other = admit_for(&owner, other);
        let p2 = MockPlatform::new(None).unwrap();
        let mut alone = testutil::gateway_ready_ledger(&p2, &owner, AccessMode::Restricted);
        ok(&mut alone, &p2, K::Admit, other.clone());

        ok(&mut l, &p, K::Admit, first.clone());
        assert!(!l.tracker().deploy_open());
        // A second ADMIT, the first request replayed or the other one, is
        // refused at append in every later phase, with nothing recorded.
        let rest = [
            (K::Image, image_body(&req)),
            (K::Readback, readback_body(&req)),
            (K::Closed, closed_body(&req)),
            (K::Fault, fault(Writer::Controller)),
        ];
        for (kind, body) in rest {
            let want = format!("ADMIT is not allowed in phase {}", l.phase());
            for again in [&first, &other] {
                refused(&mut l, &p, K::Admit, again.clone(), &want);
            }
            ok(&mut l, &p, kind, body);
        }
        for again in [&first, &other] {
            refused(
                &mut l,
                &p,
                K::Admit,
                again.clone(),
                "ADMIT is not allowed in phase faulted",
            );
        }
        // A boot that faulted before ADMIT admits nothing either.
        let p3 = MockPlatform::new(None).unwrap();
        let mut faulted = testutil::gateway_ready_ledger(&p3, &owner, AccessMode::Restricted);
        ok(&mut faulted, &p3, K::Fault, fault(Writer::Controller));
        refused(
            &mut faulted,
            &p3,
            K::Admit,
            first,
            "ADMIT is not allowed in phase faulted",
        );
        replays(&l, &p);
    }

    #[test]
    fn events_are_accepted_only_in_ledger_order() {
        let p = MockPlatform::new(None).unwrap();
        let owner = testutil::owner_key();
        let mut l = testutil::new_ledger();
        // In every phase, only the next event of the ledger and (after
        // GENESIS) FAULT are accepted: GENESIS and OWNER_KEY once, ADMIT
        // only after GATEWAY_READY (which waits for ENDPOINT_KEY), IMAGE,
        // READBACK and CLOSED only in this order.
        for (kind, body) in ledger_bodies(&owner, &sample_request(AccessMode::Restricted)) {
            let phase = l.phase();
            for other in K::ALL {
                if other == kind || (other == K::Fault && phase != Phase::Empty) {
                    continue;
                }
                refused(
                    &mut l,
                    &p,
                    other,
                    body_for(other, &owner),
                    &format!("{other} is not allowed in phase {phase}"),
                );
            }
            ok(&mut l, &p, kind, body);
        }
        assert_eq!(l.phase(), Phase::Closed);
        replays(&l, &p);
    }

    #[test]
    fn any_writer_may_fault_in_every_phase_after_genesis() {
        let owner = testutil::owner_key();
        let bodies = ledger_bodies(&owner, &sample_request(AccessMode::Restricted));
        for n in 1..=bodies.len() {
            for w in WRITERS {
                let p = MockPlatform::new(None).unwrap();
                let mut l = testutil::new_ledger();
                for (kind, body) in bodies.iter().take(n) {
                    ok(&mut l, &p, *kind, body.clone());
                }
                // The body names the writer that sends it.
                let other = WRITERS.into_iter().find(|o| *o != w).unwrap();
                refused_from(&mut l, &p, w, K::Fault, fault(other), "names writer");
                let r = l.append(&p, w, K::Fault, fault(w)).unwrap();
                assert_eq!(r.seq, n as u64);
                assert_eq!(l.phase(), Phase::Faulted);
                let t = l.tracker();
                assert!(t.is_faulted() && !t.deploy_open());
                assert!(t.serving_sandbox().is_none() && t.callers().is_empty());
                replays(&l, &p);
            }
        }
    }

    #[test]
    fn writers_are_enforced() {
        let p = MockPlatform::new(None).unwrap();
        let owner = testutil::owner_key();
        let mut l = testutil::new_ledger();
        // Each event, in the phase that accepts it, is refused from every
        // writer but its own: GENESIS and OWNER_KEY only from attestd (never
        // a socket peer), ENDPOINT_KEY only from the endpoint, GATEWAY_READY,
        // ADMIT, IMAGE, READBACK and CLOSED only from the controller.
        for (kind, body) in ledger_bodies(&owner, &sample_request(AccessMode::Restricted)) {
            let own = writer_for(kind);
            for w in WRITERS.into_iter().filter(|w| *w != own) {
                refused_from(
                    &mut l,
                    &p,
                    w,
                    kind,
                    body.clone(),
                    &format!("{w} may not append {kind}"),
                );
            }
            l.append(&p, own, kind, body).unwrap();
        }
        // FAULT: a short, non-blank reason.
        for reason in [" ".to_string(), "x".repeat(MAX_FAULT_REASON_BYTES + 1)] {
            refused_from(
                &mut l,
                &p,
                Writer::Endpoint,
                K::Fault,
                json!({"writer": "endpoint", "reason": reason}),
                "reason",
            );
        }
        l.append(&p, Writer::Endpoint, K::Fault, fault(Writer::Endpoint))
            .unwrap();
        replays(&l, &p);
    }

    #[test]
    fn admit_rules() {
        let p = MockPlatform::new(None).unwrap();
        let owner = testutil::owner_key();
        let mut l = testutil::gateway_ready_ledger(&p, &owner, AccessMode::Restricted);
        let req = || sample_request(AccessMode::Restricted);
        let admit = |r: DeployRequest| admit_for(&owner, r);

        // Signed by another key.
        let other = SigningKey::from_bytes(&[9u8; 32]);
        refused(
            &mut l,
            &p,
            K::Admit,
            admit_for(&other, req()),
            "does not verify",
        );
        // Another access mode (validly signed by the owner).
        refused(
            &mut l,
            &p,
            K::Admit,
            admit(sample_request(AccessMode::Public)),
            "access mode public",
        );
        // Another boot.
        let mut r = req();
        r.boot_id = BootId([0x99; 16]);
        refused(&mut l, &p, K::Admit, admit(r), "another boot");
        // Earlier request versions, validly signed (format 4 included).
        for v in [3, 4] {
            let mut r = req();
            r.version = v;
            refused(
                &mut l,
                &p,
                K::Admit,
                admit(r),
                &format!("unsupported version {v}"),
            );
        }
        // A signature over a different request.
        let mut v = admit(req());
        let mut r = req();
        r.sandbox.services[0].port = 9090;
        v["request"] = serde_json::to_value(&r).unwrap();
        v["request_sha256"] = json!(r.digest().unwrap());
        refused(&mut l, &p, K::Admit, v, "does not verify");
        // request_sha256 mismatch.
        let mut v = admit(req());
        v["request_sha256"] = json!(Digest32::ZERO);
        refused(&mut l, &p, K::Admit, v, "request_sha256");
        // Unknown fields, at the top and in the request.
        let mut v = admit(req());
        v["extra"] = json!(1);
        refused(&mut l, &p, K::Admit, v, "unknown field");
        let mut v = admit(req());
        v["request"]["extra"] = json!(1);
        refused(&mut l, &p, K::Admit, v, "unknown field");
        // A non-canonical signature encoding (s >= L) is refused by
        // verify_strict.
        let mut v = admit(req());
        let mut sig = Base64Bytes::from_b64(v["signature_b64"].as_str().unwrap())
            .unwrap()
            .into_inner();
        sig[63] |= 0xf0;
        v["signature_b64"] = json!(Base64Bytes::new(sig));
        refused(&mut l, &p, K::Admit, v, "does not verify");
        // Caller keys: none (restricted needs one), weak, non-canonical,
        // short, duplicate.
        let with_callers = |callers: Vec<Vec<u8>>| {
            let mut r = req();
            r.callers = callers.into_iter().map(Base64Bytes::new).collect();
            admit(r)
        };
        let mut weak = [0u8; 32];
        weak[0] = 1;
        let c1 = caller_key(1).verifying_key().to_bytes().to_vec();
        for (callers, want) in [
            (vec![], "restricted mode needs at least one caller"),
            (vec![weak.to_vec()], "weak"),
            (
                vec![non_canonical_key().to_vec()],
                "not canonically encoded",
            ),
            (vec![vec![1; 31]], "32 bytes"),
            (vec![c1.clone(), c1.clone()], "duplicate caller key"),
        ] {
            refused(&mut l, &p, K::Admit, with_callers(callers), want);
        }
        assert_eq!(l.phase(), Phase::GatewayReady);

        // Public mode takes no callers.
        let p2 = MockPlatform::new(None).unwrap();
        let mut public = testutil::gateway_ready_ledger(&p2, &owner, AccessMode::Public);
        let mut r = sample_request(AccessMode::Public);
        r.callers = vec![public_b64(&caller_key(1))];
        refused(&mut public, &p2, K::Admit, admit(r), "takes no callers");

        // A restricted deployment whose one caller is not the owner.
        let mut r = req();
        r.callers = vec![public_b64(&caller_key(1))];
        ok(&mut l, &p, K::Admit, admit(r.clone()));
        assert_eq!(l.phase(), Phase::Admitted);
        // The callers become effective only once CLOSED is recorded.
        assert!(l.tracker().callers().is_empty());
        finish_deployment(&p, &mut l, &r);
        assert_eq!(
            l.tracker().callers(),
            vec![caller_key(1).verifying_key().to_bytes()]
        );
        assert!(
            !l.tracker()
                .call_key_allowed(&owner.verifying_key().to_bytes()),
            "the owner key, not listed, may not call"
        );
        replays(&l, &p);
    }

    #[test]
    fn admit_after_the_provisioning_certificate_expired_is_refused() {
        fn expired() -> Option<u64> {
            Some(testutil::NOT_AFTER)
        }
        fn unreadable() -> Option<u64> {
            None
        }
        let p = MockPlatform::new(None).unwrap();
        let owner = testutil::owner_key();
        let start = testutil::gateway_ready_ledger(&p, &owner, AccessMode::Restricted);
        let req = sample_request(AccessMode::Restricted);
        let mut l = start.clone().with_clock(expired);
        refused(
            &mut l,
            &p,
            K::Admit,
            admit_for(&owner, req.clone()),
            "expired",
        );
        let mut l = start.clone().with_clock(unreadable);
        refused(
            &mut l,
            &p,
            K::Admit,
            admit_for(&owner, req.clone()),
            "clock",
        );
        // Only ADMIT is bound to the certificate: a deployment admitted in
        // time can still be read back and closed.
        let mut l = start;
        ok(&mut l, &p, K::Admit, admit_for(&owner, req.clone()));
        let mut l = l.with_clock(expired);
        finish_deployment(&p, &mut l, &req);
        assert!(l.tracker().is_closed());
    }

    #[test]
    fn image_bindings() {
        let owner = testutil::owner_key();
        let other_id = format!("sha256:{}", "9".repeat(64));
        let p = MockPlatform::new(None).unwrap();
        let mut l = testutil::gateway_ready_ledger(&p, &owner, AccessMode::Restricted);
        let req = request(AccessMode::Restricted, upload());
        ok(&mut l, &p, K::Admit, admit_for(&owner, req.clone()));
        let pinned = image_id_for(&req);
        for bad in [
            UNKNOWN_IMAGE_ID.to_string(),
            format!("sha256:{}", "8".repeat(63)),
        ] {
            refused(
                &mut l,
                &p,
                K::Image,
                json!({"image_id": bad, "repo_digests": []}),
                "image_id must be sha256",
            );
        }
        ok(&mut l, &p, K::Image, image_body(&req));
        assert_eq!(
            l.live_mask().sandbox_images,
            BTreeMap::from([("demo".to_string(), pinned)])
        );
        replays(&l, &p);

        // An upload: the image ID of the loaded tar, of the sha256 form.
        let p = MockPlatform::new(None).unwrap();
        let mut l = testutil::gateway_ready_ledger(&p, &owner, AccessMode::Restricted);
        let req = sample_request(AccessMode::Restricted);
        ok(&mut l, &p, K::Admit, admit_for(&owner, req));
        refused(
            &mut l,
            &p,
            K::Image,
            json!({"image_id": UNKNOWN_IMAGE_ID, "repo_digests": []}),
            "image_id must be sha256",
        );
        ok(
            &mut l,
            &p,
            K::Image,
            json!({"image_id": other_id, "repo_digests": []}),
        );
        replays(&l, &p);
    }

    #[test]
    fn readback_bindings() {
        let p = MockPlatform::new(None).unwrap();
        let owner = testutil::owner_key();
        let mut l = testutil::gateway_ready_ledger(&p, &owner, AccessMode::Public);
        let req = sample_request(AccessMode::Public);
        ok(&mut l, &p, K::Admit, admit_for(&owner, req.clone()));
        ok(&mut l, &p, K::Image, image_body(&req));
        let rb = readback_body(&req);

        // The admitted sandbox, running IMAGE's image ID, with exactly its
        // routes and its workspace root.
        let mut v = rb.clone();
        v["sandbox"]["sandbox"] = json!("other");
        refused(
            &mut l,
            &p,
            K::Readback,
            v,
            "not of the admitted sandbox demo",
        );
        let mut v = rb.clone();
        v["sandbox"]["workload"]["image_id"] = json!(format!("sha256:{}", "9".repeat(64)));
        refused(&mut l, &p, K::Readback, v, "not the IMAGE record");
        let mut v = rb.clone();
        v["sandbox"]["services"] = json!([]);
        refused(&mut l, &p, K::Readback, v, "not the admitted routes");
        let mut v = rb.clone();
        v["sandbox"]["services"][0]["target_port"] = json!(9090);
        refused(&mut l, &p, K::Readback, v, "not the admitted routes");
        let mut v = rb.clone();
        v["sandbox"]
            .as_object_mut()
            .unwrap()
            .remove("workspace_root");
        refused(&mut l, &p, K::Readback, v, "has no workspace root");
        // Every critical unit runs.
        for (unit, bad, want) in [
            ("dockerd", "", "dockerd is not running"),
            ("openshell_gateway", "", "openshell_gateway is not running"),
            ("vopenshell_guest", "", "vopenshell_guest is not running"),
            ("dockerd", "not-an-id", "malformed"),
        ] {
            let mut v = rb.clone();
            v["live"]["units"][unit] = json!(bad);
            refused(&mut l, &p, K::Readback, v, want);
        }
        // Every container runs, and the containers are exactly the
        // sandbox's workload and supervisor, each shown with its role,
        // owner and image.
        let at = |id: &str| {
            rb["live"]["containers"]
                .as_array()
                .unwrap()
                .iter()
                .position(|c| c["id"] == id)
                .unwrap()
        };
        let w = at(&testutil::workload_container());
        let s = at(&testutil::supervisor_container());
        let mut v = rb.clone();
        v["live"]["containers"][s]["running"] = json!(false);
        refused(&mut l, &p, K::Readback, v, "is not running");
        let mut v = rb.clone();
        v["live"]["containers"].as_array_mut().unwrap().push(
            serde_json::to_value(live_entry(
                &container_id(0xdead),
                ContainerRole::Unknown,
                "",
                UNKNOWN_IMAGE_ID,
            ))
            .unwrap(),
        );
        refused(&mut l, &p, K::Readback, v, "unaccounted");
        let mut v = rb.clone();
        v["live"]["containers"].as_array_mut().unwrap().remove(w);
        refused(&mut l, &p, K::Readback, v, "missing");
        let mut v = rb.clone();
        v["live"]["containers"][w]["role"] = json!("unknown");
        v["live"]["containers"][w]["owner"] = json!("");
        v["live"]["containers"][w]["image_id"] = json!(UNKNOWN_IMAGE_ID);
        refused(&mut l, &p, K::Readback, v, "is shown as unknown");
        let mut v = rb.clone();
        v["live"]["containers"][w]["image_id"] = json!(format!("sha256:{}", "9".repeat(64)));
        refused(&mut l, &p, K::Readback, v, "expected workload");
        let mut v = rb.clone();
        v["live"]["containers"][w]["owner"] = json!("other");
        refused(&mut l, &p, K::Readback, v, "expected workload");
        let mut v = rb.clone();
        v["live"]["containers"][s]["role"] = json!("workload");
        refused(&mut l, &p, K::Readback, v, "expected supervisor");
        // The live record in any order is normalized (sorted by ID).
        let mut v = rb.clone();
        v["live"]["containers"].as_array_mut().unwrap().reverse();
        ok(&mut l, &p, K::Readback, v);
        let stored = &l.events().last().unwrap().body["live"]["containers"];
        let ids: Vec<&str> = stored
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["id"].as_str().unwrap())
            .collect();
        let mut sorted = ids.clone();
        sorted.sort_unstable();
        assert_eq!(ids, sorted);
        replays(&l, &p);
    }

    #[test]
    fn readback_must_fit_what_the_sandbox_can_need() {
        let p = MockPlatform::new(None).unwrap();
        let owner = testutil::owner_key();
        let mut l = testutil::gateway_ready_ledger(&p, &owner, AccessMode::Restricted);
        let req = sample_request(AccessMode::Restricted);
        ok(&mut l, &p, K::Admit, admit_for(&owner, req.clone()));
        ok(&mut l, &p, K::Image, image_body(&req));
        // An effective policy far larger than twice the policy YAML.
        let mut rb = readback_body(&req);
        let big = json!({"version": 1, "blob": "x".repeat(200 * 1024)});
        rb["sandbox"]["effective_policy_sha256"] = json!(sha256(&canonical_bytes(&big).unwrap()));
        rb["sandbox"]["effective_policy"] = big;
        refused(&mut l, &p, K::Readback, rb, "sandbox demo can need");
    }

    #[test]
    fn closed_bindings() {
        let p = MockPlatform::new(None).unwrap();
        let owner = testutil::owner_key();
        let mut l = testutil::gateway_ready_ledger(&p, &owner, AccessMode::Restricted);
        let req = sample_request(AccessMode::Restricted);
        ok(&mut l, &p, K::Admit, admit_for(&owner, req.clone()));
        ok(&mut l, &p, K::Image, image_body(&req));
        ok(&mut l, &p, K::Readback, readback_body(&req));
        let cb = closed_body(&req);

        // The sandbox and the global settings as READBACK recorded them.
        let mut v = cb.clone();
        v["sandbox"]["settings_sha256"] = json!(Digest32::ZERO);
        refused(
            &mut l,
            &p,
            K::Closed,
            v,
            "changed since its READBACK (settings)",
        );
        let mut v = cb.clone();
        v["sandbox"]["sandbox"] = json!("other");
        refused(&mut l, &p, K::Closed, v, "not of the read-back sandbox");
        let mut v = cb.clone();
        v["settings_global_sha256"] = json!(Digest32::ZERO);
        refused(&mut l, &p, K::Closed, v, "global settings changed");
        // Every provisioning credential destroyed and both probes refused.
        let mut v = cb.clone();
        v["destroyed"] = json!(["provision-client-key"]);
        refused(&mut l, &p, K::Closed, v, "destroyed must be exactly");
        for probe in [
            "admin_rpc_without_cert_refused",
            "server_cert_as_client_refused",
        ] {
            let mut v = cb.clone();
            v[probe] = json!(false);
            refused(&mut l, &p, K::Closed, v, "both barrier probes");
        }
        // No floats and no unknown fields.
        let mut v = cb.clone();
        v["x"] = json!(0.5);
        refused(&mut l, &p, K::Closed, v, "non-integer");
        let mut v = cb.clone();
        v["extra"] = json!(true);
        refused(&mut l, &p, K::Closed, v, "unknown field");
        ok(&mut l, &p, K::Closed, cb);
        assert!(l.tracker().is_closed());
        replays(&l, &p);
    }

    #[test]
    fn genesis_platform_and_owner_key_checks() {
        let p = MockPlatform::new(None).unwrap();
        let mut l = testutil::new_ledger();
        let mut g = testutil::genesis_body();
        g["platform"] = json!(Platform::GcpSnp);
        let m = rejected(l.append(&p, Writer::Attestd, K::Genesis, g));
        assert!(m.contains("platform"), "{m}");
        let mut g = testutil::genesis_body();
        g["pcr8_start"] = json!(Digest32([1; 32]));
        rejected(l.append(&p, Writer::Attestd, K::Genesis, g));
        l.append(&p, Writer::Attestd, K::Genesis, testutil::genesis_body())
            .unwrap();
        // A small-order owner key (the identity point), a non-canonical
        // encoding, a short key and the retired scenario field are refused.
        let mut weak = [0u8; 32];
        weak[0] = 1;
        let owner = testutil::owner_key();
        for (key, want) in [
            (weak.to_vec(), "weak"),
            (non_canonical_key().to_vec(), "not canonically encoded"),
            (vec![1; 31], "32 bytes"),
        ] {
            let body = json!({"owner_pubkey_b64": Base64Bytes::new(key), "access": "restricted"});
            let m = rejected(l.append(&p, Writer::Attestd, K::OwnerKey, body));
            assert!(m.contains(want), "{want}: {m}");
        }
        let legacy = json!({"owner_pubkey_b64": public_b64(&owner), "scenario": "s1"});
        rejected(l.append(&p, Writer::Attestd, K::OwnerKey, legacy));
        let unknown_mode = json!({"owner_pubkey_b64": public_b64(&owner), "access": "s1"});
        rejected(l.append(&p, Writer::Attestd, K::OwnerKey, unknown_mode));
        assert_eq!(l.len(), 1);
    }

    #[test]
    fn readback_mismatch_poisons() {
        let p = ScriptedPlatform::new();
        let mut l = testutil::new_ledger();
        l.append(&p, Writer::Attestd, K::Genesis, testutil::genesis_body())
            .unwrap();
        p.corrupt_next_extend();
        let owner = testutil::owner_key();
        let err = l
            .append(
                &p,
                Writer::Attestd,
                K::OwnerKey,
                testutil::owner_body(&owner, AccessMode::Restricted),
            )
            .unwrap_err();
        assert!(err.is_fatal(), "{err:?}");
        assert!(l.poisoned().is_some());
        assert_eq!(l.len(), 1);
        // The tracker did not take the event either.
        assert_eq!(l.phase(), Phase::Genesis);
        // Everything afterwards fails.
        let err = l
            .append(&p, Writer::Attestd, K::Fault, fault(Writer::Attestd))
            .unwrap_err();
        assert!(err.is_fatal());
        assert!(l.ensure_usable().is_err());
    }

    #[test]
    fn extend_error_with_unchanged_pcr_is_retryable() {
        let p = ScriptedPlatform::new();
        let mut l = testutil::new_ledger();
        p.fail_next_extend(false);
        let err = l
            .append(&p, Writer::Attestd, K::Genesis, testutil::genesis_body())
            .unwrap_err();
        assert!(matches!(err, AttestdError::Platform(_)), "{err:?}");
        assert!(l.is_empty());
        assert_eq!(l.phase(), Phase::Empty);
        assert!(l.poisoned().is_none());
        // Retry works.
        l.append(&p, Writer::Attestd, K::Genesis, testutil::genesis_body())
            .unwrap();
        assert_eq!(p.read_ledger_pcr().unwrap(), l.head());
    }

    #[test]
    fn extend_error_after_extending_is_recorded() {
        let p = ScriptedPlatform::new();
        let mut l = testutil::new_ledger();
        p.fail_next_extend(true);
        l.append(&p, Writer::Attestd, K::Genesis, testutil::genesis_body())
            .unwrap();
        assert_eq!(l.len(), 1);
        assert_eq!(l.phase(), Phase::Genesis);
        assert_eq!(p.read_ledger_pcr().unwrap(), l.head());
    }

    #[test]
    fn extend_error_with_unknown_pcr_poisons() {
        let p = ScriptedPlatform::new();
        let mut l = testutil::new_ledger();
        p.fail_next_extend_and_scramble();
        let err = l
            .append(&p, Writer::Attestd, K::Genesis, testutil::genesis_body())
            .unwrap_err();
        assert!(err.is_fatal());
        assert!(l.poisoned().is_some());
    }

    #[test]
    fn second_encodings_of_a_body_are_refused() {
        let p = MockPlatform::new(None).unwrap();
        let owner = testutil::owner_key();
        let mut l = testutil::gateway_ready_ledger(&p, &owner, AccessMode::Restricted);
        let req = sample_request(AccessMode::Restricted);
        ok(&mut l, &p, K::Admit, admit_for(&owner, req.clone()));
        ok(&mut l, &p, K::Image, image_body(&req));
        // An explicit null for an optional field that the canonical form
        // omits parses to the same body but is a second encoding of it
        // (`EventBody::from_event`): refused, with nothing recorded.
        let rb = readback_body(&req);
        let mut null = rb.clone();
        null["sandbox"]["workload"]["mounts"][0]["source"] = Value::Null;
        refused(
            &mut l,
            &p,
            K::Readback,
            null,
            "not the canonical encoding of ReadbackBody",
        );
        ok(&mut l, &p, K::Readback, rb);
        replays(&l, &p);
    }
}
