// SPDX-License-Identifier: Apache-2.0

//! Ledger appraisal on top of `vopenshell_protocol::ledger::replay` and the
//! ledger tracker.
//!
//! [`replay_and_parse`] replays from an all-zero PCR 8 (sequence numbers,
//! digests, size limits and the kind-level phase machine, which admits one
//! ADMIT per boot), parses every body with `EventBody::from_event` (the
//! per-kind "must be" rules) and feeds it to [`LedgerTracker`], the single
//! implementation of the ledger rules (IMAGE and READBACK bound to ADMIT,
//! CLOSED's re-read equal to READBACK, the READBACK bound). It also requires
//! GENESIS `boot_id` to equal the bundle's `boot_id`.
//! [`verify_admit_signature`] re-checks the ADMIT signature against the
//! caller's own owner key with `verify_strict`. [`check_stage`] decides the
//! `ledger.stage` claim.

use subtle::ConstantTimeEq;
use vopenshell_protocol::keys::verify_signature;
use vopenshell_protocol::{
    AdmitBody, BootId, EventBody, GenesisBody, LedgerEvent, LedgerTracker, Phase, ReplayOutcome,
    deploy_signing_message, replay,
};

use crate::error::VerifyError;
use crate::input::Stage;

/// A replayed ledger with typed bodies and the tracker after the last event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerView {
    /// Replay result (len, head, phase, body bytes).
    pub outcome: ReplayOutcome,
    /// GENESIS (always present after a successful parse).
    pub genesis: GenesisBody,
    /// The typed bodies, in ledger order.
    pub bodies: Vec<EventBody>,
    /// Every ledger rule applied; its accessors give the deployment, the
    /// image, the read-back, CLOSED, the callers and the phase.
    pub tracker: LedgerTracker,
}

fn err(msg: impl Into<String>) -> VerifyError {
    VerifyError::Ledger(msg.into())
}

/// Replays and parses the ledger. `bundle_boot_id` is the bundle's boot ID.
pub fn replay_and_parse(
    events: &[LedgerEvent],
    bundle_boot_id: &BootId,
) -> Result<LedgerView, VerifyError> {
    if events.is_empty() {
        return Err(err("the ledger is empty"));
    }
    let outcome = replay(events).map_err(|e| err(format!("replay: {e}")))?;
    // The same loop as `vopenshell_policy_check::parse_ledger`, with the
    // event position in the error.
    let mut tracker = vopenshell_policy_check::ledger_tracker();
    let mut bodies = Vec::with_capacity(events.len());
    for ev in events {
        let body = tracker
            .apply_event(ev)
            .map_err(|e| err(format!("event {} ({}): {e}", ev.seq, ev.kind)))?;
        bodies.push(body);
    }
    let genesis = tracker
        .genesis()
        .cloned()
        .ok_or_else(|| err("GENESIS is missing"))?;
    if !bool::from(genesis.boot_id.0.ct_eq(&bundle_boot_id.0)) {
        return Err(err(format!(
            "GENESIS boot_id {} differs from the bundle's {}",
            genesis.boot_id, bundle_boot_id
        )));
    }
    Ok(LedgerView {
        outcome,
        genesis,
        bodies,
        tracker,
    })
}

/// Verifies the ADMIT signature against the caller's expected owner key
/// (`verify_strict` over `"vopenshell.deploy.v5\0" || SHA-256(canonical(request))`).
/// The tracker already checked it against OWNER_KEY; this check ties it to
/// the key the caller holds.
pub fn verify_admit_signature(
    admit: &AdmitBody,
    owner_pubkey: &[u8; 32],
) -> Result<(), VerifyError> {
    let msg = deploy_signing_message(&admit.request)?;
    verify_signature(
        "ADMIT signature",
        owner_pubkey,
        &msg,
        admit.signature_b64.as_slice(),
    )
    .map_err(|e| {
        err(format!(
            "ADMIT does not verify with the expected owner key: {e}"
        ))
    })
}

/// The outcome of [`check_stage`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StageStatus {
    /// The ledger is at the required stage (detail).
    Ready(String),
    /// The deployment is in progress (ADMIT recorded, CLOSED not yet). NOT
    /// CHECKED (verdict NOT_READY), never PASS.
    NotReady(String),
    /// The ledger is not at the required stage, or has a FAULT.
    Failed(String),
}

/// Decides the stage. A FAULT always fails. `PreDeploy` requires phase
/// GatewayReady exactly. `Deployed` requires phase Closed; a deployment in
/// progress (phase Admitted, ImageLoaded or ReadBack) is
/// [`StageStatus::NotReady`]; anything earlier fails.
pub fn check_stage(view: &LedgerView, stage: Stage) -> StageStatus {
    let t = &view.tracker;
    if let Some(f) = t.fault() {
        return StageStatus::Failed(format!(
            "FAULT recorded by {}: {}",
            f.writer,
            f.reason.chars().take(200).collect::<String>()
        ));
    }
    let phase = t.phase();
    let events = view.outcome.len;
    match stage {
        Stage::PreDeploy if phase == Phase::GatewayReady => {
            StageStatus::Ready(format!("phase {phase} after {events} events"))
        }
        Stage::PreDeploy => StageStatus::Failed(format!(
            "ledger is at phase {phase}, expected {}",
            Phase::GatewayReady
        )),
        Stage::Deployed if phase == Phase::Closed => StageStatus::Ready(format!(
            "phase {phase} after {events} events: the deployment is closed"
        )),
        Stage::Deployed if phase.is_deploying() => StageStatus::NotReady(format!(
            "the deployment is in progress (phase {phase}): CLOSED is not recorded yet"
        )),
        Stage::Deployed => StageStatus::Failed(format!(
            "ledger is at phase {phase}, expected {}: nothing is deployed",
            Phase::Closed
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{Fixture, FixtureSpec};
    use serde_json::json;
    use vopenshell_protocol::{AccessMode, EventKind, Writer};

    fn deployed_fixture() -> Fixture {
        Fixture::build(&FixtureSpec::mock(AccessMode::Restricted, Stage::Deployed))
    }

    fn view(f: &Fixture) -> LedgerView {
        replay_and_parse(&f.bundle.ledger, &f.bundle.boot_id).unwrap()
    }

    #[test]
    fn replays_a_full_ledger() {
        let f = deployed_fixture();
        let v = view(&f);
        // GENESIS, OWNER_KEY, ENDPOINT_KEY, GATEWAY_READY, ADMIT, IMAGE,
        // READBACK, CLOSED.
        assert_eq!(v.outcome.len, 8);
        assert_eq!(v.outcome.phase, Phase::Closed);
        assert!(v.tracker.is_closed() && !v.tracker.is_faulted());
        assert!(matches!(
            check_stage(&v, Stage::Deployed),
            StageStatus::Ready(_)
        ));
        assert!(matches!(
            check_stage(&v, Stage::PreDeploy),
            StageStatus::Failed(_)
        ));
        let admit = v.tracker.admit().unwrap();
        verify_admit_signature(admit, &f.owner_pubkey).unwrap();
        let other = crate::test_support::MockSigner::fixed().public_key();
        let e = verify_admit_signature(admit, &other).unwrap_err();
        assert!(e.to_string().contains("expected owner key"), "{e}");
        assert!(v.tracker.readback().is_some() && v.tracker.closed().is_some());
    }

    /// Stage deployed: CLOSED last is ready; a ledger that stops after
    /// ADMIT, IMAGE or READBACK is in progress (not ready); one that stops
    /// at GATEWAY_READY has nothing deployed (FAIL).
    #[test]
    fn stage_of_deployed_and_in_progress_ledgers() {
        for kind in [EventKind::Admit, EventKind::Image, EventKind::Readback] {
            let mut f = deployed_fixture();
            f.truncate(f.event_index(kind, 0) + 1);
            match check_stage(&view(&f), Stage::Deployed) {
                StageStatus::NotReady(d) => {
                    assert!(d.contains("the deployment is in progress"), "{kind}: {d}")
                }
                other => panic!("{kind}: {other:?}"),
            }
        }
        let f = Fixture::build(&FixtureSpec::mock(AccessMode::Restricted, Stage::PreDeploy));
        match check_stage(&view(&f), Stage::Deployed) {
            StageStatus::Failed(d) => assert!(d.contains("nothing is deployed"), "{d}"),
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            check_stage(&view(&f), Stage::PreDeploy),
            StageStatus::Ready(_)
        ));
    }

    #[test]
    fn rejects_tampering_and_order_violations() {
        let f = deployed_fixture();
        let boot = f.bundle.boot_id;
        let n = f.bundle.ledger.len() as u64;
        // Tampered body (digest no longer matches).
        let mut ev = f.bundle.ledger.clone();
        ev[3].body["gateway_version"] = json!("evil");
        assert!(replay_and_parse(&ev, &boot).is_err());
        // A second ADMIT, after CLOSED and in every phase of the deployment
        // (consistent digests, phase violation).
        let admit = f.bundle.ledger[4].body.clone();
        for len in 5..=f.bundle.ledger.len() {
            let mut ev = f.bundle.ledger[..len].to_vec();
            ev.push(LedgerEvent::new(len as u64, EventKind::Admit, admit.clone()).unwrap());
            let e = replay_and_parse(&ev, &boot).unwrap_err();
            assert!(e.to_string().contains("not allowed"), "{len}: {e}");
        }
        // FAULT after CLOSED replays, but the stage check fails.
        let mut ev = f.bundle.ledger.clone();
        ev.push(
            LedgerEvent::new(
                n,
                EventKind::Fault,
                json!({"writer": Writer::Controller, "reason": "gateway died"}),
            )
            .unwrap(),
        );
        let v = replay_and_parse(&ev, &boot).unwrap();
        assert_eq!(v.outcome.phase, Phase::Faulted);
        match check_stage(&v, Stage::Deployed) {
            StageStatus::Failed(d) => assert!(d.contains("FAULT"), "{d}"),
            other => panic!("{other:?}"),
        }
        // Wrong boot ID.
        assert!(replay_and_parse(&f.bundle.ledger, &BootId([0xee; 16])).is_err());
        // Empty ledger and skipped events.
        assert!(replay_and_parse(&[], &boot).is_err());
        let mut ev = f.bundle.ledger[..3].to_vec();
        ev.push(LedgerEvent::new(3, EventKind::Admit, f.bundle.ledger[4].body.clone()).unwrap());
        assert!(replay_and_parse(&ev, &boot).is_err());
        // A schema violation in a validly digested event.
        let closed = f.event_index(EventKind::Closed, 0);
        let mut ev = f.bundle.ledger.clone();
        let mut body = ev[closed].body.clone();
        body["admin_rpc_without_cert_refused"] = json!(false);
        ev[closed] = LedgerEvent::new(closed as u64, EventKind::Closed, body).unwrap();
        let e = replay_and_parse(&ev, &boot).unwrap_err();
        assert!(e.to_string().contains("event 7 (CLOSED)"), "{e}");
        // A ledger rule violation in a validly digested event: CLOSED of
        // another sandbox.
        let mut ev = f.bundle.ledger.clone();
        let mut body = ev[closed].body.clone();
        body["sandbox"]["sandbox"] = json!("other");
        ev[closed] = LedgerEvent::new(closed as u64, EventKind::Closed, body).unwrap();
        let e = replay_and_parse(&ev, &boot).unwrap_err();
        assert!(
            e.to_string().contains("not of the read-back sandbox"),
            "{e}"
        );
    }
}
