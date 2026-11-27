// SPDX-License-Identifier: Apache-2.0

//! Ledger facts the guest services need (owner key, boot ID, access mode,
//! ENDPOINT_KEY and the deployment), recovered from the ledger that
//! attestd returns.
//!
//! attestd's `status` op does not carry the owner key or the events, so
//! the services read the events with the `ledger` op (or from an evidence
//! bundle) and replay them with [`vopenshell_policy_check::parse_ledger`]:
//! digests, the phase machine, the per-kind caps and every rule of
//! [`LedgerTracker`] (the ADMIT signature included, and the sandbox's
//! workspace root, which the tracker decides with the policy rule
//! `include_workdir_effective`). The tracker is the only implementation of
//! those rules; the endpoint and the controller ask it whether the sandbox
//! serves, which keys may call and whether deploy is open, instead of
//! comparing phases.

use anyhow::{Context as _, anyhow, bail};
use vopenshell_policy_check::parse_ledger;
use vopenshell_protocol::{
    AccessMode, BootId, Digest32, EvidenceBundle, LedgerEvent, LedgerTracker, Phase, Platform,
};

/// Facts from a replayed ledger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerFacts {
    /// Number of events.
    pub len: u64,
    /// Replayed head (PCR 8).
    pub head: Digest32,
    /// Phase after the last event.
    pub phase: Phase,
    /// Platform from GENESIS.
    pub platform: Platform,
    /// Boot ID from GENESIS.
    pub boot_id: BootId,
    /// Owner Ed25519 public key from OWNER_KEY (canonical, not weak).
    pub owner_pubkey: [u8; 32],
    /// Access mode from OWNER_KEY.
    pub access: AccessMode,
    /// ENDPOINT_KEY, once recorded.
    pub endpoint_spki_sha256: Option<Digest32>,
    /// The ledger tracker after the last event.
    pub tracker: LedgerTracker,
}

impl LedgerFacts {
    /// Replays and parses the ledger of `bundle`. Fails closed on any
    /// inconsistency.
    pub fn from_bundle(bundle: &EvidenceBundle) -> anyhow::Result<Self> {
        let facts = Self::from_events(&bundle.ledger)?;
        if facts.boot_id != bundle.boot_id {
            bail!("GENESIS boot ID differs from the bundle boot ID");
        }
        if facts.platform != bundle.platform {
            bail!("GENESIS platform differs from the bundle platform");
        }
        Ok(facts)
    }

    /// Replays and parses `events` ([`parse_ledger`]). GENESIS and
    /// OWNER_KEY must be recorded. Fails closed on any inconsistency.
    pub fn from_events(events: &[LedgerEvent]) -> anyhow::Result<Self> {
        let parsed = parse_ledger(events).context("ledger replay")?;
        let tracker = parsed.tracker;
        let genesis = tracker
            .genesis()
            .cloned()
            .ok_or_else(|| anyhow!("ledger has no GENESIS"))?;
        let (Some(owner_pubkey), Some(access)) = (tracker.owner_pubkey(), tracker.access()) else {
            bail!("ledger has no OWNER_KEY");
        };
        Ok(Self {
            len: parsed.outcome.len,
            head: parsed.outcome.head,
            phase: parsed.outcome.phase,
            platform: genesis.platform,
            boot_id: genesis.boot_id,
            owner_pubkey,
            access,
            endpoint_spki_sha256: tracker.endpoint_spki_sha256(),
            tracker,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{
        LedgerBuilder, base_events, bundle_with, other_key, owner_key, sample_request, sign,
    };
    use serde_json::json;
    use vopenshell_protocol::EventKind;

    #[test]
    fn parses_owner_access_and_the_deployment() {
        let f =
            LedgerFacts::from_bundle(&bundle_with(base_events(AccessMode::Restricted))).unwrap();
        assert_eq!(f.phase, Phase::EndpointKey);
        assert_eq!(f.owner_pubkey, owner_key().verifying_key().to_bytes());
        assert_eq!(f.access, AccessMode::Restricted);
        assert_eq!(f.endpoint_spki_sha256, Some(Digest32([5; 32])));
        assert!(f.tracker.serving_sandbox().is_none());
        assert!(!f.tracker.deploy_open());

        let mut l = LedgerBuilder::new(AccessMode::Restricted);
        l.gateway_ready();
        assert!(l.facts().tracker.deploy_open());
        l.deploy(&sample_request(AccessMode::Restricted));
        let f = l.facts();
        assert_eq!(f.phase, Phase::Closed);
        assert_eq!(
            f.tracker.serving_sandbox().map(|s| s.name.as_str()),
            Some("demo")
        );
        assert!(f.tracker.is_serving("demo"));
        assert!(!f.tracker.is_serving("other"));
        // One deployment per boot.
        assert!(!f.tracker.deploy_open());
    }

    #[test]
    fn rejects_bad_ledgers() {
        // ADMIT signed by another key.
        let mut l = LedgerBuilder::new(AccessMode::Restricted);
        l.gateway_ready();
        let mut events = l.events();
        let signed = sign(sample_request(AccessMode::Restricted), &other_key());
        events.push((
            EventKind::Admit,
            json!({
                "request": signed.request,
                "request_sha256": signed.request.digest().unwrap(),
                "signature_b64": signed.signature_b64,
            }),
        ));
        let e = LedgerFacts::from_bundle(&bundle_with(events)).unwrap_err();
        assert!(format!("{e:#}").contains("signature"), "{e:#}");
        // A tampered body (the digest no longer matches).
        let mut b = bundle_with(base_events(AccessMode::Restricted));
        b.ledger[1].body["access"] = json!("public");
        assert!(LedgerFacts::from_bundle(&b).is_err());
        // Boot ID mismatch.
        let mut b = bundle_with(base_events(AccessMode::Restricted));
        b.boot_id = BootId([1; 16]);
        assert!(LedgerFacts::from_bundle(&b).is_err());
        // Missing OWNER_KEY.
        let events = base_events(AccessMode::Restricted);
        let e = LedgerFacts::from_bundle(&bundle_with(events[..1].to_vec())).unwrap_err();
        assert!(e.to_string().contains("OWNER_KEY"), "{e}");
    }
}
