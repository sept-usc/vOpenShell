// SPDX-License-Identifier: Apache-2.0

//! Evidence assembly.
//!
//! The caller holds the ledger lock for the whole call, so (len, head)
//! cannot change between rd and the quote. Steps:
//! 1. the ledger is usable and the nonce is within bounds;
//! 2. ENDPOINT_KEY is recorded and equals `endpoint_spki_sha256` (so the
//!    endpoint can only obtain evidence bound to its own key);
//! 3. `live` is normalized and hashed;
//! 4. rd from the nonce, GENESIS boot ID, the platform's AK public hash,
//!    the endpoint SPKI hash, `live_hash` and the current (len, head);
//! 5. [`AttestationPlatform::collect_evidence`] (the TEE report or quote
//!    first: SNP report on gcp-snp, TDX quote on gcp-tdx; then the vTPM
//!    quote with qd);
//! 6. the quoted PCR 8 must equal the head. A mismatch means PCR 8 moved
//!    outside the ledger: fatal;
//! 7. on gcp-snp and gcp-tdx the quoted AK public area must be the one
//!    bound into rd, and the bundle must have exactly the platform's
//!    sections.

use vopenshell_protocol::binding::{RdInput, check_nonce, compute_rd};
use vopenshell_protocol::common::EVIDENCE_VERSION;
use vopenshell_protocol::{
    Base64Bytes, Digest32, EvidenceBundle, LEDGER_PCR, LiveState, QUOTED_PCRS, TpmEvidence,
};

use crate::error::AttestdError;
use crate::ledger::Ledger;
use crate::platform::{AttestationPlatform, PlatformEvidence};

/// Builds an evidence bundle. The caller holds the ledger lock for the
/// whole call and poisons the ledger on a [`AttestdError::Fatal`].
pub fn assemble(
    ledger: &Ledger,
    platform: &dyn AttestationPlatform,
    nonce: &Base64Bytes,
    endpoint_spki_sha256: &Digest32,
    mut live: LiveState,
) -> Result<EvidenceBundle, AttestdError> {
    ledger.ensure_usable()?;
    check_nonce(nonce.as_slice()).map_err(AttestdError::rejected)?;
    let recorded = ledger.endpoint_spki_sha256().ok_or_else(|| {
        AttestdError::rejected("no ENDPOINT_KEY recorded yet; evidence is not available")
    })?;
    if recorded != *endpoint_spki_sha256 {
        return Err(AttestdError::rejected(
            "endpoint_spki_sha256 does not match ENDPOINT_KEY",
        ));
    }
    let boot_id = ledger
        .boot_id()
        .ok_or_else(|| AttestdError::rejected("no GENESIS recorded"))?;
    live.normalize();
    let live_hash = live.live_hash().map_err(AttestdError::rejected)?;
    let ledger_len = ledger.len();
    let ledger_head = ledger.head();
    let rd = compute_rd(&RdInput {
        nonce: nonce.as_slice(),
        boot_id,
        ak_public_sha256: platform.ak_public_sha256(),
        endpoint_spki_sha256: *endpoint_spki_sha256,
        live_hash,
        ledger_len,
        ledger_head,
    })
    .map_err(AttestdError::rejected)?;

    let evidence = platform
        .collect_evidence(&rd)
        .map_err(|e| AttestdError::platform(format!("{e:#}")))?;

    let pcrs = evidence.pcrs();
    let keys: Vec<u8> = pcrs.keys().copied().collect();
    if keys != QUOTED_PCRS {
        return Err(AttestdError::platform(format!(
            "platform returned PCRs {keys:?}, expected {QUOTED_PCRS:?}"
        )));
    }
    let quoted_pcr8 = pcrs[&LEDGER_PCR];
    if quoted_pcr8 != ledger_head {
        return Err(AttestdError::fatal(format!(
            "quoted PCR 8 {quoted_pcr8} does not equal the ledger head {ledger_head}"
        )));
    }

    let (tpm, snp, tdx, mock) = match evidence {
        PlatformEvidence::GcpSnp { tpm, snp } => {
            check_ak_bound(&tpm, platform)?;
            (Some(*tpm), Some(*snp), None, None)
        }
        PlatformEvidence::GcpTdx { tpm, tdx } => {
            check_ak_bound(&tpm, platform)?;
            (Some(*tpm), None, Some(*tdx), None)
        }
        PlatformEvidence::Mock(m) => (None, None, None, Some(m)),
    };
    let bundle = EvidenceBundle {
        version: EVIDENCE_VERSION,
        platform: platform.kind(),
        nonce_b64: nonce.clone(),
        boot_id,
        endpoint_spki_sha256: *endpoint_spki_sha256,
        live,
        ledger: ledger.events().to_vec(),
        rd,
        tpm,
        snp,
        tdx,
        mock,
    };
    bundle
        .check_shape()
        .map_err(|e| AttestdError::platform(format!("bundle shape: {e}")))?;
    Ok(bundle)
}

/// The quoted AK public area must be the one whose hash is bound into rd.
fn check_ak_bound(
    tpm: &TpmEvidence,
    platform: &dyn AttestationPlatform,
) -> Result<(), AttestdError> {
    if vopenshell_protocol::sha256(tpm.ak_public_b64.as_slice()) != platform.ak_public_sha256() {
        return Err(AttestdError::platform(
            "quoted AK public area does not match the AK bound into rd",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::gce::tdx;
    use crate::platform::mock::MockPlatform;
    use crate::testutil::{self, ScriptedPlatform};
    use ed25519_dalek::{Signature, VerifyingKey};
    use vopenshell_policy_check::parse_ledger;
    use vopenshell_protocol::binding::{compute_qd, mock_quote_message, mock_report_bytes};
    use vopenshell_protocol::ccel::{self, LogEvent};
    use vopenshell_protocol::{
        AccessMode, ContainerRole, Digest64, EventBody, HashAlg, LiveContainer, LiveUnits,
        Platform, TdxEvidence, replay,
    };

    fn live() -> LiveState {
        let c = |id: &str| LiveContainer {
            id: id.into(),
            name: format!("n-{id}"),
            running: true,
            started_at: "2026-10-06T00:00:00Z".into(),
            restart_count: 0,
            image_id: "sha256:00".into(),
            role: ContainerRole::Workload,
            owner: "demo".into(),
        };
        LiveState {
            containers: vec![c("b2"), c("a1")],
            units: LiveUnits {
                dockerd: "11".into(),
                openshell_gateway: "22".into(),
                vopenshell_guest: "33".into(),
            },
        }
    }

    /// Re-derives everything a verifier would from the bundle and the
    /// caller's nonce.
    fn verify_mock_bundle(b: &EvidenceBundle, nonce: &[u8]) {
        b.check_shape().unwrap();
        assert_eq!(b.platform, Platform::Mock);
        let out = replay(&b.ledger).unwrap();
        let m = b.mock.as_ref().unwrap();
        let rd = compute_rd(&RdInput {
            nonce,
            boot_id: b.boot_id,
            ak_public_sha256: vopenshell_protocol::sha256(m.signer_pubkey_b64.as_slice()),
            endpoint_spki_sha256: b.endpoint_spki_sha256,
            live_hash: b.live.live_hash().unwrap(),
            ledger_len: out.len,
            ledger_head: out.head,
        })
        .unwrap();
        assert_eq!(rd, b.rd);
        assert_eq!(m.report_b64.as_slice(), mock_report_bytes(&rd).as_slice());
        assert_eq!(m.qd, compute_qd(&rd, m.report_b64.as_slice()));
        assert_eq!(m.pcrs[&8], out.head);
        let vk =
            VerifyingKey::from_bytes(&m.signer_pubkey_b64.as_slice().try_into().unwrap()).unwrap();
        let sig = Signature::from_slice(m.signature_b64.as_slice()).unwrap();
        vk.verify_strict(&mock_quote_message(&m.qd, &m.pcrs).unwrap(), &sig)
            .unwrap();
    }

    #[test]
    fn mock_bundle_verifies_end_to_end() {
        let p = MockPlatform::new(None).unwrap();
        let owner = testutil::owner_key();
        let l = testutil::closed_ledger(&p, &owner, AccessMode::Restricted);
        let nonce = [0x5au8; 32];
        let b = assemble(
            &l,
            &p,
            &Base64Bytes::new(nonce.to_vec()),
            &testutil::spki_hash(),
            live(),
        )
        .unwrap();
        verify_mock_bundle(&b, &nonce);
        assert_eq!(b.boot_id, testutil::BOOT_ID);
        assert_eq!(b.ledger.len(), 8);
        // The ledger in evidence passes every ledger rule, as the verifier
        // will check, to the tracker attestd keeps.
        let parsed = parse_ledger(&b.ledger).unwrap();
        assert!(parsed.tracker.is_closed());
        assert_eq!(&parsed.tracker, l.tracker());
        // `live` came back normalized.
        assert_eq!(b.live.containers[0].id, "a1");
        // The bundle survives a JSON round trip unchanged.
        let json = serde_json::to_vec(&b).unwrap();
        let back: EvidenceBundle = serde_json::from_slice(&json).unwrap();
        assert_eq!(back, b);
        // A different nonce gives a different rd.
        let b2 = assemble(
            &l,
            &p,
            &Base64Bytes::new(vec![0x5b; 32]),
            &testutil::spki_hash(),
            live(),
        )
        .unwrap();
        assert_ne!(b2.rd, b.rd);
    }

    #[test]
    fn preconditions() {
        let p = MockPlatform::new(None).unwrap();
        let owner = testutil::owner_key();
        let l = testutil::started_ledger(&p, &owner, AccessMode::Restricted);
        let nonce = Base64Bytes::new(vec![1; 32]);
        // No ENDPOINT_KEY yet.
        let e = assemble(&l, &p, &nonce, &testutil::spki_hash(), live()).unwrap_err();
        assert!(matches!(e, AttestdError::Rejected(_)), "{e:?}");

        // A fresh platform: the ledger must start from PCR 8 = 0.
        let p = MockPlatform::new(None).unwrap();
        let l = testutil::gateway_ready_ledger(&p, &owner, AccessMode::Restricted);
        // Wrong endpoint key.
        let e = assemble(&l, &p, &nonce, &Digest32([7; 32]), live()).unwrap_err();
        assert!(matches!(e, AttestdError::Rejected(_)), "{e:?}");
        // Nonce bounds.
        for n in [15usize, 65, 0] {
            let e = assemble(
                &l,
                &p,
                &Base64Bytes::new(vec![1; n]),
                &testutil::spki_hash(),
                live(),
            )
            .unwrap_err();
            assert!(matches!(e, AttestdError::Rejected(_)), "{n}: {e:?}");
        }
        for n in [16usize, 64] {
            let b = assemble(
                &l,
                &p,
                &Base64Bytes::new(vec![1; n]),
                &testutil::spki_hash(),
                live(),
            )
            .unwrap();
            verify_mock_bundle(&b, &vec![1; n]);
        }
    }

    #[test]
    fn diverged_pcr8_is_fatal() {
        let p = ScriptedPlatform::new();
        let owner = testutil::owner_key();
        let l = testutil::gateway_ready_ledger(&p, &owner, AccessMode::Restricted);
        p.diverge_evidence_pcr8();
        let e = assemble(
            &l,
            &p,
            &Base64Bytes::new(vec![1; 32]),
            &testutil::spki_hash(),
            live(),
        )
        .unwrap_err();
        assert!(e.is_fatal(), "{e:?}");
    }

    /// A gcp-tdx stand-in: the mock's PCR bank, a fixed vTPM AK public area
    /// and a synthetic TDX quote with `REPORTDATA = rd` and, with a CC
    /// event log, the RTMRs the log replays to. Its "TPMS_ATTEST" is just
    /// qd.
    #[derive(Debug)]
    struct TdxTestPlatform {
        inner: MockPlatform,
        kind: Platform,
        ak_public: Vec<u8>,
        quoted_ak_public: Vec<u8>,
        ccel: Option<Base64Bytes>,
    }

    impl TdxTestPlatform {
        fn new() -> Self {
            let ak_public = b"vTPM AK TPMT_PUBLIC".to_vec();
            Self {
                inner: MockPlatform::new(None).unwrap(),
                kind: Platform::GcpTdx,
                quoted_ak_public: ak_public.clone(),
                ak_public,
                ccel: None,
            }
        }
    }

    impl AttestationPlatform for TdxTestPlatform {
        fn kind(&self) -> Platform {
            self.kind
        }
        fn read_ledger_pcr(&self) -> anyhow::Result<Digest32> {
            self.inner.read_ledger_pcr()
        }
        fn extend_ledger_pcr(&self, digest: &Digest32) -> anyhow::Result<Digest32> {
            self.inner.extend_ledger_pcr(digest)
        }
        fn ak_public_sha256(&self) -> Digest32 {
            vopenshell_protocol::sha256(&self.ak_public)
        }
        fn collect_evidence(&self, rd: &Digest64) -> anyhow::Result<PlatformEvidence> {
            let mut quote = tdx::synthetic_quote(rd, 4299);
            if let Some(log) = &self.ccel {
                let rtmrs = ccel::parse(log.as_slice())?.replay();
                for (i, rtmr) in rtmrs.iter().enumerate() {
                    let at = ccel::rtmr_offset(i);
                    quote[at..at + 48].copy_from_slice(rtmr);
                }
            }
            tdx::check_quote(&quote, rd)?;
            let qd = compute_qd(rd, &quote);
            let PlatformEvidence::Mock(m) = self.inner.collect_evidence(rd)? else {
                anyhow::bail!("mock evidence expected");
            };
            Ok(PlatformEvidence::GcpTdx {
                tpm: Box::new(TpmEvidence {
                    ak_public_b64: Base64Bytes::new(self.quoted_ak_public.clone()),
                    ak_cert_der_b64: Base64Bytes::new(vec![0x30, 0x00]),
                    ak_intermediates_der_b64: vec![],
                    quote_attest_b64: Base64Bytes::new(qd.0.to_vec()),
                    quote_signature_b64: Base64Bytes::new(vec![1; 8]),
                    pcr_bank: HashAlg::Sha256,
                    pcrs: m.pcrs,
                    event_log_b64: None,
                }),
                tdx: Box::new(TdxEvidence {
                    quote_b64: Base64Bytes::new(quote),
                    ccel_b64: self.ccel.clone(),
                }),
            })
        }
    }

    fn assemble_on(p: &TdxTestPlatform, nonce: &[u8]) -> Result<EvidenceBundle, AttestdError> {
        let owner = testutil::owner_key();
        let l = testutil::closed_ledger(p, &owner, AccessMode::Restricted);
        assemble(
            &l,
            p,
            &Base64Bytes::new(nonce.to_vec()),
            &testutil::spki_hash(),
            live(),
        )
    }

    /// A small CC event log with RTMR0..2 events, as Google's TDVF lays
    /// it out.
    fn synthetic_ccel() -> Base64Bytes {
        Base64Bytes::new(ccel::encode(&[
            LogEvent {
                mr_index: 0,
                event_type: ccel::EV_NO_ACTION,
                digest: [0; 48],
                data: b"SP800-155 Event3",
            },
            LogEvent::measured(1, ccel::EV_PLATFORM_CONFIG_FLAGS, b"ACPI DATA"),
            LogEvent::measured(2, ccel::EV_SEPARATOR, &[0; 4]),
            LogEvent::measured(3, ccel::EV_IPL, b".linux\0"),
        ]))
    }

    #[test]
    fn gcp_tdx_bundle_has_the_tdx_shape() {
        let mut p = TdxTestPlatform::new();
        p.ccel = Some(synthetic_ccel());
        let nonce = [0x5au8; 32];
        let b = assemble_on(&p, &nonce).unwrap();
        b.check_shape().unwrap();
        assert_eq!(b.platform, Platform::GcpTdx);
        assert!(b.snp.is_none() && b.mock.is_none());
        let tpm = b.tpm.as_ref().unwrap();
        let tdx = b.tdx.as_ref().unwrap();
        // GENESIS names the platform.
        let EventBody::Genesis(g) = EventBody::from_ledger_event(&b.ledger[0]).unwrap() else {
            panic!("GENESIS expected");
        };
        assert_eq!(g.platform, Platform::GcpTdx);
        // rd as a verifier recomputes it (vTPM AK in the AK slot) is the
        // quote's REPORTDATA, and qd binds the exact quote bytes.
        let out = replay(&b.ledger).unwrap();
        let rd = compute_rd(&RdInput {
            nonce: &nonce,
            boot_id: b.boot_id,
            ak_public_sha256: vopenshell_protocol::sha256(tpm.ak_public_b64.as_slice()),
            endpoint_spki_sha256: b.endpoint_spki_sha256,
            live_hash: b.live.live_hash().unwrap(),
            ledger_len: out.len,
            ledger_head: out.head,
        })
        .unwrap();
        assert_eq!(rd, b.rd);
        tdx::check_quote(tdx.quote_b64.as_slice(), &rd).unwrap();
        assert_eq!(
            tpm.quote_attest_b64.as_slice(),
            compute_qd(&rd, tdx.quote_b64.as_slice()).0
        );
        assert_eq!(tpm.pcrs[&8], out.head);
        // The CC event log is carried as read and replays to the quote's
        // RTMRs (which this stand-in copied from it).
        let log = tdx.ccel_b64.as_ref().unwrap();
        assert_eq!(log, &synthetic_ccel());
        assert_eq!(
            Some(ccel::parse(log.as_slice()).unwrap().replay()),
            ccel::quote_rtmrs(tdx.quote_b64.as_slice())
        );
        // On the wire: `tpm` and `tdx` only; a JSON round trip is lossless.
        let json = serde_json::to_value(&b).unwrap();
        assert_eq!(json["platform"], "gcp-tdx");
        assert!(json.get("snp").is_none() && json.get("mock").is_none());
        assert!(json["tdx"]["quote_b64"].is_string());
        assert!(json["tdx"]["ccel_b64"].is_string());
        let back: EvidenceBundle = serde_json::from_value(json).unwrap();
        assert_eq!(back, b);
        // Without a log (none at start, or an unusable one) the bundle has
        // no `ccel_b64` key.
        let b = assemble_on(&TdxTestPlatform::new(), &nonce).unwrap();
        b.check_shape().unwrap();
        let json = serde_json::to_value(&b).unwrap();
        assert_eq!(
            json["tdx"].as_object().unwrap().keys().collect::<Vec<_>>(),
            ["quote_b64"]
        );
    }

    #[test]
    fn gcp_tdx_quoted_ak_must_be_the_bound_ak() {
        let mut p = TdxTestPlatform::new();
        p.quoted_ak_public = b"another AK".to_vec();
        let e = assemble_on(&p, &[1; 32]).unwrap_err();
        assert!(
            matches!(&e, AttestdError::Platform(m) if m.contains("AK")),
            "{e:?}"
        );
    }

    #[test]
    fn evidence_must_match_the_platform() {
        // A backend that reports gcp-snp but returns TDX evidence.
        let mut p = TdxTestPlatform::new();
        p.kind = Platform::GcpSnp;
        let e = assemble_on(&p, &[1; 32]).unwrap_err();
        assert!(
            matches!(&e, AttestdError::Platform(m) if m.contains("bundle shape")),
            "{e:?}"
        );
    }

    #[test]
    fn poisoned_ledger_serves_nothing() {
        let p = MockPlatform::new(None).unwrap();
        let owner = testutil::owner_key();
        let mut l = testutil::gateway_ready_ledger(&p, &owner, AccessMode::Restricted);
        l.poison("test".into());
        let e = assemble(
            &l,
            &p,
            &Base64Bytes::new(vec![1; 32]),
            &testutil::spki_hash(),
            live(),
        )
        .unwrap_err();
        assert!(e.is_fatal());
    }
}
