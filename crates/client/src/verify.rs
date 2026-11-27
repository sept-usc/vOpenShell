// SPDX-License-Identifier: Apache-2.0

//! Connect, fetch evidence, collect, appraise.
//!
//! [`verify_endpoint`] opens an unpinned TLS connection, sends a fresh
//! nonce, collects collateral and appraises with
//! `vopenshell_verifier::appraise`, passing the TLS peer's SPKI hash as
//! observed in the handshake. The result is a [`VerifiedSession`] that
//! keeps the connection: only a session whose verdict is PASS can send
//! anything else, and if the connection drops it reconnects with the
//! appraised key pinned.
//!
//! The client adds a few claims of its own to the verifier's tree (all
//! under the `client.` prefix) and re-finalizes it; they can only lower
//! the verdict, never raise it. Expectations about the deployment (the
//! sandbox's policy YAML and hash, the request digest, the image ID, the
//! callers) are the verifier's checks, passed in its `LocalPolicy`.
//!
//! The ledger's state ([`LedgerTracker`]: the one deployment, whether it
//! is closed, the serving sandbox, the effective callers) is parsed with
//! the shared tracker. It is the machine's claim until the appraisal
//! passes; decisions use [`VerifiedSession::verified_tracker`], which
//! refuses a session that did not pass.

use std::panic::AssertUnwindSafe;
use std::time::Duration;

use hyper::Request;
use vopenshell_protocol::claims::roots;
use vopenshell_protocol::{
    AccessMode, Claim, ClaimStatus, ClaimTree, ClaimTreeVersion, Digest32, EventBody, EventKind,
    EvidenceBundle, LedgerTracker, Phase, ReleaseManifest, Verdict,
};
use vopenshell_verifier::{
    AppraisalInput, Collateral, LocalPolicy, RequestContext, Stage, TdxMode, TrustAnchors,
};

use crate::collect::{CollectOptions, collect, min_tdx_tcb_evaluation_data_number};
use crate::conn::{AttestedConnection, BufferedResponse, Endpoint, ReqBody};
use crate::deploy::{DeployContext, deploy_boot_claim};
use crate::evidence::{fetch_evidence, fresh_nonce};
use crate::state::{Observation, PinStatus, StateDir, now_unix};

/// Claim ID: the access mode was taken from the ledger, not pinned locally
/// (INFO), or no access mode is known at all (FAIL).
pub const CLAIM_ACCESS: &str = "client.access";
/// Claim ID: client re-check of the channel binding (only added on failure).
pub const CLAIM_CHANNEL_RECHECK: &str = "client.channel_recheck";
/// Claim ID: the verifier panicked.
pub const CLAIM_VERIFIER: &str = "client.verifier";

/// What the caller expects.
#[derive(Debug, Clone)]
pub struct VerifyOptions {
    /// Endpoint.
    pub endpoint: Endpoint,
    /// Expected owner key (raw Ed25519 public key), a local input.
    pub owner_pubkey: [u8; 32],
    /// Expected access mode. `None` accepts the mode OWNER_KEY records and
    /// says so in the tree.
    pub access: Option<AccessMode>,
    /// Required stage.
    pub stage: Stage,
    /// Release manifest.
    pub manifest: ReleaseManifest,
    /// Local policy (`allow_mock`, the TCB floor and the deployment
    /// expectations the verifier checks).
    pub policy: LocalPolicy,
    /// Trust anchors.
    pub anchors: TrustAnchors,
    /// Collateral collection. Its minimum Intel `tcbEvaluationDataNumber`
    /// is raised to the one the appraisal requires (the manifest's and the
    /// policy's), so a stale cached TCB info or QE identity is refreshed.
    pub collect: CollectOptions,
}

/// A verified connection: usable only if `tree.verdict` is PASS.
#[derive(Debug)]
pub struct VerifiedSession {
    /// The connection the evidence came over (or a pinned reconnect).
    pub conn: AttestedConnection,
    /// The bundle.
    pub evidence: EvidenceBundle,
    /// The appraisal.
    pub tree: ClaimTree,
    /// The nonce this client generated for the evidence.
    pub nonce: Vec<u8>,
    /// The access mode appraised: the pinned one, else the one OWNER_KEY
    /// records; `None` if neither is known (the appraisal then fails).
    pub access: Option<AccessMode>,
    /// True if the access mode was a local input rather than read from the
    /// ledger.
    pub access_pinned: bool,
    /// The stage appraised.
    pub stage: Stage,
    /// Notes (collateral sources, local state).
    pub notes: Vec<String>,
    /// Relation to the last PASS for this endpoint, if recorded.
    pub pin: Option<PinStatus>,
    /// Everything the appraisal used, so it can be written down and
    /// repeated offline (an attestation report).
    pub record: AppraisalRecord,
    /// The ledger's state, if it parses (unverified until PASS).
    tracker: Option<LedgerTracker>,
}

/// What one appraisal used besides the evidence: the inputs of
/// [`appraise_bundle`] (one time, used for the appraisal and the local
/// observation), the reporter's testimony about where they came from, and
/// for a deploy's final appraisal the boot and key the deployment went to.
/// [`AppraisalRecord::appraise`] repeats the appraisal from it.
#[derive(Debug, Clone)]
pub struct AppraisalRecord {
    /// The appraisal time, unix seconds.
    pub appraised_at_unix: u64,
    /// The nonce this client sent.
    pub nonce: Vec<u8>,
    /// The TLS peer SPKI hash (None offline without one).
    pub tls_peer_spki_sha256: Option<Digest32>,
    /// The expected owner key.
    pub owner_pubkey: [u8; 32],
    /// The access mode given as an input; `None` takes OWNER_KEY's.
    pub access: Option<AccessMode>,
    /// The stage appraised.
    pub stage: Stage,
    /// The local policy appraised with.
    pub policy: LocalPolicy,
    /// The release manifest.
    pub manifest: ReleaseManifest,
    /// The trust anchors.
    pub anchors: TrustAnchors,
    /// The collateral.
    pub collateral: Collateral,
    /// For a deploy's final appraisal: the boot and key the deployment was
    /// uploaded to ([`crate::deploy::deploy_boot_claim`]).
    pub deploy: Option<DeployContext>,
    /// The claim tree version to write: [`ClaimTreeVersion::CURRENT`], or
    /// a report's own to derive its tree again (the versions differ only
    /// in texts).
    pub claim_tree_version: ClaimTreeVersion,
}

impl AppraisalRecord {
    /// Appraises `bundle` with these inputs: [`appraise_bundle`] at
    /// `appraised_at_unix`, plus the deploy claim when the record has a
    /// deploy context. Pure apart from the panic guard, so repeating it on
    /// the same bundle gives the same tree.
    pub fn appraise(&self, bundle: &EvidenceBundle) -> (ClaimTree, Option<AccessMode>, bool) {
        let (mut tree, access, pinned) = appraise_bundle(&BundleAppraisal {
            bundle,
            nonce: &self.nonce,
            tls_peer_spki_sha256: self.tls_peer_spki_sha256,
            owner_pubkey: self.owner_pubkey,
            access: self.access,
            stage: self.stage,
            manifest: &self.manifest,
            policy: &self.policy,
            anchors: &self.anchors,
            collateral: &self.collateral,
            now_unix: self.appraised_at_unix,
            claim_tree_version: self.claim_tree_version,
        });
        if let Some(ctx) = &self.deploy
            && let Some(claim) = deploy_boot_claim(ctx, bundle.boot_id, self.tls_peer_spki_sha256)
        {
            tree.push(claim);
            tree.finalize();
        }
        (tree, access, pinned)
    }
}

/// Inputs to [`appraise_bundle`].
#[derive(Debug, Clone, Copy)]
pub struct BundleAppraisal<'a> {
    /// The bundle.
    pub bundle: &'a EvidenceBundle,
    /// The nonce this client generated.
    pub nonce: &'a [u8],
    /// TLS peer SPKI hash observed on the connection (None offline).
    pub tls_peer_spki_sha256: Option<Digest32>,
    /// Expected owner key.
    pub owner_pubkey: [u8; 32],
    /// Expected access mode, or None to take the ledger's.
    pub access: Option<AccessMode>,
    /// Required stage.
    pub stage: Stage,
    /// Manifest.
    pub manifest: &'a ReleaseManifest,
    /// Local policy.
    pub policy: &'a LocalPolicy,
    /// Anchors.
    pub anchors: &'a TrustAnchors,
    /// Collateral.
    pub collateral: &'a Collateral,
    /// Time.
    pub now_unix: u64,
    /// The claim tree version to write.
    pub claim_tree_version: ClaimTreeVersion,
}

/// Parses the typed body of the first event of `kind` (unverified until
/// the appraisal passes). Only meaningful for kinds that occur once
/// (GENESIS, OWNER_KEY, ENDPOINT_KEY, GATEWAY_READY); use
/// [`ledger_tracker`] for the deployment.
pub fn ledger_body(bundle: &EvidenceBundle, kind: EventKind) -> Option<EventBody> {
    bundle
        .ledger
        .iter()
        .find(|e| e.kind == kind)
        .and_then(|e| EventBody::from_ledger_event(e).ok())
}

/// The access mode recorded in OWNER_KEY.
pub fn ledger_access(bundle: &EvidenceBundle) -> Option<AccessMode> {
    match ledger_body(bundle, EventKind::OwnerKey) {
        Some(EventBody::OwnerKey(b)) => Some(b.access),
        _ => None,
    }
}

/// The owner key recorded in OWNER_KEY.
pub fn ledger_owner_key(bundle: &EvidenceBundle) -> Option<[u8; 32]> {
    match ledger_body(bundle, EventKind::OwnerKey) {
        Some(EventBody::OwnerKey(b)) => b.owner_pubkey_b64.as_slice().try_into().ok(),
        _ => None,
    }
}

/// The endpoint SPKI hash recorded in ENDPOINT_KEY.
pub fn ledger_endpoint_key(bundle: &EvidenceBundle) -> Option<Digest32> {
    match ledger_body(bundle, EventKind::EndpointKey) {
        Some(EventBody::EndpointKey(b)) => Some(b.spki_sha256),
        _ => None,
    }
}

/// The replayed phase, if the ledger replays.
pub fn ledger_phase(bundle: &EvidenceBundle) -> Option<Phase> {
    vopenshell_protocol::replay(&bundle.ledger)
        .ok()
        .map(|o| o.phase)
}

/// The ledger's state after every ledger rule
/// ([`vopenshell_policy_check::parse_ledger`]), if the ledger passes them
/// (unverified until the appraisal passes).
pub fn ledger_tracker(bundle: &EvidenceBundle) -> Option<LedgerTracker> {
    vopenshell_policy_check::parse_ledger(&bundle.ledger)
        .ok()
        .map(|p| p.tracker)
}

/// True if a ledger at `phase` can be at `stage`: pre-deploy is exactly
/// GATEWAY_READY, deployed exactly CLOSED.
pub fn stage_accepts(stage: Stage, phase: Phase) -> bool {
    match stage {
        Stage::PreDeploy => phase == Phase::GatewayReady,
        Stage::Deployed => phase == Phase::Closed,
    }
}

/// The phase a stage accepts, for messages.
pub fn stage_phases(stage: Stage) -> &'static str {
    match stage {
        Stage::PreDeploy => "gateway_ready",
        Stage::Deployed => "closed",
    }
}

/// Wire name of a stage.
pub fn stage_name(stage: Stage) -> &'static str {
    match stage {
        Stage::PreDeploy => "pre-deploy",
        Stage::Deployed => "deployed",
    }
}

/// A one-line description of a ledger's deployment: not deployed yet, in
/// progress, closed (with the serving sandbox) or ended by a FAULT.
pub fn deployment_text(t: &LedgerTracker) -> String {
    let phase = t.phase();
    if t.is_faulted() {
        if t.closed().is_some() {
            "a FAULT after the deployment closed (nothing serves)".to_string()
        } else if t.admit().is_some() {
            "a FAULT during the deployment (nothing serves)".to_string()
        } else {
            "a FAULT before any deployment (nothing serves)".to_string()
        }
    } else if let Some(s) = t.serving_sandbox() {
        format!("deployed and closed: sandbox {} serves", s.name)
    } else if phase.is_deploying() {
        format!("deployment in progress (phase {phase})")
    } else if t.deploy_open() {
        "not deployed yet (deploy is open)".to_string()
    } else {
        format!("not ready for a deployment (phase {phase})")
    }
}

/// Runs the verifier and adds the client's claims. Pure apart from the
/// panic guard. Returns the tree and the access mode appraised (pinned, or
/// the ledger's) with whether it was pinned.
pub fn appraise_bundle(a: &BundleAppraisal<'_>) -> (ClaimTree, Option<AccessMode>, bool) {
    let recorded = ledger_access(a.bundle);
    let (access, pinned) = match a.access {
        Some(m) => (Some(m), true),
        None => (recorded, false),
    };
    // Without any access mode the verifier still needs one; the claim below
    // fails the tree, so the stand-in can never yield a PASS.
    let request = RequestContext {
        nonce: a.nonce.to_vec(),
        tls_peer_spki_sha256: a.tls_peer_spki_sha256,
        expected_owner_pubkey: a.owner_pubkey,
        expected_access: access.unwrap_or(AccessMode::Restricted),
        stage: a.stage,
    };
    let input = AppraisalInput {
        evidence: a.bundle,
        request: &request,
        collateral: a.collateral,
        reference: a.manifest,
        policy: a.policy,
        anchors: a.anchors,
        now_unix: a.now_unix,
        claim_tree_version: a.claim_tree_version,
    };
    let mut tree = match std::panic::catch_unwind(AssertUnwindSafe(|| {
        vopenshell_verifier::appraise(&input)
    })) {
        Ok(t) => t,
        Err(_) => {
            let mut t =
                ClaimTree::of_version(a.claim_tree_version, Some(a.bundle.platform), recorded);
            t.push(Claim::fail(
                CLAIM_VERIFIER,
                "The verifier completed",
                "the verifier panicked; nothing is accepted",
            ));
            t
        }
    };
    if !pinned {
        match access {
            Some(m) => tree.push(
                Claim::new(
                    CLAIM_ACCESS,
                    "Access mode taken from the ledger",
                    ClaimStatus::Info,
                    format!("no expected access mode given; OWNER_KEY records {m}"),
                )
                .with_roots(&[roots::LOC]),
            ),
            None => tree.push(Claim::fail(
                CLAIM_ACCESS,
                "Access mode known",
                "no expected access mode given and the ledger records none (no OWNER_KEY)",
            )),
        }
    }
    if let Some(peer) = a.tls_peer_spki_sha256 {
        let ledger = ledger_endpoint_key(a.bundle);
        if peer != a.bundle.endpoint_spki_sha256 || ledger != Some(peer) {
            tree.push(Claim::fail(
                CLAIM_CHANNEL_RECHECK,
                "TLS peer key equals the evidence's endpoint key (client re-check)",
                format!(
                    "peer {peer}, bundle {}, ENDPOINT_KEY {}",
                    a.bundle.endpoint_spki_sha256,
                    ledger
                        .map(|d| d.to_hex())
                        .unwrap_or_else(|| "missing".into())
                ),
            ));
        }
    }
    tree.finalize();
    (tree, access, pinned)
}

impl VerifiedSession {
    /// True if the appraisal passed.
    pub fn passed(&self) -> bool {
        self.tree.verdict == Verdict::Pass
    }

    /// Verdict.
    pub fn verdict(&self) -> Verdict {
        self.tree.verdict
    }

    /// Replayed ledger phase.
    pub fn phase(&self) -> Option<Phase> {
        ledger_phase(&self.evidence)
    }

    /// How the appraisal used the TD quote's RTMRs (gcp-tdx with RTMR
    /// references: [`TdxMode::TdAndVtpm`] or [`TdxMode::Td`]; otherwise
    /// [`TdxMode::Legacy`]), from its manifest and local policy.
    pub fn tdx_mode(&self) -> TdxMode {
        crate::tdx::mode(
            self.evidence.platform,
            &self.record.manifest,
            &self.record.policy,
        )
    }

    /// The ledger's state as the machine reports it, for display.
    /// Unverified unless the appraisal passed; decisions use
    /// [`VerifiedSession::verified_tracker`].
    pub fn tracker(&self) -> Option<&LedgerTracker> {
        self.tracker.as_ref()
    }

    /// The ledger's state, only if the appraisal passed.
    pub fn verified_tracker(&self) -> anyhow::Result<&LedgerTracker> {
        anyhow::ensure!(
            self.passed(),
            "refusing to use the ledger: the appraisal verdict is {}",
            self.tree.verdict
        );
        self.tracker
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("the ledger does not pass the ledger rules"))
    }

    /// Fails unless the appraisal passed at `stage`, the ledger is at the
    /// phase that stage accepts with no FAULT (pre-deploy: deploy open and
    /// no ADMIT; deployed: the one deployment CLOSED and its sandbox
    /// serving), and the connection's peer key is the key bound in the
    /// evidence and in ENDPOINT_KEY. Called before anything sensitive is
    /// sent.
    pub fn require_usable(&self, stage: Stage) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.passed(),
            "refusing to send: the appraisal verdict is {}",
            self.tree.verdict
        );
        anyhow::ensure!(
            self.stage == stage,
            "refusing to send: the session was appraised at stage {}, {} is required",
            stage_name(self.stage),
            stage_name(stage)
        );
        let t = self.verified_tracker()?;
        let phase = t.phase();
        anyhow::ensure!(
            stage_accepts(stage, phase) && self.phase() == Some(phase),
            "refusing to send: ledger phase is {phase}, {} is required",
            stage_phases(stage)
        );
        anyhow::ensure!(!t.is_faulted(), "refusing to send: the ledger has a FAULT");
        match stage {
            Stage::PreDeploy => anyhow::ensure!(
                t.deploy_open() && t.admit().is_none(),
                "refusing to send: the boot is not waiting for its deployment ({})",
                deployment_text(t)
            ),
            Stage::Deployed => anyhow::ensure!(
                t.is_closed() && t.serving_sandbox().is_some(),
                "refusing to send: the deployment is not closed ({})",
                deployment_text(t)
            ),
        }
        self.check_channel()
    }

    /// The connection's peer key equals the bundle's endpoint key and the
    /// ledger's ENDPOINT_KEY.
    pub fn check_channel(&self) -> anyhow::Result<()> {
        let peer = self.conn.peer_spki_sha256;
        anyhow::ensure!(
            peer == self.evidence.endpoint_spki_sha256,
            "TLS peer key {peer} is not the evidence's endpoint key {}",
            self.evidence.endpoint_spki_sha256
        );
        anyhow::ensure!(
            ledger_endpoint_key(&self.evidence) == Some(peer),
            "TLS peer key {peer} is not the ledger's ENDPOINT_KEY"
        );
        Ok(())
    }

    /// Replaces the connection with a new one pinned to the appraised key.
    pub async fn reconnect_pinned(&mut self) -> anyhow::Result<()> {
        let conn =
            AttestedConnection::connect_pinned(&self.conn.endpoint, self.conn.peer_spki_sha256)
                .await?;
        self.conn = conn;
        Ok(())
    }

    /// Gets the session ready to send, sending nothing: refuses unless the
    /// appraisal passed and the channel is bound, then waits until the
    /// connection can take a request, reconnecting with the key pinned if
    /// it closed.
    pub async fn ensure_ready(&mut self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.passed(),
            "refusing to send: the appraisal verdict is {}",
            self.tree.verdict
        );
        self.check_channel()?;
        if self.conn.ready().await.is_err() {
            tracing::debug!("connection closed; reconnecting with the key pinned");
            self.reconnect_pinned().await?;
        }
        Ok(())
    }

    /// Sends a request over the appraised channel (reconnecting with the
    /// key pinned if the connection closed). Refuses unless the appraisal
    /// passed and the channel is bound.
    pub async fn request(
        &mut self,
        req: Request<ReqBody>,
        max_body: usize,
        timeout: Duration,
    ) -> anyhow::Result<BufferedResponse> {
        self.ensure_ready().await?;
        tokio::time::timeout(timeout, self.conn.send(req, max_body))
            .await
            .map_err(|_| anyhow::anyhow!("request to {} timed out", self.conn.authority))?
    }

    /// Like [`VerifiedSession::request`], but returns the response head
    /// once it arrives (by `deadline`); the body is read by the caller.
    pub async fn request_streaming(
        &mut self,
        req: Request<ReqBody>,
        deadline: tokio::time::Instant,
    ) -> anyhow::Result<hyper::Response<hyper::body::Incoming>> {
        self.ensure_ready().await?;
        tokio::time::timeout_at(deadline, self.conn.send_streaming(req))
            .await
            .map_err(|_| anyhow::anyhow!("request to {} timed out", self.conn.authority))?
    }
}

/// A deployed-stage PASS saved for reuse ([`verify_endpoint_reusing`]):
/// the evidence and the inputs that bind it to this client and to the
/// connection it came over (the nonce sent and the TLS peer key).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedVerification {
    /// Format version, [`SavedVerification::VERSION`].
    pub version: u32,
    /// Endpoint (`host:port`).
    pub endpoint: String,
    /// When the evidence was fetched and appraised, unix seconds.
    pub appraised_at_unix: u64,
    /// The nonce this client sent for the evidence.
    pub nonce: vopenshell_protocol::Base64Bytes,
    /// The TLS peer key of the connection the evidence came over.
    pub spki_sha256: Digest32,
    /// The evidence.
    pub evidence: EvidenceBundle,
}

impl SavedVerification {
    /// The format version this client writes and reads.
    pub const VERSION: u32 = 1;
}

/// Like [`verify_endpoint`], but at stage deployed reuses a PASS saved by an
/// earlier command if it is at most `max_age_secs` old: the client connects
/// with the saved key pinned and appraises the saved evidence again with
/// today's inputs (expectations, manifest, anchors, cached collateral) and
/// the current time. Nothing new is fetched from the machine.
///
/// Why this holds: the evidence binds the endpoint key generated in this
/// boot's memory, and after CLOSED the boot's deployment and policy cannot
/// change. A pinned handshake succeeds only with that boot; after a reboot
/// the key differs, the handshake fails and the client verifies afresh.
/// What reuse does not see: a FAULT after the saved appraisal (the endpoint
/// then answers 503 to every call, see [`forget_verification`]) and changes
/// outside the machine, such as a raised TCB minimum or a revoked release,
/// until the saved PASS is older than `max_age_secs`.
///
/// `max_age_secs` 0 never reuses or saves. Otherwise a fresh PASS at stage
/// deployed is saved, and a fresh result that is not a usable PASS forgets
/// the saved one. A fresh verification that fails forgets it whatever
/// `max_age_secs` is ([`verify_endpoint`]).
pub async fn verify_endpoint_reusing(
    opts: &VerifyOptions,
    state: &StateDir,
    max_age_secs: u64,
) -> anyhow::Result<VerifiedSession> {
    if max_age_secs == 0 || opts.stage != Stage::Deployed {
        return verify_endpoint(opts, state).await;
    }
    let endpoint = opts.endpoint.authority();
    match reuse_saved(opts, state, max_age_secs).await {
        Ok(Some(session)) => return Ok(session),
        Ok(None) => {}
        Err(e) => tracing::debug!("saved verification not reused: {e:#}"),
    }
    let mut session = verify_endpoint(opts, state).await?;
    if session.passed() && session.require_usable(Stage::Deployed).is_ok() {
        let saved = SavedVerification {
            version: SavedVerification::VERSION,
            endpoint: endpoint.clone(),
            appraised_at_unix: session.record.appraised_at_unix,
            nonce: vopenshell_protocol::Base64Bytes(session.nonce.clone()),
            spki_sha256: session.conn.peer_spki_sha256,
            evidence: session.evidence.clone(),
        };
        let written = serde_json::to_vec(&saved)
            .map_err(anyhow::Error::from)
            .and_then(|b| state.save_verification(&endpoint, &b));
        match written {
            Ok(()) => session.notes.push(format!(
                "verification saved for reuse by later commands for {max_age_secs} s"
            )),
            Err(e) => session
                .notes
                .push(format!("verification not saved for reuse: {e:#}")),
        }
    } else if let Err(e) = state.remove_verification(&endpoint) {
        session
            .notes
            .push(format!("saved verification not removed: {e:#}"));
    }
    Ok(session)
}

/// Forgets the saved verification of `endpoint`: after a 503, which a
/// closed deployment answers once it has a FAULT, and after a fresh
/// verification that fails ([`verify_endpoint`]).
pub fn forget_verification(
    state: &StateDir,
    endpoint: &crate::conn::Endpoint,
) -> anyhow::Result<()> {
    state.remove_verification(&endpoint.authority())
}

/// The saved PASS, appraised again over a pinned connection, if it is
/// recent enough and still passes; `None` (and the file removed when it
/// cannot be used any more) otherwise.
async fn reuse_saved(
    opts: &VerifyOptions,
    state: &StateDir,
    max_age_secs: u64,
) -> anyhow::Result<Option<VerifiedSession>> {
    let endpoint = opts.endpoint.authority();
    let Some(bytes) = state.load_verification(&endpoint)? else {
        return Ok(None);
    };
    let saved: SavedVerification = match serde_json::from_slice(&bytes) {
        Ok(s) => s,
        Err(e) => {
            state.remove_verification(&endpoint)?;
            anyhow::bail!("unreadable saved verification: {e}");
        }
    };
    let now = now_unix();
    let age = now.checked_sub(saved.appraised_at_unix);
    let usable = saved.version == SavedVerification::VERSION
        && saved.endpoint == endpoint
        && age.is_some_and(|a| a <= max_age_secs);
    if !usable {
        state.remove_verification(&endpoint)?;
        return Ok(None);
    }
    let age = age.unwrap_or(0);
    let conn = match AttestedConnection::connect_pinned(&opts.endpoint, saved.spki_sha256).await {
        Ok(c) => c,
        Err(e) => {
            // A reboot gives a new key; an unreachable endpoint is reported
            // by the fresh verification that follows.
            state.remove_verification(&endpoint)?;
            anyhow::bail!("pinned connection failed: {e:#}");
        }
    };
    let bundle = saved.evidence;
    let mut notes = vec![format!(
        "verification reused: evidence appraised {age} s ago (limit {max_age_secs} s), appraised again now; the connection is pinned to the key it binds"
    )];
    let collect_opts = CollectOptions {
        min_tdx_tcb_evaluation_data_number: opts.collect.min_tdx_tcb_evaluation_data_number.max(
            min_tdx_tcb_evaluation_data_number(&opts.manifest, &opts.policy),
        ),
        ..opts.collect.clone()
    };
    let collected = collect(&bundle, state, &collect_opts).await;
    notes.extend(collected.notes);
    let record = AppraisalRecord {
        appraised_at_unix: now,
        nonce: saved.nonce.0.clone(),
        tls_peer_spki_sha256: Some(conn.peer_spki_sha256),
        owner_pubkey: opts.owner_pubkey,
        access: opts.access,
        stage: opts.stage,
        policy: opts.policy.clone(),
        manifest: opts.manifest.clone(),
        anchors: opts.anchors.clone(),
        collateral: collected.collateral,
        deploy: None,
        claim_tree_version: ClaimTreeVersion::CURRENT,
    };
    let (tree, access, access_pinned) = record.appraise(&bundle);
    if tree.verdict != Verdict::Pass {
        // Today's inputs do not accept the saved evidence: verify afresh,
        // which gives the authoritative answer.
        state.remove_verification(&endpoint)?;
        return Ok(None);
    }
    let obs = Observation {
        endpoint: endpoint.clone(),
        boot_id: bundle.boot_id,
        spki_sha256: conn.peer_spki_sha256,
        verdict: tree.verdict,
        phase: ledger_phase(&bundle),
        now_unix: now,
    };
    let pin = match state.record_observation(&obs) {
        Ok((p, written)) => {
            if let Err(e) = written {
                notes.push(format!("local state not updated: {e}"));
            }
            Some(p)
        }
        Err(e) => {
            notes.push(format!("local state not updated: {e}"));
            None
        }
    };
    let tracker = ledger_tracker(&bundle);
    let session = VerifiedSession {
        conn,
        evidence: bundle,
        tree,
        nonce: saved.nonce.0,
        access,
        access_pinned,
        stage: opts.stage,
        notes,
        pin,
        record,
        tracker,
    };
    if session.require_usable(Stage::Deployed).is_err() {
        state.remove_verification(&endpoint)?;
        return Ok(None);
    }
    Ok(Some(session))
}

/// Connects (unpinned) and appraises. Returns the session even on FAIL so
/// the caller can print the tree; callers must check
/// [`VerifiedSession::passed`] (or use [`VerifiedSession::request`]) before
/// sending anything else.
///
/// A verification that fails (an error, or a verdict other than PASS)
/// forgets the endpoint's saved verification ([`forget_verification`]), so
/// a later command with reuse verifies afresh instead of reusing a PASS
/// the fresh evidence no longer supports. If it cannot be removed, a FAIL's
/// session carries a note saying so; an error is returned unchanged.
pub async fn verify_endpoint(
    opts: &VerifyOptions,
    state: &StateDir,
) -> anyhow::Result<VerifiedSession> {
    let result = match AttestedConnection::connect(&opts.endpoint).await {
        Ok(conn) => verify_on(conn, opts, state).await,
        Err(e) => Err(e),
    };
    match result {
        Ok(session) if session.passed() => Ok(session),
        Ok(mut session) => {
            if let Err(e) = forget_verification(state, &opts.endpoint) {
                session
                    .notes
                    .push(format!("saved verification not removed: {e:#}"));
            }
            Ok(session)
        }
        Err(e) => {
            if let Err(f) = forget_verification(state, &opts.endpoint) {
                tracing::debug!("saved verification not removed: {f:#}");
            }
            Err(e)
        }
    }
}

/// Appraises over an existing connection (for example a pinned reconnect
/// for the post-deploy check): fresh nonce, evidence, collect, appraise.
pub async fn verify_on(
    mut conn: AttestedConnection,
    opts: &VerifyOptions,
    state: &StateDir,
) -> anyhow::Result<VerifiedSession> {
    let nonce = fresh_nonce()?;
    if conn.ready().await.is_err() {
        conn = AttestedConnection::connect_pinned(&conn.endpoint, conn.peer_spki_sha256).await?;
    }
    // The CC event log is asked for exactly when the manifest's RTMR
    // references make the appraisal use it (an earlier release's endpoint
    // refuses the field, and its manifests carry none).
    let include_ccel = crate::tdx::has_rtmr_references(&opts.manifest);
    let bundle = fetch_evidence(&mut conn, &nonce, include_ccel).await?;
    let mut notes = Vec::new();
    if bundle.nonce_b64.as_slice() != nonce {
        notes.push("the bundle echoes a different nonce; appraisal uses ours".into());
    }
    // The cache must meet the minimum Intel tcbEvaluationDataNumber this
    // appraisal requires (its manifest and policy), whatever the options
    // were built with.
    let collect_opts = CollectOptions {
        min_tdx_tcb_evaluation_data_number: opts.collect.min_tdx_tcb_evaluation_data_number.max(
            min_tdx_tcb_evaluation_data_number(&opts.manifest, &opts.policy),
        ),
        ..opts.collect.clone()
    };
    let collected = collect(&bundle, state, &collect_opts).await;
    notes.extend(collected.notes);
    // One time for the appraisal and the observation, recorded with them.
    let now = now_unix();
    let record = AppraisalRecord {
        appraised_at_unix: now,
        nonce: nonce.to_vec(),
        tls_peer_spki_sha256: Some(conn.peer_spki_sha256),
        owner_pubkey: opts.owner_pubkey,
        access: opts.access,
        stage: opts.stage,
        policy: opts.policy.clone(),
        manifest: opts.manifest.clone(),
        anchors: opts.anchors.clone(),
        collateral: collected.collateral,
        deploy: None,
        claim_tree_version: ClaimTreeVersion::CURRENT,
    };
    let (tree, access, access_pinned) = record.appraise(&bundle);
    let obs = Observation {
        endpoint: opts.endpoint.authority(),
        boot_id: bundle.boot_id,
        spki_sha256: conn.peer_spki_sha256,
        verdict: tree.verdict,
        phase: ledger_phase(&bundle),
        now_unix: now,
    };
    let pin = match state.record_observation(&obs) {
        Ok((p, written)) => {
            if let Err(e) = written {
                notes.push(format!("local state not updated: {e}"));
            }
            Some(p)
        }
        Err(e) => {
            notes.push(format!("local state not updated: {e}"));
            None
        }
    };
    let tracker = ledger_tracker(&bundle);
    Ok(VerifiedSession {
        conn,
        evidence: bundle,
        tree,
        nonce: nonce.to_vec(),
        access,
        access_pinned,
        stage: opts.stage,
        notes,
        pin,
        record,
        tracker,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stage_mapping() {
        assert!(stage_accepts(Stage::PreDeploy, Phase::GatewayReady));
        assert!(!stage_accepts(Stage::PreDeploy, Phase::Closed));
        assert!(stage_accepts(Stage::Deployed, Phase::Closed));
        // A ledger whose deployment is in progress, after a FAULT or before
        // deploy is not at stage deployed.
        for p in [
            Phase::GatewayReady,
            Phase::Admitted,
            Phase::ImageLoaded,
            Phase::ReadBack,
            Phase::Faulted,
        ] {
            assert!(!stage_accepts(Stage::Deployed, p), "{p}");
        }
        assert_eq!(stage_name(Stage::Deployed), "deployed");
        assert_eq!(stage_phases(Stage::Deployed), "closed");
        assert_eq!(
            deployment_text(&LedgerTracker::new()),
            "not ready for a deployment (phase empty)"
        );
    }
}
