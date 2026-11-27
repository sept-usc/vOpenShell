// SPDX-License-Identifier: Apache-2.0

//! Inputs to [`crate::appraise()`].

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use vopenshell_protocol::{
    AccessMode, Base64Bytes, ClaimTreeVersion, Digest32, EvidenceBundle, GceInstance, Platform,
    ReleaseManifest, TcbVersion, TdxHostReference,
};

use crate::anchors::TrustAnchors;

/// Which ledger stage the caller requires (`pre-deploy` or `deployed` on
/// the wire).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Stage {
    /// Before the deploy: the last event must be GATEWAY_READY (the owner
    /// is about to upload the deployment on this connection). Expectations
    /// about a deployment are still evaluated, never ignored: nothing is
    /// deployed yet, so an expected deployment, image, policy or policy hash
    /// fails `deploy.admit`, and a non-empty expected caller set fails
    /// `access.callers`.
    PreDeploy,
    /// After the deploy: the last event must be CLOSED. A ledger that ends
    /// between ADMIT and CLOSED (the deployment is in progress) is
    /// NOT_READY, never PASS; a FAULT anywhere is FAIL.
    Deployed,
}

/// What the caller itself knows about this request. Never taken from the
/// machine.
#[derive(Debug, Clone)]
pub struct RequestContext {
    /// The nonce the caller generated and sent for this evidence.
    pub nonce: Vec<u8>,
    /// SHA-256 of the TLS peer's SPKI on the connection that returned the
    /// evidence. `None` only for offline appraisal of a saved bundle, which
    /// then cannot pass the channel claim.
    pub tls_peer_spki_sha256: Option<Digest32>,
    /// The owner's Ed25519 public key (R-OWN), a local input. Never from
    /// instance metadata.
    pub expected_owner_pubkey: [u8; 32],
    /// The access mode the caller expects (`--access`): OWNER_KEY and every
    /// admitted request must name it.
    pub expected_access: AccessMode,
    /// Required ledger stage.
    pub stage: Stage,
}

/// Collateral fetched by the client (`collect`), not by the machine.
#[derive(Debug, Clone, Default)]
pub struct Collateral {
    /// VCEK certificate (DER) for the report's chip and reported TCB, from
    /// AMD KDS. Tried after the bundle's VCEK and the certificate table's;
    /// the first candidate that verifies is used.
    pub vcek_der: Option<Vec<u8>>,
    /// Extra Google AK intermediates (DER), for example fetched once from
    /// the AK certificate's AIA URL.
    pub ak_intermediates_der: Vec<Vec<u8>>,
    /// Intel collateral for a gcp-tdx quote, from Intel PCS.
    pub tdx: Option<TdxCollateral>,
}

/// A signed Intel PCS JSON document (TCB info or QE identity) as
/// downloaded: Intel signs the exact bytes of the inner value, so the body
/// is kept raw and never re-serialized.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SignedJson {
    /// The raw HTTP response body.
    pub body: Vec<u8>,
    /// The issuer chain (DER) from the response header, leaf (the TCB
    /// signing certificate) first. Must chain to the pinned Intel root.
    pub issuer_chain_der: Vec<Vec<u8>>,
}

/// Intel collateral for one TDX quote. A missing item makes the TDX check
/// NOT CHECKED (verdict NOT_READY), never PASS.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TdxCollateral {
    /// TCB info for the PCK certificate's FMSPC (`/tdx/certification/v4/tcb`).
    pub tcb_info: Option<SignedJson>,
    /// TDX quoting enclave identity (`/tdx/certification/v4/qe/identity`).
    pub qe_identity: Option<SignedJson>,
    /// CRL (DER) of the PCK intermediate CA that issued the PCK certificate.
    pub pck_crl_der: Option<Vec<u8>>,
    /// CRL (DER) of the Intel SGX Root CA.
    pub root_ca_crl_der: Option<Vec<u8>>,
}

/// The verifying party's local policy (R-LOC).
///
/// Every expectation is optional and applies at both stages; at stage
/// pre-deploy nothing is deployed, so an expectation about the deployment
/// fails `deploy.admit`.
#[derive(Debug, Clone, Default)]
pub struct LocalPolicy {
    /// Accept mock platform evidence. Off by default; the CLI sets it only
    /// with an explicit `--allow-mock`.
    pub allow_mock: bool,
    /// Expected policy YAML of the sandbox (`--expect-policy FILE`),
    /// compared byte for byte with the sandbox's `policy_yaml` in ADMIT in
    /// `policy.effective`, which also compares the effective policy
    /// OpenShell reports with it.
    pub expected_policy: Option<String>,
    /// Expected OpenShell `policy_hash` of the sandbox
    /// (`--expect-policy-hash HASH`), from its admission tuple in READBACK
    /// (`policy.readback`). Compared after normalization (an optional
    /// `sha256:` prefix removed, ASCII lowercase).
    pub expected_policy_hash: Option<String>,
    /// Expected `SHA-256(canonical(request))` of ADMIT (`--expect-deploy
    /// SHA256`; the owner knows what it signed), checked by `deploy.admit`.
    pub expected_deploy: Option<Digest32>,
    /// Expected image ID (`--expect-image sha256:<hex>`): the ID of the
    /// uploaded image, which IMAGE records and the workload runs
    /// (`deploy.image`).
    pub expected_image: Option<Digest32>,
    /// The exact set of effective caller keys, the owner key included only
    /// if the deployment lists it (`--expect-callers k1,k2`; an empty set
    /// expects no callers).
    pub expected_callers: Option<BTreeSet<[u8; 32]>>,
    /// The key the caller will sign `/agent/*` calls with (`call
    /// --caller-key`): `access.callers` fails unless the access mode
    /// accepts it (in restricted mode an effective caller key, the owner key
    /// only if listed; public mode takes no signature).
    pub caller_pubkey: Option<[u8; 32]>,
    /// Expect per-caller isolation (`--expect-per-caller`): `access.callers`
    /// fails unless the deployment gives each caller key its own sandbox.
    pub expect_per_caller: bool,
    /// An SNP TCB floor that raises the manifest's floor componentwise
    /// (gcp-snp only: set with a gcp-tdx manifest, it fails `platform.tdx`
    /// rather than being ignored).
    pub min_tcb: Option<TcbVersion>,
    /// A minimum Intel `tcbEvaluationDataNumber` that raises the manifest's
    /// (gcp-tdx only).
    pub min_tdx_tcb_evaluation_data_number: Option<u32>,
    /// The hardware anchors of a gcp-tdx appraisal whose release manifest
    /// carries RTMR references (`--tdx-anchor`); `None` takes the default,
    /// [`TdxAnchor::TdAndVtpm`] ([`TdxMode::of`]). Set with any other
    /// manifest or platform, it fails `evidence.shape` rather than being
    /// ignored.
    pub tdx_anchor: Option<TdxAnchor>,
    /// RTMR0 host entries the caller accepts besides the manifest's
    /// (`--tdx-host-reference`). Together with the manifest's they must be
    /// a valid set ([`vopenshell_protocol::manifest::validate_tdx_hosts`]:
    /// unique labels, at most 64 candidates), or `evidence.shape` fails;
    /// like [`LocalPolicy::tdx_anchor`], they need a manifest with RTMR
    /// references.
    pub tdx_host_references: Vec<TdxHostReference>,
    /// The GCE instance the TD quote's MROWNER must name
    /// (`--expect-gce-instance`; `platform.tdx.mrowner`). Like
    /// [`LocalPolicy::tdx_anchor`], it needs a manifest with RTMR
    /// references.
    pub expected_gce_instance: Option<GceInstance>,
}

/// The hardware anchors a gcp-tdx appraisal with RTMR references requires
/// (`td+vtpm` or `td` on the wire and the command line).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TdxAnchor {
    /// Both roots (the default): the RTMR claims are required next to the
    /// vTPM claims, and the ledger is anchored by a verified PCR 8 and by
    /// the Intel-signed REPORTDATA.
    #[serde(rename = "td+vtpm")]
    TdAndVtpm,
    /// The TD quote alone: the ledger is anchored by REPORTDATA, and the
    /// vTPM claims corroborate (a FAIL stays a FAIL, NOT CHECKED becomes
    /// INFO).
    #[serde(rename = "td")]
    Td,
}

impl TdxAnchor {
    /// The wire and command-line name: `td+vtpm` or `td`.
    pub fn as_str(self) -> &'static str {
        match self {
            TdxAnchor::TdAndVtpm => "td+vtpm",
            TdxAnchor::Td => "td",
        }
    }
}

impl fmt::Display for TdxAnchor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for TdxAnchor {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "td+vtpm" => Ok(TdxAnchor::TdAndVtpm),
            "td" => Ok(TdxAnchor::Td),
            _ => Err(format!("unknown TDX anchor {s:?}: expected td+vtpm or td")),
        }
    }
}

/// How a gcp-tdx appraisal uses the TD quote's RTMRs. It comes from the
/// release manifest and the local policy, never from the evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TdxMode {
    /// No RTMR references in the manifest (and every platform other than
    /// gcp-tdx): the RTMRs are reported, not appraised, and the ledger is
    /// anchored by the vTPM's PCR 8, as before RTMR references existed.
    Legacy,
    /// RTMR references and no anchor or `td+vtpm` in the policy: the RTMR
    /// claims are required next to every vTPM claim, and the ledger needs
    /// both anchors.
    TdAndVtpm,
    /// RTMR references and the anchor `td`: the ledger is anchored by
    /// REPORTDATA and the image by the RTMRs; the vTPM corroborates.
    Td,
}

impl TdxMode {
    /// The mode of an appraisal of `platform` evidence against `reference`
    /// under `policy`. Any RTMR reference selects an RTMR mode, so a
    /// partial set is appraised (and refused by the manifest's validation)
    /// as malformed, never as absent.
    pub fn of(platform: Platform, reference: &ReleaseManifest, policy: &LocalPolicy) -> Self {
        let references = platform == Platform::GcpTdx
            && reference
                .tdx
                .as_ref()
                .is_some_and(|t| t.has_rtmr_references());
        match (references, policy.tdx_anchor) {
            (false, _) => TdxMode::Legacy,
            (true, None | Some(TdxAnchor::TdAndVtpm)) => TdxMode::TdAndVtpm,
            (true, Some(TdxAnchor::Td)) => TdxMode::Td,
        }
    }

    /// True in the modes that appraise the RTMRs.
    pub fn appraises_rtmrs(self) -> bool {
        self != TdxMode::Legacy
    }
}

impl LocalPolicy {
    /// The expectations about the deployment that are set, by flag name
    /// (`deploy.admit` names them when nothing is deployed).
    pub fn deployment_expectations(&self) -> Vec<&'static str> {
        [
            (self.expected_deploy.is_some(), "--expect-deploy"),
            (self.expected_image.is_some(), "--expect-image"),
            (self.expected_policy.is_some(), "--expect-policy"),
            (self.expected_policy_hash.is_some(), "--expect-policy-hash"),
        ]
        .into_iter()
        .filter_map(|(set, flag)| set.then_some(flag))
        .collect()
    }
}

/// Everything [`crate::appraise()`] needs.
#[derive(Debug, Clone, Copy)]
pub struct AppraisalInput<'a> {
    /// From the machine; self-authenticating.
    pub evidence: &'a EvidenceBundle,
    /// From the caller's own state.
    pub request: &'a RequestContext,
    /// From `collect`.
    pub collateral: &'a Collateral,
    /// The release manifest (R-PUB).
    pub reference: &'a ReleaseManifest,
    /// Local policy (R-LOC).
    pub policy: &'a LocalPolicy,
    /// Pinned roots.
    pub anchors: &'a TrustAnchors,
    /// Current time, unix seconds (certificate validity).
    pub now_unix: u64,
    /// The claim tree format version to write: [`ClaimTreeVersion::CURRENT`],
    /// the only one this build writes.
    pub claim_tree_version: ClaimTreeVersion,
}

/// A signed Intel PCS JSON document ([`SignedJson`]), serialized: the raw
/// body in base64 (never re-encoded JSON, whose bytes Intel's signature
/// would no longer cover) and the issuer chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedJsonRecord {
    /// The raw HTTP response body.
    pub body_b64: Base64Bytes,
    /// The issuer chain (DER), as in the response header.
    pub issuer_chain_der_b64: Vec<Base64Bytes>,
}
