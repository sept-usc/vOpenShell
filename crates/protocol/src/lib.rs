// SPDX-License-Identifier: Apache-2.0

//! Shared vopenshell types and formats.
//!
//! This crate is the contract between the in-CVM half (attestd, guest) and
//! the verifying half (verifier, client, cli). It does no I/O and links no
//! platform code. Formats (normative for v0; see `docs/design.md`):
//!
//! | Item | Where |
//! |---|---|
//! | Canonical JSON | [`canonical`] |
//! | `lp(x)`, domain tags, hashes | [`encoding`] |
//! | Event digest, PCR 8 extend, linear phase machine, per-kind caps, replay | [`ledger`] |
//! | Typed event bodies | [`events`] |
//! | Ledger rules that bind events to earlier ones | [`tracker`] |
//! | The shared pre-ADMIT check | [`admit`] |
//! | Ed25519 key and signature checks | [`keys`] |
//! | rd, qd (over the SNP report or TDX quote), mock report/quote | [`binding`] |
//! | `live` record and hash | [`live`] |
//! | Deploy request, image sources, signature message, secrets | [`deploy`] |
//! | Agent call signatures (restricted access) | [`call`] |
//! | Release manifest | [`manifest`] |
//! | TD attributes policy, GCE MROWNER | [`tdx`] |
//! | Evidence bundle | [`evidence`] |
//! | TDX CC event log (CCEL): parse, replay to RTMR0..3; TDX quote offsets | [`ccel`] |
//! | Claim tree | [`claims`] |
//! | attestd UDS API | [`attestd_api`] |
//! | Endpoint HTTPS API | [`endpoint_api`] |
//!
//! Encoding conventions: fixed-size digests are lowercase hex, blobs are
//! standard padded base64 ([`bytes`]); JSON field names carry `_b64` or
//! `_sha256` suffixes where the encoding is not obvious.

pub mod admit;
pub mod attestd_api;
pub mod binding;
pub mod bytes;
pub mod call;
pub mod canonical;
pub mod ccel;
pub mod claims;
pub mod common;
pub mod deploy;
pub mod encoding;
pub mod endpoint_api;
pub mod error;
pub mod events;
pub mod evidence;
pub mod keys;
pub mod ledger;
pub mod live;
pub mod manifest;
pub mod tdx;
pub mod tracker;

pub use admit::{AdmitPlan, admit_check};
pub use attestd_api::{
    AppendResponse, AttestdRequest, ErrorResponse, EvidenceResponse, LedgerResponse, LiveResponse,
    StatusResponse,
};
pub use binding::{RdInput, compute_qd, compute_rd};
pub use bytes::{Base64Bytes, BootId, Digest32, Digest48, Digest64};
pub use canonical::{canonical_bytes, parse_canonical, to_canonical_vec};
pub use claims::{Claim, ClaimStatus, ClaimTree, Verdict};
pub use common::{
    AccessMode, ClaimTreeVersion, GOLDEN_PCRS, LEDGER_PCR, Platform, QUOTED_PCRS, Writer,
};
pub use deploy::{
    DeployRequest, DeploySecrets, ImageSource, Isolation, ProviderRef, SandboxResources,
    SandboxSpec, ServiceSpec, SignedDeployRequest, deploy_digest, deploy_signing_message,
};
pub use encoding::{lp, sha256, sha384, sha512};
pub use error::{ProtocolError, Result};
pub use events::{
    AdmissionTuple, AdmitBody, CgroupLimits, ClosedBody, EndpointKeyBody, EventBody, FaultBody,
    GatewayReadyBody, GenesisBody, ImageBody, MountSummary, OwnerKeyBody, ReadbackBody,
    ResourcesReadback, SandboxReadback, SandboxState, ServiceReadback, WorkloadProjection,
};
pub use evidence::{EvidenceBundle, HashAlg, MockEvidence, SnpEvidence, TdxEvidence, TpmEvidence};
pub use ledger::{EventKind, LedgerEvent, Phase, ReplayOutcome, event_digest, pcr_extend, replay};
pub use live::{ContainerRole, LiveContainer, LiveMask, LiveScope, LiveState, LiveUnits};
pub use manifest::{
    ReleaseManifest, Rtmr0Reference, TcbVersion, TdxHostReference, TdxReference, TdxRtmrReferences,
};
pub use tdx::{GceInstance, HexU64};
pub use tracker::{
    IncludeWorkdirRule, LedgerTracker, ParsedLedger, parse_ledger, parse_ledger_with,
};

#[cfg(test)]
mod vectors;
