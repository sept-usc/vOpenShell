// SPDX-License-Identifier: Apache-2.0

//! Pure appraisal of vopenshell evidence.
//!
//! [`appraise()`] is a pure function: no network, no filesystem, no clock
//! (the caller passes `now_unix`). It never trusts a value from the machine
//! that it can recompute, and it fails closed: a missing root, certificate,
//! report or collateral is a FAIL or NOT_READY claim, never a PASS. There is
//! no fake or fallback path; mock evidence is accepted only when the
//! caller's [`LocalPolicy::allow_mock`] is set, and the result is then
//! marked as mock.
//!
//! Layers (ARCHITECTURE.md section 7):
//! - [`evidence`]: one signed format each (SNP report, TDX quote with
//!   Intel's collateral, TPM quote, GCE AK certificate chain, ledger);
//! - [`profiles`]: platform profiles returning [`profiles::PlatformClaims`];
//! - [`runtimes`]: the OpenShell read-back and `live` appraisal, and the
//!   effective policy against the admitted one ([`runtimes::policy`]);
//! - core ([`appraise()`]): rd recomputation, ledger replay through the
//!   shared ledger tracker, stage, owner key, access mode and callers,
//!   channel binding and the claim tree (P1 to P4, S1, D1, W1, W2, F1; the
//!   boot's one deployment and one sandbox, so every check has one
//!   unqualified id; see [`claim_ids`]).
//!
//! Trust anchors ([`anchors`]): the AMD Milan ARK/ASK, the Google EK/AK
//! root and the Intel SGX Root CA are embedded and hash-pinned, and chosen
//! per platform ([`TrustAnchors::builtin_for`]).
//!
//! Feature `mock-signer` exposes `test_support` (deterministic signers for
//! synthetic evidence) to other crates. It adds no verification path.
//!
//! Dependency rule: this crate depends only on `vopenshell-protocol`,
//! `vopenshell-policy-check` (which uses the vendored upstream policy
//! schema, `third_party/openshell-policy-schema`) and pure Rust
//! verification libraries, so it can later build for wasm32.

pub mod anchors;
pub mod appraise;
pub mod claim_ids;
mod der_lite;
pub mod error;
pub mod evidence;
pub mod input;
pub mod profiles;
#[cfg(any(test, feature = "mock-signer"))]
pub mod record;
pub mod runtimes;
#[cfg(any(test, feature = "mock-signer"))]
pub mod test_support;
mod x509;

#[cfg(test)]
mod tests;

pub use anchors::{AmdChain, AmdProduct, TrustAnchors};
pub use appraise::appraise;
pub use error::VerifyError;
pub use input::{
    AppraisalInput, Collateral, LocalPolicy, RequestContext, SignedJson, Stage, TdxAnchor,
    TdxCollateral, TdxMode,
};
