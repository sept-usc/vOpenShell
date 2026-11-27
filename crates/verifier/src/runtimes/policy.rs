// SPDX-License-Identifier: Apache-2.0

//! The effective policy against the admitted one (claim `policy.effective`).
//!
//! The model of upstream's policy conversion, the comparison and the policy
//! rules for the sandbox inside the CVM live in the pure crate
//! `vopenshell-policy-check`, which the client and the guest controller
//! (before ADMIT) run too. This module re-exports it under its former path.

pub use vopenshell_policy_check::*;
