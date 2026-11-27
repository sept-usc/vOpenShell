// SPDX-License-Identifier: Apache-2.0

//! vopenshell relying-party library.
//!
//! Flow: open one TLS connection that accepts the endpoint's self-signed
//! certificate but records its SPKI ([`tls`], [`conn`]); send a fresh nonce
//! and get evidence on that connection ([`evidence`]); fetch collateral
//! ([`collect`], network, cached); appraise offline with
//! `vopenshell_verifier::appraise`, passing the recorded SPKI hash as the
//! TLS peer ([`verify`]); only on PASS, use the **same** connection (or a
//! reconnect that pins the appraised key) for the deploy upload
//! ([`deploy`]), agent calls ([`call`]) or WebSocket sessions
//! ([`session`]). A session that did not pass never sends anything else.
//!
//! On gcp-tdx with
//! RTMR references, [`tdx`] decides when to ask for the TD's CC event log
//! and explains the RTMRs for display (the verifier appraises them).
//!
//! Local state and the default owner key live under `~/.vopenshell/` or
//! `$VOPENSHELL_HOME` ([`state`], [`keys`]); private keys are created 0600
//! and never logged. Nothing in the local state is a verification input.

pub mod call;
pub mod collect;
pub mod conn;
pub mod deploy;
pub mod evidence;
pub mod keys;
pub mod render;
pub mod session;
pub mod state;
pub mod tdx;
pub mod timefmt;
pub mod tls;
pub mod verify;

#[cfg(test)]
mod testcert;

pub use conn::{AttestedConnection, Endpoint};
// Re-exported so callers (the CLI) build requests with the same versions.
pub use state::StateDir;
pub use verify::{
    SavedVerification, VerifiedSession, VerifyOptions, forget_verification, verify_endpoint,
    verify_endpoint_reusing,
};
pub use {bytes, http, tokio_tungstenite};
