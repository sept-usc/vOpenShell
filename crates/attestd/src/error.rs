// SPDX-License-Identifier: Apache-2.0

//! Error classes for ledger and evidence operations.
//!
//! The class decides what the daemon does next:
//! - [`AttestdError::Rejected`]: the request was refused before anything
//!   changed; the caller gets the reason.
//! - [`AttestdError::Platform`]: a platform call failed, nothing was
//!   recorded and PCR 8 is known to be unchanged; the caller may retry.
//! - [`AttestdError::Fatal`]: the in-memory ledger and PCR 8 may disagree.
//!   The ledger is poisoned and the daemon exits non-zero so that the
//!   unit's `OnFailure=` fires.

use std::fmt::Display;

/// An attestd operation error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AttestdError {
    /// Refused; nothing changed.
    #[error("{0}")]
    Rejected(String),
    /// Platform failure; nothing recorded, PCR 8 unchanged.
    #[error("platform error: {0}")]
    Platform(String),
    /// Ledger and PCR 8 may disagree; the daemon must stop.
    #[error("fatal: {0}")]
    Fatal(String),
}

impl AttestdError {
    /// Builds a [`AttestdError::Rejected`].
    pub fn rejected(reason: impl Display) -> Self {
        Self::Rejected(reason.to_string())
    }

    /// Builds a [`AttestdError::Platform`].
    pub fn platform(reason: impl Display) -> Self {
        Self::Platform(reason.to_string())
    }

    /// Builds a [`AttestdError::Fatal`].
    pub fn fatal(reason: impl Display) -> Self {
        Self::Fatal(reason.to_string())
    }

    /// True for [`AttestdError::Fatal`].
    pub fn is_fatal(&self) -> bool {
        matches!(self, Self::Fatal(_))
    }
}
