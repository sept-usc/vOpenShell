// SPDX-License-Identifier: Apache-2.0

//! Verifier errors.

use thiserror::Error;
use vopenshell_protocol::ProtocolError;

/// Why a check failed. [`VerifyError::MissingCollateral`] maps to a
/// NOT CHECKED claim (verdict NOT_READY); everything else maps to FAIL.
#[derive(Debug, Error)]
pub enum VerifyError {
    /// A protocol-level format or validation error.
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
    /// SNP report parsing, signature, chain or policy failure.
    #[error("SNP: {0}")]
    Snp(String),
    /// TDX quote parsing, signature, certificate chain, collateral or
    /// policy failure.
    #[error("TDX: {0}")]
    Tdx(String),
    /// TPM structure parsing, signature, qualifying data or PCR failure.
    #[error("TPM: {0}")]
    Tpm(String),
    /// AK certificate chain, validity, identity or key-match failure.
    #[error("AK certificate: {0}")]
    AkCert(String),
    /// Ledger replay, body, stage or signature failure.
    #[error("ledger: {0}")]
    Ledger(String),
    /// Collateral (for example the VCEK, or Intel's TCB info, QE identity
    /// or CRLs) or a trust anchor is missing.
    #[error("missing collateral: {0}")]
    MissingCollateral(String),
}

impl VerifyError {
    /// True if the failure means "could not check" rather than "checked
    /// and false".
    pub fn is_not_ready(&self) -> bool {
        matches!(self, VerifyError::MissingCollateral(_))
    }
}
