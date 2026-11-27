// SPDX-License-Identifier: Apache-2.0

//! Error type shared by the protocol helpers.

use thiserror::Error;

/// Errors returned by the protocol encoders, decoders and checks.
///
/// Every helper in this crate fails closed: malformed input is an error, never
/// a silently corrected value.
#[derive(Debug, Error)]
pub enum ProtocolError {
    /// A JSON number was not an integer. Canonical JSON has no floats.
    #[error("canonical JSON does not allow non-integer numbers: {0}")]
    NonIntegerNumber(String),

    /// Bytes claimed to be canonical JSON are not in canonical form.
    #[error("input is not canonical JSON")]
    NotCanonical,

    /// Canonical JSON parsed into a type does not re-encode to the same
    /// bytes, for example a struct sent as an array of its fields.
    #[error(
        "input is not the canonical encoding of {0} (it re-encodes differently, for example an array where an object is expected)"
    )]
    NotTypedCanonical(&'static str),

    /// serde_json failed to encode or decode a value.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// A length-prefixed field is longer than `u32::MAX` bytes.
    #[error("field of {0} bytes is too long for a u32 length prefix")]
    TooLong(usize),

    /// A value exceeds a documented size limit.
    #[error("{what} is {actual} bytes, limit is {limit}")]
    SizeLimit {
        /// What was too large.
        what: &'static str,
        /// The actual size.
        actual: usize,
        /// The limit.
        limit: usize,
    },

    /// A hex string was malformed (wrong length, uppercase, or not hex).
    #[error("invalid hex for {what}: {reason}")]
    Hex {
        /// The field being decoded.
        what: &'static str,
        /// Why decoding failed.
        reason: String,
    },

    /// A base64 string was malformed.
    #[error("invalid base64: {0}")]
    Base64(String),

    /// A field had the wrong length after decoding.
    #[error("{what} must be {expected} bytes, got {actual}")]
    Length {
        /// The field being decoded.
        what: &'static str,
        /// The expected length.
        expected: usize,
        /// The actual length.
        actual: usize,
    },

    /// A ledger event sequence number is out of order.
    #[error("ledger event at index {index} has seq {seq}")]
    Sequence {
        /// Position in the event list.
        index: usize,
        /// The sequence number the event claims.
        seq: u64,
    },

    /// A ledger event digest does not match the recomputed digest.
    #[error("ledger event {seq} digest mismatch")]
    DigestMismatch {
        /// The sequence number of the event.
        seq: u64,
    },

    /// An event kind is not allowed in the current ledger phase.
    #[error("event {kind} is not allowed in phase {phase}")]
    PhaseViolation {
        /// The event kind (wire name).
        kind: &'static str,
        /// The phase (wire name).
        phase: &'static str,
    },

    /// An event body did not match the schema for its kind.
    #[error("invalid {kind} body: {reason}")]
    InvalidBody {
        /// The event kind (wire name).
        kind: &'static str,
        /// What was wrong.
        reason: String,
    },

    /// An event or a deploy request breaks a rule that relates it to
    /// earlier events of the ledger ([`crate::tracker::LedgerTracker`]):
    /// bindings to GENESIS, OWNER_KEY, ADMIT, IMAGE and READBACK, and the
    /// READBACK bound the admitted sandbox allows
    /// ([`crate::tracker::readback_bound`]). The per-kind size caps fail as
    /// [`ProtocolError::SizeLimit`].
    #[error("{kind} refused: {reason}")]
    LedgerRule {
        /// The event kind (wire name).
        kind: &'static str,
        /// What was wrong.
        reason: String,
    },

    /// A structural validation rule failed.
    #[error("invalid {what}: {reason}")]
    Invalid {
        /// The object being validated.
        what: &'static str,
        /// What was wrong.
        reason: String,
    },

    /// An attestd response carried `ok: false`.
    #[error("attestd error: {0}")]
    Remote(String),
}

/// Result alias for the protocol crate.
pub type Result<T, E = ProtocolError> = std::result::Result<T, E>;
