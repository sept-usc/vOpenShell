// SPDX-License-Identifier: Apache-2.0

//! Small enums and constants shared by every component.

use std::fmt;

use serde::{Deserialize, Serialize};

/// The PCR that holds the ledger (SHA-256 bank).
pub const LEDGER_PCR: u8 = 8;

/// PCRs covered by the TPM quote, SHA-256 bank, in ascending order.
pub const QUOTED_PCRS: [u8; 8] = [0, 2, 4, 7, 8, 11, 12, 13];

/// PCRs a release manifest must pin (design section 2): boot chain 0, 2,
/// 4, 7, 11, plus 12 and 13 appraised as expected values. PCR 8 is the
/// ledger and is appraised by replay instead.
pub const GOLDEN_PCRS: [u8; 7] = [0, 2, 4, 7, 11, 12, 13];

/// Version of the evidence bundle format (2: the ledger of a single
/// deployment, deploy request version [`DEPLOY_REQUEST_VERSION`]).
pub const EVIDENCE_VERSION: u32 = 2;

/// The deploy request format, the only one this build writes and admits
/// (4: one uploaded image and one sandbox; see
/// [`crate::deploy::DeployRequest`]).
pub const DEPLOY_REQUEST_VERSION: u32 = 5;

/// Version of the release manifest format.
pub const MANIFEST_VERSION: u32 = 1;

/// Version of the claim tree format that this build writes
/// ([`ClaimTreeVersion::CURRENT`]).
pub const CLAIM_TREE_VERSION: u32 = ClaimTreeVersion::CURRENT.number();

/// A claim tree format version this build can write. A report records the
/// version it was written with, and a checker derives the tree again with
/// that version, so a later version can change the tree while a report
/// written with this one still reproduces exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimTreeVersion {
    /// 4: one deployment per boot; claim ids are unqualified (see
    /// [`crate::claims::ids`]), and `deploy.closed` states that the closing
    /// step destroyed the provisioning identity.
    V4,
}

impl ClaimTreeVersion {
    /// The version this build writes.
    pub const CURRENT: Self = Self::V4;

    /// Every version this build can write, oldest first.
    pub const ALL: [Self; 1] = [Self::V4];

    /// The number recorded in a claim tree and a report.
    pub const fn number(self) -> u32 {
        match self {
            Self::V4 => 4,
        }
    }

    /// The version with this number, if this build can write it.
    pub fn from_number(n: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.number() == n)
    }
}

/// The hardware/cloud platform that produced evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Platform {
    /// Google Cloud N2D with AMD SEV-SNP and Google's vTPM.
    GcpSnp,
    /// Google Cloud C3 with Intel TDX and Google's vTPM.
    GcpTdx,
    /// Software stand-in for tests. Accepted only with an explicit
    /// `--allow-mock`; it proves nothing.
    Mock,
}

impl Platform {
    /// All platforms.
    pub const ALL: [Platform; 3] = [Platform::GcpSnp, Platform::GcpTdx, Platform::Mock];

    /// Wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            Platform::GcpSnp => "gcp-snp",
            Platform::GcpTdx => "gcp-tdx",
            Platform::Mock => "mock",
        }
    }
}

impl fmt::Display for Platform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Who may call the agents of a boot through `/agent/*` (design appendix A).
///
/// One rule: the callers the deploy request names (recorded in ADMIT,
/// effective once CLOSED) are everyone who may call in restricted mode; the
/// owner key deploys but has no call right of its own (an owner who wants
/// to call lists its key). In public mode anyone may call.
///
/// The mode is fixed at boot (GCE metadata `vopenshell-access`, mock
/// `--mock-access`), recorded in OWNER_KEY, and every deploy request must
/// name the same mode. The wire names of the earlier three modes
/// (`private`, `allowlist`) are not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AccessMode {
    /// Only the callers the deploy request names: `/agent/*` calls and
    /// sessions need the signature of one of their keys, which is
    /// effective once CLOSED is recorded. The request names at least one.
    Restricted,
    /// Anyone: `/agent/*` calls carry no signature.
    Public,
}

impl AccessMode {
    /// All modes.
    pub const ALL: [AccessMode; 2] = [AccessMode::Restricted, AccessMode::Public];

    /// Wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            AccessMode::Restricted => "restricted",
            AccessMode::Public => "public",
        }
    }

    /// Parses a wire name (exact, lowercase).
    pub fn from_wire(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.as_str() == s)
    }

    /// True if `/agent/*` calls must carry a signature (restricted mode).
    pub fn requires_signature(self) -> bool {
        self == AccessMode::Restricted
    }

    /// True if deploy requests name callers (restricted mode, which needs
    /// at least one; public mode takes none).
    pub fn allows_callers(self) -> bool {
        self == AccessMode::Restricted
    }
}

impl fmt::Display for AccessMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The in-CVM services that may append ledger events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Writer {
    /// `vopenshell-attestd` itself.
    Attestd,
    /// `vopenshell-guest endpoint`.
    Endpoint,
    /// `vopenshell-guest controller`.
    Controller,
}

impl Writer {
    /// Wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            Writer::Attestd => "attestd",
            Writer::Endpoint => "endpoint",
            Writer::Controller => "controller",
        }
    }
}

impl fmt::Display for Writer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claim_tree_versions() {
        assert_eq!(CLAIM_TREE_VERSION, 4);
        assert_eq!(EVIDENCE_VERSION, 2);
        assert_eq!(DEPLOY_REQUEST_VERSION, 5);
        assert_eq!(
            ClaimTreeVersion::ALL.last(),
            Some(&ClaimTreeVersion::CURRENT)
        );
        for v in ClaimTreeVersion::ALL {
            assert_eq!(ClaimTreeVersion::from_number(v.number()), Some(v));
        }
        for n in [0, 1, 2, 3, 5, u32::MAX] {
            assert_eq!(ClaimTreeVersion::from_number(n), None, "{n}");
        }
    }

    #[test]
    fn wire_names() {
        assert_eq!(
            serde_json::to_string(&Platform::GcpSnp).unwrap(),
            "\"gcp-snp\""
        );
        assert_eq!(
            serde_json::to_string(&Platform::GcpTdx).unwrap(),
            "\"gcp-tdx\""
        );
        assert_eq!(serde_json::to_string(&Platform::Mock).unwrap(), "\"mock\"");
        for m in AccessMode::ALL {
            assert_eq!(serde_json::to_string(&m).unwrap(), format!("\"{m}\""));
            assert_eq!(AccessMode::from_wire(m.as_str()), Some(m));
        }
        assert_eq!(
            serde_json::to_string(&AccessMode::Restricted).unwrap(),
            "\"restricted\""
        );
        assert!(AccessMode::Restricted.requires_signature());
        assert!(!AccessMode::Public.requires_signature());
        assert!(AccessMode::Restricted.allows_callers());
        assert!(!AccessMode::Public.allows_callers());
        assert_eq!(
            serde_json::to_string(&Writer::Controller).unwrap(),
            "\"controller\""
        );
        // Legacy scenario names and other spellings are refused.
        for bad in [
            "\"s1\"",
            "\"s2\"",
            "\"Private\"",
            "\"PUBLIC\"",
            "\"allow-list\"",
            // The earlier modes are not read as either current one.
            "\"private\"",
            "\"allowlist\"",
        ] {
            assert!(serde_json::from_str::<AccessMode>(bad).is_err(), "{bad}");
        }
        assert_eq!(AccessMode::from_wire("s1"), None);
        for p in Platform::ALL {
            assert_eq!(serde_json::to_string(&p).unwrap(), format!("\"{p}\""));
            assert_eq!(
                serde_json::from_str::<Platform>(&format!("\"{p}\"")).unwrap(),
                p
            );
        }
        // Other spellings of the platforms are refused.
        for bad in [
            "\"gcp_tdx\"",
            "\"GcpTdx\"",
            "\"gcp-TDX\"",
            "\"tdx\"",
            "\"gce-tdx\"",
        ] {
            assert!(serde_json::from_str::<Platform>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn pcr_sets_are_consistent() {
        assert!(QUOTED_PCRS.windows(2).all(|w| w[0] < w[1]));
        assert!(QUOTED_PCRS.contains(&LEDGER_PCR));
        assert!(GOLDEN_PCRS.iter().all(|p| QUOTED_PCRS.contains(p)));
        assert!(!GOLDEN_PCRS.contains(&LEDGER_PCR));
    }
}
