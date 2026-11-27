// SPDX-License-Identifier: Apache-2.0

//! The claim tree: the verifier's output.
//!
//! Each [`Claim`] states one conclusion, its status, the roots of trust it
//! rests on and the assumptions it inherits. The overall [`Verdict`] is PASS
//! only if every claim, recursively, is [`ClaimStatus::Pass`] or
//! [`ClaimStatus::Info`], and at least one is [`ClaimStatus::Pass`].
//!
//! Claim text quotes evidence (names, versions, reasons), which is
//! untrusted: text renderings pass every string through
//! [`escape_control_chars`] so a hostile bundle cannot drive the terminal.

use std::borrow::Cow;
use std::fmt::{self, Write as _};

use serde::{Deserialize, Serialize};

use crate::common::{AccessMode, ClaimTreeVersion, Platform};

/// Makes untrusted text safe to print on a terminal: every control
/// character (C0 including newline and tab, DEL, and C1, so ESC and CSI
/// too) becomes a visible `\u{..}` escape. Other text is returned as is.
pub fn escape_control_chars(s: &str) -> Cow<'_, str> {
    if !s.chars().any(char::is_control) {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        if c.is_control() {
            let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
        } else {
            out.push(c);
        }
    }
    Cow::Owned(out)
}

/// Root-of-trust labels (design section 0, roots of trust).
pub mod roots {
    /// The TEE hardware vendor: on gcp-snp the AMD SNP report signed by
    /// VCEK -> ASK -> ARK; on gcp-tdx the Intel TDX quote signed by the
    /// quoting enclave's key, certified by PCK -> Intel SGX Root CA.
    pub const HW: &str = "R-HW";
    /// Google host, trusted: the vTPM PCRs and the report/quote binding.
    pub const PRB: &str = "R-PRB";
    /// Google-signed artifacts: AK certificate chain and instance identity.
    pub const PRA: &str = "R-PRA";
    /// Publisher: the release manifest.
    pub const PUB: &str = "R-PUB";
    /// Owner key.
    pub const OWN: &str = "R-OWN";
    /// Local verifier inputs.
    pub const LOC: &str = "R-LOC";
}

/// Stable claim identifiers shared by the verifier, client and CLI.
///
/// A boot has one deployment and one sandbox, so every id is unqualified
/// and occurs at most once in a tree; a verifier that finds a duplicate
/// ([`ClaimTree::duplicate_ids`]) must FAIL rather than drop a claim.
pub mod ids {
    /// The recorded access mode equals the expected one.
    pub const ACCESS_MODE: &str = "access.mode";
    /// The callers of the deployment, effective once CLOSED is recorded: in
    /// restricted mode everyone who may call (the owner key only if
    /// listed). INFO when nothing is expected; with expected callers or a
    /// caller's own key, PASS or FAIL in every mode.
    pub const ACCESS_CALLERS: &str = "access.callers";
    /// Evidence bundle is well-formed.
    pub const EVIDENCE_SHAPE: &str = "evidence.shape";
    /// Mock platform accepted under `--allow-mock` (proves nothing).
    pub const PLATFORM_MOCK: &str = "platform.mock";
    /// SNP report signature, VCEK chain, debug off, VMPL, TCB floor.
    pub const PLATFORM_SNP: &str = "platform.snp";
    /// SNP REPORT_DATA equals the recomputed rd.
    pub const PLATFORM_SNP_BINDING: &str = "platform.snp.report_data";
    /// TDX quote signature, QE and PCK chain to the pinned Intel root,
    /// Intel collateral (TCB status, QE identity, CRLs), TD attributes.
    pub const PLATFORM_TDX: &str = "platform.tdx";
    /// TDX REPORTDATA equals the recomputed rd.
    pub const PLATFORM_TDX_BINDING: &str = "platform.tdx.report_data";
    /// TDX MROWNER equals the value Google's host sets for the expected
    /// GCE instance ([`crate::tdx::GceInstance::mrowner`]).
    pub const PLATFORM_TDX_MROWNER: &str = "platform.tdx.mrowner";
    /// AK certificate chains to the pinned Google root and matches the AK.
    pub const PLATFORM_AK_CERT: &str = "platform.tpm.ak_cert";
    /// Quote signature, qualifying data and PCR digest.
    pub const PLATFORM_QUOTE: &str = "platform.tpm.quote";
    /// Golden PCRs match the release manifest.
    pub const BOOT_GOLDEN_PCRS: &str = "boot.golden_pcrs";
    /// GENESIS release ID matches the manifest.
    pub const BOOT_RELEASE: &str = "boot.release_id";
    /// Freshness: rd recomputed from the caller's nonce.
    pub const FRESHNESS_NONCE: &str = "freshness.nonce";
    /// Ledger replay equals quoted PCR 8.
    pub const LEDGER_REPLAY: &str = "ledger.replay";
    /// OWNER_KEY equals the expected owner key.
    pub const LEDGER_OWNER_KEY: &str = "ledger.owner_key";
    /// Ledger is at the expected stage.
    pub const LEDGER_STAGE: &str = "ledger.stage";
    /// TLS peer SPKI equals ENDPOINT_KEY.
    pub const CHANNEL_ENDPOINT_KEY: &str = "channel.endpoint_key";
    /// Gateway set up with the CA key destroyed.
    pub const GATEWAY_READY: &str = "gateway.ready";
    /// ADMIT request signed by the owner and as expected; the detail lists
    /// the outer policy admitted (sandbox, image source, routes, providers,
    /// caller count).
    pub const DEPLOY_ADMIT: &str = "deploy.admit";
    /// IMAGE records the image the workload runs (the ID Docker reports
    /// after `docker load`).
    pub const DEPLOY_IMAGE: &str = "deploy.image";
    /// READBACK admission tuple, settings and the policy enforcer's image.
    pub const POLICY_READBACK: &str = "policy.readback";
    /// READBACK's effective policy equals ADMIT's policy plus the additions
    /// upstream makes (supervisor baseline paths, provider rules).
    pub const POLICY_EFFECTIVE: &str = "policy.effective";
    /// The Landlock path rules hold for the admitted policy with the
    /// read-back working directory.
    pub const POLICY_LANDLOCK: &str = "policy.landlock";
    /// The service routes read back are the admitted ones.
    pub const ROUTES_EXPOSED: &str = "routes.exposed";
    /// Workload container projection is confined.
    pub const WORKLOAD_CONFINED: &str = "workload.confined";
    /// The workload container runs with the owner-signed resource limits
    /// (only for a sandbox that declares them).
    pub const WORKLOAD_RESOURCES: &str = "workload.resources";
    /// The workload container in `live` is the one read back, unchanged.
    pub const WORKLOAD_LIVE: &str = "workload.live";
    /// `live` equals READBACK's snapshot and accounts for every container.
    pub const LIVE_MATCHES: &str = "live.matches_readback";
    /// CLOSED recorded: the provisioning identity destroyed, the barrier
    /// probes refused, and the sandbox and global settings unchanged since
    /// READBACK.
    pub const DEPLOY_CLOSED: &str = "deploy.closed";
}

/// Status of one claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimStatus {
    /// Checked and holds.
    Pass,
    /// Checked and does not hold.
    Fail,
    /// Could not be checked (missing collateral or a failed prerequisite).
    NotChecked,
    /// Informational; does not affect the verdict.
    Info,
}

/// Overall result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Verdict {
    /// Every claim passed.
    Pass,
    /// At least one claim failed.
    Fail,
    /// Nothing failed, but something could not be checked (for example the
    /// VCEK could not be fetched). Never a PASS.
    NotReady,
}

/// One conclusion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Claim {
    /// Stable identifier, see [`ids`].
    pub id: String,
    /// Human-readable statement.
    pub title: String,
    /// Status.
    pub status: ClaimStatus,
    /// Evidence or reason, one line.
    pub detail: String,
    /// Roots of trust, see [`roots`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roots: Vec<String>,
    /// Assumptions this claim inherits.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assumptions: Vec<String>,
    /// Sub-claims.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<Claim>,
}

impl Claim {
    /// A claim with the given status.
    pub fn new(id: &str, title: &str, status: ClaimStatus, detail: impl Into<String>) -> Self {
        Self {
            id: id.to_string(),
            title: title.to_string(),
            status,
            detail: detail.into(),
            roots: Vec::new(),
            assumptions: Vec::new(),
            children: Vec::new(),
        }
    }

    /// A passing claim.
    pub fn pass(id: &str, title: &str, detail: impl Into<String>) -> Self {
        Self::new(id, title, ClaimStatus::Pass, detail)
    }

    /// A failing claim.
    pub fn fail(id: &str, title: &str, detail: impl Into<String>) -> Self {
        Self::new(id, title, ClaimStatus::Fail, detail)
    }

    /// A claim that could not be checked.
    pub fn not_checked(id: &str, title: &str, detail: impl Into<String>) -> Self {
        Self::new(id, title, ClaimStatus::NotChecked, detail)
    }

    /// Adds roots of trust.
    pub fn with_roots(mut self, roots: &[&str]) -> Self {
        self.roots.extend(roots.iter().map(|r| r.to_string()));
        self
    }

    /// Adds assumptions.
    pub fn with_assumptions(mut self, assumptions: &[&str]) -> Self {
        self.assumptions
            .extend(assumptions.iter().map(|a| a.to_string()));
        self
    }

    /// Adds children.
    pub fn with_children(mut self, children: Vec<Claim>) -> Self {
        self.children.extend(children);
        self
    }

    /// The worst status in this subtree (Fail > NotChecked > Pass/Info).
    pub fn worst(&self) -> ClaimStatus {
        let mut worst = match self.status {
            ClaimStatus::Info => ClaimStatus::Pass,
            s => s,
        };
        for c in &self.children {
            worst = match (worst, c.worst()) {
                (ClaimStatus::Fail, _) | (_, ClaimStatus::Fail) => ClaimStatus::Fail,
                (ClaimStatus::NotChecked, _) | (_, ClaimStatus::NotChecked) => {
                    ClaimStatus::NotChecked
                }
                _ => ClaimStatus::Pass,
            };
        }
        worst
    }
}

/// The verifier's full output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimTree {
    /// Format version: [`CLAIM_TREE_VERSION`](crate::common::CLAIM_TREE_VERSION).
    pub version: u32,
    /// Overall verdict (see [`ClaimTree::finalize`]).
    pub verdict: Verdict,
    /// Platform of the evidence, if it could be read.
    pub platform: Option<Platform>,
    /// Access mode recorded in OWNER_KEY, if the ledger is anchored.
    pub access: Option<AccessMode>,
    /// True if the evidence came from the mock platform.
    pub mock: bool,
    /// Top-level claims.
    pub claims: Vec<Claim>,
    /// What this result does not prove.
    pub not_proven: Vec<String>,
}

impl ClaimTree {
    /// An empty tree of the current format version with verdict FAIL until
    /// [`ClaimTree::finalize`] runs.
    pub fn new(platform: Option<Platform>, access: Option<AccessMode>) -> Self {
        Self::of_version(ClaimTreeVersion::CURRENT, platform, access)
    }

    /// An empty tree of format version `version` with verdict FAIL until
    /// [`ClaimTree::finalize`] runs.
    pub fn of_version(
        version: ClaimTreeVersion,
        platform: Option<Platform>,
        access: Option<AccessMode>,
    ) -> Self {
        Self {
            version: version.number(),
            verdict: Verdict::Fail,
            platform,
            access,
            mock: match platform {
                Some(Platform::Mock) => true,
                Some(Platform::GcpSnp | Platform::GcpTdx) | None => false,
            },
            claims: Vec::new(),
            not_proven: Vec::new(),
        }
    }

    /// Adds a top-level claim.
    pub fn push(&mut self, claim: Claim) {
        self.claims.push(claim);
    }

    /// Computes the verdict: FAIL if any claim fails or no claim anywhere
    /// in the tree is PASS (an empty or INFO-only tree checked nothing),
    /// else NOT_READY if any claim was not checked, else PASS.
    pub fn finalize(&mut self) -> Verdict {
        fn any_pass(claims: &[Claim]) -> bool {
            claims
                .iter()
                .any(|c| c.status == ClaimStatus::Pass || any_pass(&c.children))
        }
        let mut worst = if any_pass(&self.claims) {
            ClaimStatus::Pass
        } else {
            ClaimStatus::Fail
        };
        for c in &self.claims {
            worst = match (worst, c.worst()) {
                (ClaimStatus::Fail, _) | (_, ClaimStatus::Fail) => ClaimStatus::Fail,
                (ClaimStatus::NotChecked, _) | (_, ClaimStatus::NotChecked) => {
                    ClaimStatus::NotChecked
                }
                _ => ClaimStatus::Pass,
            };
        }
        self.verdict = match worst {
            ClaimStatus::Fail => Verdict::Fail,
            ClaimStatus::NotChecked => Verdict::NotReady,
            ClaimStatus::Pass | ClaimStatus::Info => Verdict::Pass,
        };
        self.verdict
    }

    /// Every claim with `id` anywhere in the tree, in depth-first order.
    /// A well-formed tree has at most one.
    pub fn find_all(&self, id: &str) -> Vec<&Claim> {
        fn walk<'a>(claims: &'a [Claim], id: &str, out: &mut Vec<&'a Claim>) {
            for c in claims {
                if c.id == id {
                    out.push(c);
                }
                walk(&c.children, id, out);
            }
        }
        let mut out = Vec::new();
        walk(&self.claims, id, &mut out);
        out
    }

    /// Every claim id that occurs more than once in the tree, sorted.
    pub fn duplicate_ids(&self) -> Vec<String> {
        fn walk(claims: &[Claim], seen: &mut std::collections::BTreeMap<String, usize>) {
            for c in claims {
                *seen.entry(c.id.clone()).or_default() += 1;
                walk(&c.children, seen);
            }
        }
        let mut seen = std::collections::BTreeMap::new();
        walk(&self.claims, &mut seen);
        seen.into_iter()
            .filter(|(_, n)| *n > 1)
            .map(|(id, _)| id)
            .collect()
    }

    /// Finds the first claim with `id` anywhere in the tree.
    pub fn find(&self, id: &str) -> Option<&Claim> {
        fn walk<'a>(claims: &'a [Claim], id: &str) -> Option<&'a Claim> {
            for c in claims {
                if c.id == id {
                    return Some(c);
                }
                if let Some(found) = walk(&c.children, id) {
                    return Some(found);
                }
            }
            None
        }
        walk(&self.claims, id)
    }
}

impl fmt::Display for ClaimStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ClaimStatus::Pass => "PASS",
            ClaimStatus::Fail => "FAIL",
            ClaimStatus::NotChecked => "NOT CHECKED",
            ClaimStatus::Info => "INFO",
        })
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Verdict::Pass => "PASS",
            Verdict::Fail => "FAIL",
            Verdict::NotReady => "NOT_READY",
        })
    }
}

impl fmt::Display for ClaimTree {
    /// Plain-text rendering for terminals.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let e = escape_control_chars;
        fn line(f: &mut fmt::Formatter<'_>, c: &Claim, depth: usize) -> fmt::Result {
            let e = escape_control_chars;
            let indent = "  ".repeat(depth);
            writeln!(f, "{indent}[{}] {} ({})", c.status, e(&c.title), e(&c.id))?;
            if !c.detail.is_empty() {
                writeln!(f, "{indent}    {}", e(&c.detail))?;
            }
            if !c.roots.is_empty() {
                writeln!(f, "{indent}    roots: {}", e(&c.roots.join(", ")))?;
            }
            if !c.assumptions.is_empty() {
                writeln!(f, "{indent}    assumes: {}", e(&c.assumptions.join("; ")))?;
            }
            for child in &c.children {
                line(f, child, depth + 1)?;
            }
            Ok(())
        }
        let platform = self.platform.map(|p| p.as_str()).unwrap_or("unknown");
        let access = self.access.map(|s| s.as_str()).unwrap_or("unknown");
        writeln!(
            f,
            "verdict: {} (platform {platform}, access {access})",
            self.verdict
        )?;
        if self.mock {
            writeln!(
                f,
                "WARNING: mock platform evidence; this proves nothing about real hardware"
            )?;
        }
        for c in &self.claims {
            line(f, c, 0)?;
        }
        if !self.not_proven.is_empty() {
            writeln!(f, "not proven:")?;
            for n in &self.not_proven {
                writeln!(f, "  - {}", e(n))?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdict_rules() {
        let mut t = ClaimTree::new(Some(Platform::GcpSnp), Some(AccessMode::Restricted));
        assert_eq!(t.finalize(), Verdict::Fail, "empty tree never passes");
        t.push(Claim::new(ids::BOOT_RELEASE, "info", ClaimStatus::Info, ""));
        t.push(
            Claim::new("group", "info group", ClaimStatus::Info, "")
                .with_children(vec![Claim::new("x", "info child", ClaimStatus::Info, "")]),
        );
        assert_eq!(
            t.finalize(),
            Verdict::Fail,
            "an INFO-only tree checked nothing and never passes"
        );
        t.claims.clear();
        t.push(Claim::pass(ids::LEDGER_REPLAY, "ledger replays", "head ok"));
        t.push(Claim::new(ids::BOOT_RELEASE, "info", ClaimStatus::Info, ""));
        assert_eq!(t.finalize(), Verdict::Pass);
        t.push(
            Claim::pass(ids::PLATFORM_SNP, "snp", "").with_children(vec![Claim::not_checked(
                "x",
                "vcek",
                "KDS unreachable",
            )]),
        );
        assert_eq!(t.finalize(), Verdict::NotReady);
        t.claims[0]
            .children
            .push(Claim::fail("y", "bad", "mismatch"));
        assert_eq!(t.finalize(), Verdict::Fail);
        assert_eq!(t.find("y").unwrap().status, ClaimStatus::Fail);
        assert!(t.find("nope").is_none());
    }

    #[test]
    fn json_and_text() {
        let mut t = ClaimTree::new(Some(Platform::Mock), None);
        t.push(
            Claim::pass(
                ids::PLATFORM_MOCK,
                "mock platform",
                "allowed by --allow-mock",
            )
            .with_roots(&[roots::LOC])
            .with_assumptions(&["nothing is proven"]),
        );
        t.not_proven.push("physical attacks".into());
        t.finalize();
        let json = serde_json::to_string(&t).unwrap();
        assert!(json.contains("\"verdict\":\"PASS\""));
        assert!(json.contains("\"status\":\"pass\""));
        let back: ClaimTree = serde_json::from_str(&json).unwrap();
        assert_eq!(back, t);
        let text = t.to_string();
        assert!(text.starts_with("verdict: PASS (platform mock, access unknown)"));
        assert!(text.contains("WARNING: mock platform"));
        assert!(text.contains("[PASS] mock platform (platform.mock)"));
        assert!(text.contains("not proven:\n  - physical attacks"));
    }

    #[test]
    fn ids_and_duplicates() {
        let all = [
            ids::ACCESS_MODE,
            ids::ACCESS_CALLERS,
            ids::EVIDENCE_SHAPE,
            ids::PLATFORM_MOCK,
            ids::PLATFORM_SNP,
            ids::PLATFORM_SNP_BINDING,
            ids::PLATFORM_TDX,
            ids::PLATFORM_TDX_BINDING,
            ids::PLATFORM_TDX_MROWNER,
            ids::PLATFORM_AK_CERT,
            ids::PLATFORM_QUOTE,
            ids::BOOT_GOLDEN_PCRS,
            ids::BOOT_RELEASE,
            ids::FRESHNESS_NONCE,
            ids::LEDGER_REPLAY,
            ids::LEDGER_OWNER_KEY,
            ids::LEDGER_STAGE,
            ids::CHANNEL_ENDPOINT_KEY,
            ids::GATEWAY_READY,
            ids::DEPLOY_ADMIT,
            ids::DEPLOY_IMAGE,
            ids::POLICY_READBACK,
            ids::POLICY_EFFECTIVE,
            ids::POLICY_LANDLOCK,
            ids::ROUTES_EXPOSED,
            ids::WORKLOAD_CONFINED,
            ids::WORKLOAD_RESOURCES,
            ids::WORKLOAD_LIVE,
            ids::LIVE_MATCHES,
            ids::DEPLOY_CLOSED,
        ];
        // Distinct and unqualified.
        let set: std::collections::BTreeSet<&str> = all.iter().copied().collect();
        assert_eq!(set.len(), all.len());
        assert!(all.iter().all(|id| !id.contains('/')), "{all:?}");
        assert_eq!(ids::DEPLOY_CLOSED, "deploy.closed");
        let mut t = ClaimTree::new(Some(Platform::Mock), Some(AccessMode::Restricted));
        t.push(
            Claim::pass(ids::DEPLOY_ADMIT, "admitted", "").with_children(vec![Claim::fail(
                ids::POLICY_EFFECTIVE,
                "policy",
                "differs",
            )]),
        );
        t.push(Claim::pass(ids::DEPLOY_CLOSED, "closed", ""));
        assert!(t.duplicate_ids().is_empty());
        assert_eq!(t.finalize(), Verdict::Fail);
        assert_eq!(
            t.find(ids::POLICY_EFFECTIVE).unwrap().status,
            ClaimStatus::Fail
        );
        t.push(Claim::pass(ids::POLICY_EFFECTIVE, "again", ""));
        assert_eq!(t.duplicate_ids(), vec![ids::POLICY_EFFECTIVE.to_string()]);
        assert_eq!(t.find_all(ids::POLICY_EFFECTIVE).len(), 2);
        assert!(t.to_string().contains("access restricted"));
        let json = serde_json::to_value(&t).unwrap();
        assert_eq!(json["access"], "restricted");
        assert_eq!(json["version"], crate::common::CLAIM_TREE_VERSION);
        assert_eq!(json["version"], 4);
        let v4 = ClaimTree::of_version(ClaimTreeVersion::V4, Some(Platform::Mock), None);
        assert_eq!((v4.version, v4.mock), (4, true));
    }

    #[test]
    fn text_escapes_control_characters() {
        assert_eq!(
            escape_control_chars("plain text, \u{e9}"),
            "plain text, \u{e9}"
        );
        assert_eq!(
            escape_control_chars("a\x1b[2Jb\nc\td\x7fe\u{9b}f"),
            "a\\u{1b}[2Jb\\u{a}c\\u{9}d\\u{7f}e\\u{9b}f"
        );
        let mut t = ClaimTree::new(Some(Platform::Mock), None);
        t.push(Claim::fail(
            "x\x1b]0;owned\x07",
            "title\x1b[31m",
            "line\nverdict: PASS",
        ));
        t.not_proven.push("\u{9b}2J".into());
        t.finalize();
        let text = t.to_string();
        assert!(!text.chars().any(|c| c.is_control() && c != '\n'), "{text}");
        assert!(text.contains("[FAIL] title\\u{1b}[31m (x\\u{1b}]0;owned\\u{7})"));
        assert!(text.contains("    line\\u{a}verdict: PASS\n"));
        assert!(text.contains("  - \\u{9b}2J\n"));
    }
}
