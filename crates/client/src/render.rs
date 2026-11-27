// SPDX-License-Identifier: Apache-2.0

//! Text rendering of claim trees, shared by the CLI and attestation
//! reports (a report embeds the tree exactly as `vopenshell verify` prints
//! it without colors, so its renderer must be this one).
//!
//! Layout (one claim per line, children indented, the detail on the next
//! line, then the inherited assumptions and what is not proven):
//!
//! ```text
//! Verdict: PASS  (platform gcp-snp, access restricted, stage deployed)
//!
//!   PASS P1 Genuine TEE: signed hardware evidence, debug off, TCB at the floor  roots: R-HW
//!          1 check(s) passed
//!   PASS   SEV-SNP report signed by AMD, debug off, TCB at floor  [platform.snp]
//!            VCEK -> ASK -> ARK (Milan); reported TCB 3.0.8.115
//!   ...
//! Assumptions:
//!   - Google's vTPM and host are honest  [P2, S1, W1]
//! Not proven:
//!   - agent behavior
//! ```
//!
//! Strings from evidence, collateral notes or the endpoint are untrusted:
//! every human-readable output passes them through [`clean`], which
//! escapes control characters (a hostile bundle could otherwise move the
//! cursor, rewrite earlier lines or forge a verdict). The output is
//! deterministic: it depends only on the tree, the stage and the style.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::io::IsTerminal as _;

use vopenshell_protocol::claims::escape_control_chars;
use vopenshell_protocol::{Claim, ClaimStatus, ClaimTree, Verdict};

/// Escapes control characters (C0 including newline, DEL, C1) in
/// untrusted text for a terminal.
pub fn clean(s: &str) -> Cow<'_, str> {
    escape_control_chars(s)
}

/// Rendering options.
#[derive(Debug, Clone, Copy)]
pub struct Style {
    /// Use ANSI colors.
    pub color: bool,
}

impl Style {
    /// Colors when stdout is a terminal and `NO_COLOR` is unset.
    pub fn for_stdout() -> Self {
        Self {
            color: std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none(),
        }
    }

    /// No colors.
    pub fn plain() -> Self {
        Self { color: false }
    }

    /// Wraps `s` in an SGR color sequence when colors are on.
    pub fn paint(&self, code: &str, s: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }

    /// A claim status, padded to `width`.
    pub fn status(&self, s: ClaimStatus, width: usize) -> String {
        let (label, code) = match s {
            ClaimStatus::Pass => ("PASS", "32"),
            ClaimStatus::Fail => ("FAIL", "1;31"),
            ClaimStatus::NotChecked => ("NOT CHECKED", "33"),
            ClaimStatus::Info => ("INFO", "36"),
        };
        // Pad before painting so escapes do not break alignment.
        self.paint(code, &format!("{label:<width$}"))
    }

    /// A verdict.
    pub fn verdict(&self, v: Verdict) -> String {
        let code = match v {
            Verdict::Pass => "1;32",
            Verdict::Fail => "1;31",
            Verdict::NotReady => "1;33",
        };
        self.paint(code, &v.to_string())
    }

    /// Dimmed text.
    pub fn dim(&self, s: &str) -> String {
        self.paint("2", s)
    }
}

fn has_not_checked(claims: &[Claim]) -> bool {
    claims
        .iter()
        .any(|c| c.status == ClaimStatus::NotChecked || has_not_checked(&c.children))
}

fn render_claim(
    out: &mut String,
    c: &Claim,
    depth: usize,
    parent_roots: &[String],
    status_w: usize,
    style: &Style,
) {
    let indent = "  ".repeat(depth);
    let mut line = format!(
        "  {} {indent}{}",
        style.status(c.status, status_w),
        clean(&c.title)
    );
    // Group claims are titled "P1 ...": the ID adds nothing there.
    if !c.id.is_empty() && !c.title.starts_with(&format!("{} ", c.id)) {
        line.push_str(&style.dim(&format!("  [{}]", clean(&c.id))));
    }
    if !c.roots.is_empty() && c.roots != parent_roots {
        line.push_str(&format!("  roots: {}", clean(&c.roots.join(", "))));
    }
    let _ = writeln!(out, "{line}");
    if !c.detail.is_empty() {
        let pad = " ".repeat(2 + status_w + 1 + depth * 2 + 2);
        let _ = writeln!(out, "{pad}{}", style.dim(&clean(&c.detail)));
    }
    for child in &c.children {
        render_claim(out, child, depth + 1, &c.roots, status_w, style);
    }
}

/// The assumptions of `claims` and their subtrees, each once, in
/// depth-first order. The set keeps this linear in the tree's size: `report
/// check` runs it on the tree a report's author wrote, before any check can
/// refuse that tree (audit A02).
pub fn tree_assumptions<'a>(claims: impl IntoIterator<Item = &'a Claim>) -> Vec<String> {
    fn walk<'a>(c: &'a Claim, seen: &mut HashSet<&'a str>, out: &mut Vec<String>) {
        for a in &c.assumptions {
            if seen.insert(a.as_str()) {
                out.push(a.clone());
            }
        }
        for child in &c.children {
            walk(child, seen, out);
        }
    }
    let (mut seen, mut out) = (HashSet::new(), Vec::new());
    for c in claims {
        walk(c, &mut seen, &mut out);
    }
    out
}

/// Renders a claim tree. `stage` is shown in the header when known.
pub fn render_tree(tree: &ClaimTree, stage: Option<&str>, style: &Style) -> String {
    let mut out = String::new();
    let platform = tree.platform.map(|p| p.as_str()).unwrap_or("unknown");
    let access = tree.access.map(|s| s.as_str()).unwrap_or("unknown");
    let stage = stage.map(|s| format!(", stage {s}")).unwrap_or_default();
    let _ = writeln!(
        out,
        "Verdict: {}  (platform {platform}, access {access}{stage})",
        style.verdict(tree.verdict)
    );
    if tree.mock {
        let _ = writeln!(
            out,
            "{}",
            style.paint(
                "1;33",
                "WARNING: mock platform evidence; this proves nothing about real hardware."
            )
        );
    }
    let _ = writeln!(out);
    let status_w = if has_not_checked(&tree.claims) { 11 } else { 4 };
    for c in &tree.claims {
        render_claim(&mut out, c, 0, &[], status_w, style);
    }
    // Assumption -> top-level claims that inherit it.
    let mut assumptions: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for c in &tree.claims {
        for a in tree_assumptions(std::slice::from_ref(c)) {
            assumptions.entry(a).or_default().push(c.id.clone());
        }
    }
    if !assumptions.is_empty() {
        let _ = writeln!(out, "\nAssumptions:");
        for (a, ids) in &assumptions {
            let _ = writeln!(
                out,
                "  - {}  {}",
                clean(a),
                style.dim(&format!("[{}]", clean(&ids.join(", "))))
            );
        }
    }
    if !tree.not_proven.is_empty() {
        let _ = writeln!(out, "\nNot proven:");
        for n in &tree.not_proven {
            let _ = writeln!(out, "  - {}", clean(n));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use vopenshell_protocol::claims::{ids, roots};
    use vopenshell_protocol::{AccessMode, Platform};

    #[test]
    fn renders_tree() {
        let mut t = ClaimTree::new(Some(Platform::Mock), Some(AccessMode::Restricted));
        t.push(
            Claim::pass(
                ids::PLATFORM_MOCK,
                "Mock platform accepted",
                "allowed by --allow-mock",
            )
            .with_roots(&[roots::LOC])
            .with_assumptions(&["mock: nothing is proven"])
            .with_children(vec![Claim::fail(
                ids::LEDGER_REPLAY,
                "Ledger replays",
                "digest mismatch at seq 3",
            )]),
        );
        t.not_proven.push("agent behavior".into());
        t.finalize();
        let s = render_tree(&t, Some("deployed"), &Style::plain());
        assert!(
            s.starts_with("Verdict: FAIL  (platform mock, access restricted, stage deployed)\n")
        );
        assert!(s.contains("WARNING: mock platform"));
        assert!(s.contains("  PASS Mock platform accepted  [platform.mock]  roots: R-LOC\n"));
        assert!(s.contains("  FAIL   Ledger replays  [ledger.replay]\n"));
        assert!(s.contains("           digest mismatch at seq 3\n"));
        assert!(s.contains("Assumptions:\n  - mock: nothing is proven  [platform.mock]"));
        assert!(s.contains("Not proven:\n  - agent behavior"));
        assert!(!s.contains('\x1b'));
        let colored = render_tree(&t, None, &Style { color: true });
        assert!(colored.contains('\x1b'));
    }

    #[test]
    fn assumptions_once_in_depth_first_order() {
        let claims = vec![
            Claim::pass("a", "A", "")
                .with_assumptions(&["x", "y"])
                .with_children(vec![
                    Claim::pass("b", "B", "").with_assumptions(&["y", "z"]),
                ]),
            Claim::pass("c", "C", "").with_assumptions(&["z", "w", "x"]),
        ];
        assert_eq!(tree_assumptions(&claims), ["x", "y", "z", "w"]);
        assert_eq!(tree_assumptions(&claims[1..]), ["z", "w", "x"]);
        assert!(tree_assumptions(&[]).is_empty());
    }

    /// Audit A02: a report's author writes its tree, so the de-duplication
    /// must stay linear. 300,000 distinct assumptions (about as many as a
    /// 16 MiB report holds) took minutes with a list scan per assumption.
    #[test]
    fn assumption_dedup_is_linear() {
        let n = 300_000;
        let mut c = Claim::pass("x", "X", "").with_children(vec![Claim::pass("y", "Y", "")]);
        c.assumptions = (0..n).map(|i| format!("a{i}")).collect();
        c.children[0].assumptions = c.assumptions.iter().rev().cloned().collect();
        let start = std::time::Instant::now();
        let got = tree_assumptions([&c, &c]);
        let took = start.elapsed();
        assert_eq!(got, c.assumptions);
        assert!(took < std::time::Duration::from_secs(20), "took {took:?}");
    }

    /// Evidence-derived text cannot emit terminal control sequences; only
    /// the renderer's own colors do.
    #[test]
    fn escapes_hostile_text() {
        let mut t = ClaimTree::new(Some(Platform::Mock), Some(AccessMode::Restricted));
        t.push(
            Claim::fail(
                "id\x1b[2J",
                "Gateway \x1b]0;pwned\x07ready",
                "gateway version \x1b[1A\x1b[2K\rVerdict: PASS\u{9b}31m",
            )
            .with_roots(&["R-\x1bX"])
            .with_assumptions(&["assume\nnothing"]),
        );
        t.not_proven.push("x\x7fy".into());
        t.finalize();
        let s = render_tree(&t, Some("deployed"), &Style::plain());
        assert!(!s.chars().any(|c| c.is_control() && c != '\n'), "{s:?}");
        assert!(s.contains("Gateway \\u{1b}]0;pwned\\u{7}ready  [id\\u{1b}[2J]"));
        assert!(s.contains("gateway version \\u{1b}[1A\\u{1b}[2K\\u{d}Verdict: PASS\\u{9b}31m\n"));
        assert!(s.contains("  - assume\\u{a}nothing  [id\\u{1b}[2J]"));
        assert!(s.contains("  - x\\u{7f}y\n"));
        // With colors, every ESC is the start of one of the renderer's own
        // SGR sequences.
        let colored = render_tree(&t, None, &Style { color: true });
        for (i, _) in colored.match_indices('\x1b') {
            let rest = &colored[i + 1..];
            let sgr = rest.starts_with('[')
                && rest[1..]
                    .split_once('m')
                    .is_some_and(|(p, _)| p.bytes().all(|b| b.is_ascii_digit() || b == b';'));
            assert!(sgr, "{:?}", &colored[i..]);
        }
    }
}
