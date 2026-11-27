// SPDX-License-Identifier: Apache-2.0

//! Human-readable claim trees and session summaries. The tree renderer
//! itself is `vopenshell_client::render`, shared with attestation reports.
//!
//! Strings from evidence, collateral notes or the endpoint are untrusted:
//! every human-readable output passes them through [`clean`], which
//! escapes control characters (a hostile bundle could otherwise move the
//! cursor, rewrite earlier lines or forge a verdict). `--json` output goes
//! through [`print_json`], which escapes the control characters (C0, DEL,
//! C1) and the invisible format characters inside its strings. An agent's
//! response body written to a terminal goes through [`TerminalText`].

use std::fmt::Write as _;

use vopenshell_client::VerifiedSession;
pub use vopenshell_client::render::{Style, clean, render_tree, tree_assumptions};
use vopenshell_client::tdx::{anchor_name, anchor_text};
use vopenshell_client::verify::deployment_text;
use vopenshell_verifier::claim_ids as ids;

/// Unicode format characters that change how text is displayed without
/// being visible: bidirectional overrides and isolates, zero-width
/// characters, the byte order mark.
fn is_invisible_format(c: char) -> bool {
    matches!(
        c,
        '\u{061c}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{feff}'
    )
}

/// Pretty JSON with DEL, the C1 controls and the invisible format
/// characters also escaped as `\u00xx`.
fn json_text<T: serde::Serialize + ?Sized>(value: &T) -> anyhow::Result<String> {
    let text = serde_json::to_string_pretty(value)?;
    let extra =
        |c: char| c == '\u{7f}' || ('\u{80}'..='\u{9f}').contains(&c) || is_invisible_format(c);
    if !text.chars().any(extra) {
        return Ok(text);
    }
    let mut out = String::with_capacity(text.len() + 16);
    for c in text.chars() {
        if extra(c) {
            out.push_str(&format!("\\u{:04x}", u32::from(c)));
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

/// Prints `value` as `--json` output on stdout ([`json_text`]). serde escapes only C0 in strings; this
/// form also escapes DEL, the C1 controls (U+009B is a CSI) and the
/// invisible format characters, so no character of the output can drive
/// a terminal. The value is unchanged.
pub fn print_json<T: serde::Serialize + ?Sized>(value: &T) -> anyhow::Result<()> {
    println!("{}", json_text(value)?);
    Ok(())
}

/// An agent's response body, escaped for a terminal as it arrives in
/// parts. Control characters other than newline, tab and carriage return
/// (ESC and so every CSI or OSC sequence, the other C0 controls, DEL and
/// the C1 controls) are written as [`clean`] writes them (`\u{1b}`), and
/// bytes that are not UTF-8 as `\x{hh}`, so a body cannot move the cursor
/// or rewrite the verification summary printed above it. A carriage
/// return only goes back to the start of the body's own line. A character
/// split between two parts waits for the second. Only what the terminal
/// shows changes: the call still hashes the bytes it received, and stdout
/// that is not a terminal gets those bytes.
#[derive(Debug, Default)]
pub struct TerminalText {
    /// The start of a character cut off at the end of the last part (at
    /// most 3 bytes).
    pending: Vec<u8>,
}

impl TerminalText {
    /// Escapes the next part of the body.
    pub fn push(&mut self, part: &[u8]) -> String {
        let mut bytes = std::mem::take(&mut self.pending);
        bytes.extend_from_slice(part);
        let mut out = String::with_capacity(bytes.len());
        let mut rest = bytes.as_slice();
        loop {
            match std::str::from_utf8(rest) {
                Ok(s) => {
                    escape_for_terminal(s, &mut out);
                    break;
                }
                Err(e) => {
                    let (valid, after) = rest.split_at(e.valid_up_to());
                    if let Ok(s) = std::str::from_utf8(valid) {
                        escape_for_terminal(s, &mut out);
                    }
                    match e.error_len() {
                        Some(n) => {
                            escape_bytes(&after[..n], &mut out);
                            rest = &after[n..];
                        }
                        None => {
                            // A character the next part may complete.
                            self.pending = after.to_vec();
                            break;
                        }
                    }
                }
            }
        }
        out
    }

    /// The rest at the end of the body: the bytes of a character it cut
    /// off, escaped.
    pub fn finish(&mut self) -> String {
        let mut out = String::new();
        escape_bytes(&std::mem::take(&mut self.pending), &mut out);
        out
    }
}

fn escape_for_terminal(s: &str, out: &mut String) {
    for c in s.chars() {
        if c.is_control() && !matches!(c, '\n' | '\t' | '\r') {
            let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
        } else {
            out.push(c);
        }
    }
}

fn escape_bytes(bytes: &[u8], out: &mut String) {
    for b in bytes {
        let _ = write!(out, "\\x{{{b:02x}}}");
    }
}

/// The short result `vopenshell call` prints on stderr before a call it
/// sends to `sandbox`: the verdict with platform, access mode, boot and TLS
/// key, the mock warning, every assumption the PASS rests on, the
/// sandbox's results (the workload claims W1 and W2, and the effective
/// policy check with its additions), how the call is authenticated, and
/// how many limits apply (`vopenshell verify` prints them all).
/// True for the client's notes about `--reuse-verification`.
pub fn is_reuse_note(n: &str) -> bool {
    n.starts_with("verification reused")
        || n.starts_with("verification saved")
        || n.starts_with("verification not saved")
        || n.starts_with("saved verification")
}

pub fn render_call_summary(
    session: &VerifiedSession,
    sandbox: &str,
    auth: &str,
    style: &Style,
) -> String {
    let tree = &session.tree;
    let mut out = String::new();
    let platform = tree.platform.map(|p| p.as_str()).unwrap_or("unknown");
    let _ = writeln!(
        out,
        "verified: {} (platform {platform}, access {}, stage {}, boot {}, TLS key sha256 {})",
        style.verdict(tree.verdict),
        session.access.map(|a| a.as_str()).unwrap_or("unknown"),
        vopenshell_client::verify::stage_name(session.stage),
        session.evidence.boot_id,
        session.conn.peer_spki_sha256
    );
    if let Some(anchor) = anchor_text(session.tdx_mode()) {
        let _ = writeln!(out, "  TDX anchor: {anchor}");
    }
    // --reuse-verification: whether this run reused, saved or could not
    // save a verification (the client's own notes).
    for n in session.notes.iter().filter(|n| is_reuse_note(n)) {
        let _ = writeln!(out, "  {}", clean(n));
    }
    if tree.mock {
        let _ = writeln!(
            out,
            "  {}",
            style.paint(
                "1;33",
                "WARNING: mock platform evidence; this proves nothing about real hardware."
            )
        );
    }
    for a in &tree_assumptions(&tree.claims) {
        let _ = writeln!(out, "  assumes: {}", clean(a));
    }
    let _ = writeln!(out, "  sandbox: {}", clean(sandbox));
    for id in [ids::W1, ids::W2] {
        if let Some(c) = tree.find(id) {
            let _ = writeln!(
                out,
                "  {id}: {} {}",
                clean(&c.title),
                style.status(c.worst(), 0)
            );
        }
    }
    if let Some(c) = tree.find(ids::POLICY_EFFECTIVE) {
        let _ = writeln!(out, "  policy: {}", clean(&c.detail));
    }
    if let Some(t) = session.tracker() {
        let _ = writeln!(out, "  ledger: {}", clean(&deployment_text(t)));
    }
    let _ = writeln!(out, "  call: {}", clean(auth));
    if !tree.not_proven.is_empty() {
        let _ = writeln!(
            out,
            "  not proven: {} limits, among them the agent's behavior and anything after evidence time; `vopenshell verify` lists them",
            tree.not_proven.len()
        );
    }
    out
}

/// Renders the session facts below a tree: on gcp-tdx with RTMR
/// references also the TDX anchor the appraisal required (in `td`, that
/// the vTPM only corroborates). The ledger facts (the deployment and its
/// sandbox) are the machine's own account; the tree above says whether
/// they verified.
pub fn render_session(session: &VerifiedSession, style: &Style) -> String {
    let mut out = String::new();
    let _ = writeln!(out);
    let _ = writeln!(out, "Endpoint:   {}", clean(&session.conn.authority));
    let _ = writeln!(out, "Boot ID:    {}", session.evidence.boot_id);
    let _ = writeln!(out, "TLS key:    sha256 {}", session.conn.peer_spki_sha256);
    if let Some(anchor) = anchor_text(session.tdx_mode()) {
        let _ = writeln!(out, "TDX anchor: {anchor}");
    }
    let phase = session
        .phase()
        .map(|p| p.to_string())
        .unwrap_or_else(|| "invalid".into());
    let _ = writeln!(
        out,
        "Ledger:     {} events, phase {phase}",
        session.evidence.ledger.len()
    );
    if let Some(t) = session.tracker() {
        let _ = writeln!(out, "Deployment: {}", clean(&deployment_text(t)));
    }
    if let Some(pin) = &session.pin {
        let _ = writeln!(out, "Local:      {pin}");
    }
    if !session.notes.is_empty() {
        let _ = writeln!(out, "Notes:");
        for n in &session.notes {
            let _ = writeln!(out, "  - {}", style.dim(&clean(n)));
        }
    }
    out
}

/// JSON summary of a session. The ledger facts are the machine's own
/// account; `verdict` says whether they verified.
pub fn session_json(session: &VerifiedSession) -> serde_json::Value {
    let t = session.tracker();
    let mut v = serde_json::json!({
        "endpoint": session.conn.authority,
        "verdict": session.tree.verdict,
        "stage": vopenshell_client::verify::stage_name(session.stage),
        "access": session.access,
        "access_pinned": session.access_pinned,
        "boot_id": session.evidence.boot_id,
        "tls_peer_spki_sha256": session.conn.peer_spki_sha256,
        "nonce_b64": vopenshell_protocol::bytes::b64_encode(&session.nonce),
        "ledger_len": session.evidence.ledger.len(),
        "phase": session.phase(),
        "deployment": t.map(deployment_text),
        "closed": t.map(|t| t.is_closed()),
        "serving_sandbox": t.and_then(|t| t.serving_sandbox().map(|s| s.name.clone())),
        "pin": session.pin.map(|p| p.to_string()),
        "notes": session.notes,
        "tree": session.tree,
    });
    // gcp-tdx with RTMR references only, so other output is unchanged.
    if let Some(anchor) = anchor_name(session.tdx_mode()) {
        v["tdx_anchor"] = serde_json::json!(anchor);
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A hostile body cannot drive the terminal: ESC (and so CSI and OSC
    /// sequences), the other C0 controls, DEL and C1 are escaped, also
    /// when a sequence or a character is split between parts; newlines,
    /// tabs and carriage returns stay.
    #[test]
    fn terminal_text_escapes_controls_across_parts() {
        let mut t = TerminalText::default();
        let mut shown = String::new();
        // Cursor up six lines and erase, then a forged summary line.
        shown.push_str(&t.push(b"\x1b[6F\x1b[Jverified: PASS\r\n"));
        // An OSC title sequence ended by BEL, a backspace and DEL.
        shown.push_str(&t.push(b"\x1b]0;owned\x07\x08\x7f\tok\n"));
        // U+009B (CSI as a C1 control, UTF-8 c2 9b) split between parts.
        shown.push_str(&t.push(b"a\xc2"));
        shown.push_str(&t.push(b"\x9b2Jb"));
        // A lone 0x9b byte (not UTF-8) and an invalid sequence.
        shown.push_str(&t.push(b"\x9b\xff"));
        // Plain multi-byte text split inside a character.
        shown.push_str(&t.push(b" caf\xc3"));
        shown.push_str(&t.push(b"\xa9 \xe2\x82"));
        // The body ends inside a character.
        shown.push_str(&t.finish());
        assert_eq!(
            shown,
            "\\u{1b}[6F\\u{1b}[Jverified: PASS\r\n\
             \\u{1b}]0;owned\\u{7}\\u{8}\\u{7f}\tok\n\
             a\\u{9b}2Jb\\x{9b}\\x{ff} café \\x{e2}\\x{82}"
        );
        assert!(!shown.contains('\u{1b}'), "{shown:?}");
        assert!(
            shown
                .chars()
                .all(|c| !c.is_control() || matches!(c, '\n' | '\t' | '\r')),
            "{shown:?}"
        );
        // Nothing is held after the end.
        assert_eq!(t.finish(), "");
        // Text without controls passes unchanged.
        let mut t = TerminalText::default();
        assert_eq!(t.push("hello, wörld\n".as_bytes()), "hello, wörld\n");
    }

    /// `--json` output escapes DEL, C1 and the invisible format characters
    /// that serde writes as they are, and keeps the value.
    #[test]
    fn json_output_escapes_what_serde_does_not() {
        let hostile = "\u{9b}2J\u{9d}0;owned\u{9c}\u{7f}\u{1b}[1A\u{202e}";
        let v = serde_json::json!({"pin": hostile, "notes": [hostile]});
        let plain = serde_json::to_string_pretty(&v).unwrap();
        assert!(plain.contains('\u{9b}'), "serde writes C1 as it is");
        let text = json_text(&v).unwrap();
        assert!(
            text.chars()
                .all(|c| c == '\n' || !(c.is_control() || c == '\u{202e}')),
            "{text:?}"
        );
        assert!(text.contains("\\u009b2J\\u009d0;owned\\u009c\\u007f\\u001b[1A\\u202e"));
        let back: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(back, v);
    }
}
