// SPDX-License-Identifier: Apache-2.0

//! Redaction of known secret values from messages (deploy responses and
//! logs). Error text from child processes may echo inputs, so every
//! message derived from a deploy is passed through a [`Redactor`] that
//! knows that deploy's secrets, in their plain form and in the encodings a
//! tool is likely to echo (JSON and Rust string escapes, percent-encoding,
//! base64). Matching is by value: a partial echo is not recognized, which
//! is why the public FAULT reason of a deploy is a fixed code and never
//! this text (`controller::session`), and why `provider create` errors
//! carry no child stderr.

use vopenshell_protocol::DeploySecrets;
use zeroize::Zeroizing;

/// Maximum length of a redacted message, in bytes.
pub const MAX_MESSAGE_BYTES: usize = 512;

/// Replaces known secret values with `<redacted>`.
#[derive(Default)]
pub struct Redactor {
    needles: Vec<Zeroizing<String>>,
}

impl std::fmt::Debug for Redactor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Redactor({} values)", self.needles.len())
    }
}

impl Redactor {
    /// An empty redactor.
    pub fn new() -> Self {
        Self::default()
    }

    fn add_needle(&mut self, needle: &str) {
        if needle.is_empty() || self.needles.iter().any(|n| n.as_str() == needle) {
            return;
        }
        self.needles.push(Zeroizing::new(needle.to_string()));
        // Longest first so that a secret containing another is fully hidden.
        self.needles.sort_by_key(|n| std::cmp::Reverse(n.len()));
    }

    /// Registers a secret value (empty values are ignored) together with
    /// its JSON-escaped, Rust-`Debug`-escaped, percent-encoded and base64
    /// forms. Each form is built in a zeroizing buffer sized for its longest
    /// encoding (at most 6 bytes per byte of the secret), so that no
    /// reallocation leaves a copy of the secret behind.
    pub fn add(&mut self, secret: &str) {
        use base64::Engine as _;
        use base64::engine::general_purpose::{
            STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD,
        };
        use std::fmt::Write as _;
        if secret.is_empty() {
            return;
        }
        self.add_needle(secret);
        let unquoted = |s: &str| -> String {
            s.strip_prefix('"')
                .and_then(|x| x.strip_suffix('"'))
                .unwrap_or(s)
                .to_string()
        };
        let escaped_len = secret.len().saturating_mul(6).saturating_add(2);
        let mut json = Zeroizing::new(Vec::with_capacity(escaped_len));
        if serde_json::to_writer(&mut *json, secret).is_ok()
            && let Ok(json) = std::str::from_utf8(&json)
        {
            self.add_needle(&Zeroizing::new(unquoted(json)));
        }
        let mut debug = Zeroizing::new(String::with_capacity(escaped_len));
        if write!(debug, "{secret:?}").is_ok() {
            self.add_needle(&Zeroizing::new(unquoted(&debug)));
        }
        self.add_needle(&percent_encode(secret));
        for engine in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
            self.add_needle(&Zeroizing::new(engine.encode(secret.as_bytes())));
        }
    }

    /// A redactor for every credential value of a deploy.
    pub fn from_secrets(secrets: &DeploySecrets) -> Self {
        let mut r = Self::new();
        for creds in secrets.provider_credentials.values() {
            for value in creds.values() {
                r.add(value);
            }
        }
        r
    }

    /// Redacts `text` and truncates it to [`MAX_MESSAGE_BYTES`].
    pub fn redact(&self, text: &str) -> String {
        let mut out = text.to_string();
        for n in &self.needles {
            if out.contains(n.as_str()) {
                out = out.replace(n.as_str(), "<redacted>");
            }
        }
        truncate(&out, MAX_MESSAGE_BYTES)
    }
}

/// Percent-encodes everything except RFC 3986 unreserved characters, in
/// one zeroizing buffer of the longest encoding's size.
fn percent_encode(s: &str) -> Zeroizing<String> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = Zeroizing::new(String::with_capacity(s.len() * 3));
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 0xf)]));
        }
    }
    out
}

/// Truncates at a character boundary, appending `...` when shortened.
pub fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max.saturating_sub(3);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &s[..end])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn redacts_values_and_registry_credentials() {
        let mut creds = BTreeMap::new();
        creds.insert("TOKEN".to_string(), "ghp_abc123".to_string());
        creds.insert("SHORT".to_string(), "ghp".to_string());
        let mut secrets = DeploySecrets::default();
        secrets.provider_credentials.insert("gh".into(), creds);
        let r = Redactor::from_secrets(&secrets);
        let msg = "bad token ghp_abc123".to_string();
        let out = r.redact(&msg);
        assert!(!out.contains("abc123"), "{out}");
    }

    #[test]
    fn redacts_encoded_echoes() {
        use base64::Engine as _;
        let secret = "p@ss \"word\"/\\1";
        let mut creds = BTreeMap::new();
        creds.insert("K".to_string(), secret.to_string());
        let mut secrets = DeploySecrets::default();
        secrets.provider_credentials.insert("p".into(), creds);
        let r = Redactor::from_secrets(&secrets);
        let echoes = [
            serde_json::json!({"value": secret}).to_string(),
            format!("{:?}", vec![secret]),
            "p%40ss%20%22word%22%2F%5C1".to_string(),
            base64::engine::general_purpose::STANDARD.encode(secret),
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret),
        ];
        for echo in echoes {
            let out = r.redact(&format!("error: {echo}"));
            assert!(out.contains("<redacted>"), "{echo} -> {out}");
            assert!(!out.contains("word"), "{echo} -> {out}");
        }
    }

    /// The credential forms are built at their exact size, in
    /// place: no reallocation copied the password into a buffer that is
    /// freed without being zeroized.
    #[test]
    fn credential_forms_are_built_in_place() {
        let secret = "p@ss \"word\"/\\1\u{1}\u{85}\u{200b}\u{e0001}é";
        assert_eq!(percent_encode(secret).capacity(), secret.len() * 3);
        let mut r = Redactor::new();
        r.add(secret);
        let json = serde_json::to_string(secret).unwrap();
        let debug = format!("{secret:?}");
        for form in [&json, &debug] {
            assert!(form.len() <= secret.len() * 6 + 2, "{form}");
            let out = r.redact(&format!("error: {form}"));
            assert_eq!(out, "error: \"<redacted>\"", "{form}");
        }
    }

    #[test]
    fn truncates_on_char_boundary() {
        let s = "é".repeat(400);
        let t = truncate(&s, 101);
        assert!(t.len() <= 101);
        assert!(t.ends_with("..."));
        assert_eq!(truncate("short", 10), "short");
        let r = Redactor::new();
        assert_eq!(r.redact(&"x".repeat(1000)).len(), MAX_MESSAGE_BYTES);
    }
}
