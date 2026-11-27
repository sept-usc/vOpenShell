// SPDX-License-Identifier: Apache-2.0

//! [`SecretsGuard`]: deploy secrets (provider credentials) that are overwritten with zeros when dropped, on
//! every path. Both guest processes hold the decoded secrets only inside a
//! guard: the endpoint from decoding `x-vos-secrets` until the request is
//! written to the controller, and the controller until the credentials
//! are handed to OpenShell.
//!
//! Decoding and checking the secrets makes no other copy of them:
//! `DeploySecrets::from_header` decodes the header into a zeroizing buffer
//! and parses the secrets from it directly, its canonical check and
//! `DeploySecrets::validate_for`'s size check encode them without building
//! the encoding, and the IPC encoding that holds them is zeroized.
//!
//! Limits, the copies that remain: the base64 header text, held by hyper's
//! connection buffer (the endpoint drops its reference to it as soon as
//! the header is decoded); and serde_json's buffer for a string with
//! escapes and the parts of a value whose parse failed, which this crate
//! cannot clear without unsafe code.

use vopenshell_protocol::DeploySecrets;
use zeroize::Zeroize as _;

/// Zeroizes credential values (and their names) when dropped.
#[derive(Default)]
pub struct SecretsGuard(DeploySecrets);

impl SecretsGuard {
    /// Takes ownership of `secrets`.
    pub fn new(secrets: DeploySecrets) -> Self {
        Self(secrets)
    }

    /// Clears the secrets now (also done on drop).
    pub fn clear(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for SecretsGuard {
    fn drop(&mut self) {
        self.clear();
    }
}

impl std::ops::Deref for SecretsGuard {
    type Target = DeploySecrets;
    fn deref(&self) -> &DeploySecrets {
        &self.0
    }
}

impl std::fmt::Debug for SecretsGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SecretsGuard({} provider(s))",
            self.0.provider_credentials.len()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clears_and_hides() {
        let mut creds = std::collections::BTreeMap::new();
        creds.insert("TOKEN".to_string(), "s3cret".to_string());
        let mut s = DeploySecrets::default();
        s.provider_credentials.insert("gh".into(), creds);
        let mut g = SecretsGuard::new(s);
        assert_eq!(g.provider_credentials["gh"]["TOKEN"], "s3cret");
        let d = format!("{g:?}");
        for hidden in ["s3cret", "gh"] {
            assert!(!d.contains(hidden), "{d}");
        }
        g.clear();
        assert!(g.provider_credentials.is_empty());
    }
}
