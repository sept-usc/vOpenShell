// SPDX-License-Identifier: Apache-2.0

//! Per-boot TLS identity: an ECDSA P-256 key generated in the CVM (rcgen,
//! ring), a self-signed certificate, and `SHA-256(SPKI DER)` for
//! ENDPOINT_KEY. The SPKI bytes are taken from the certificate itself, so
//! they are exactly what a client hashes after the handshake. The private
//! key never leaves process memory.

use std::sync::Arc;

use anyhow::{Context as _, bail};
use rcgen::{CertificateParams, DnType, KeyPair, PKCS_ECDSA_P256_SHA256, PublicKeyData as _};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use vopenshell_protocol::{Digest32, sha256};

/// The endpoint's TLS identity.
pub struct EndpointIdentity {
    /// Self-signed certificate (DER).
    pub cert_der: Vec<u8>,
    /// PKCS#8 private key (DER); zeroized on drop.
    pub key_der: zeroize::Zeroizing<Vec<u8>>,
    /// SubjectPublicKeyInfo (DER), as encoded in the certificate.
    pub spki_der: Vec<u8>,
    /// `SHA-256(spki_der)`.
    pub spki_sha256: Digest32,
}

impl std::fmt::Debug for EndpointIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EndpointIdentity")
            .field("spki_sha256", &self.spki_sha256)
            .finish_non_exhaustive()
    }
}

impl EndpointIdentity {
    /// Generates a fresh identity.
    pub fn generate() -> anyhow::Result<Self> {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let mut params = CertificateParams::new(Vec::<String>::new())?;
        params
            .distinguished_name
            .push(DnType::CommonName, "vopenshell-endpoint");
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let cert = params.self_signed(&key)?;
        let cert_der = cert.der().to_vec();
        let spki_der = crate::der::spki_from_cert(&cert_der)
            .context("extract SPKI from the endpoint certificate")?
            .to_vec();
        if spki_der != key.subject_public_key_info() {
            bail!("certificate SPKI differs from the generated key");
        }
        Ok(Self {
            spki_sha256: sha256(&spki_der),
            cert_der,
            key_der: zeroize::Zeroizing::new(key.serialize_der()),
            spki_der,
        })
    }

    /// rustls server config (TLS 1.3 and 1.2, ring provider, HTTP/1.1 ALPN,
    /// no client authentication).
    pub fn server_config(&self) -> anyhow::Result<Arc<rustls::ServerConfig>> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(self.cert_der.clone())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_der.to_vec())),
            )?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Arc::new(config))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_is_fresh_and_consistent() {
        let a = EndpointIdentity::generate().unwrap();
        let b = EndpointIdentity::generate().unwrap();
        assert_ne!(a.spki_sha256, b.spki_sha256);
        assert_eq!(a.spki_sha256, sha256(&a.spki_der));
        assert_eq!(crate::der::spki_from_cert(&a.cert_der).unwrap(), a.spki_der);
        // id-ecPublicKey with prime256v1.
        assert!(
            a.spki_der
                .windows(8)
                .any(|w| w == [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07])
        );
        a.server_config().unwrap();
        assert!(!format!("{a:?}").contains("key_der"));
    }
}
