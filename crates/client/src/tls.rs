// SPDX-License-Identifier: Apache-2.0

//! TLS that records, rather than validates, the server certificate.
//!
//! The endpoint's certificate is self-signed per boot; trust comes from
//! the evidence, which binds `SHA-256(SPKI)` (ENDPOINT_KEY and rd). The
//! verifier ([`RecordingVerifier`]) accepts any end-entity certificate,
//! still verifies the handshake signature with that certificate's key
//! (`rustls::crypto::verify_tls12_signature` / `verify_tls13_signature`
//! with the ring provider's algorithms), and records the SPKI hash. The
//! caller must compare it with the evidence before sending anything
//! sensitive.
//!
//! A verifier created with [`RecordingVerifier::pinned`] instead refuses
//! any certificate whose SPKI hash differs from the pin, so a reconnect
//! after a passing appraisal fails during the handshake, before any
//! request is sent, if the peer is not the appraised endpoint.
//!
//! Session resumption is disabled: a resumed TLS 1.3 session would skip
//! certificate verification and leave nothing recorded.

use std::sync::{Arc, Mutex};

use der::{Decode as _, Encode as _};
use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, SignatureScheme};
use vopenshell_protocol::{Digest32, sha256};

/// Records the server's SPKI hash during the handshake, optionally
/// enforcing a pin.
#[derive(Debug)]
pub struct RecordingVerifier {
    seen: Mutex<Option<Digest32>>,
    pin: Option<Digest32>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl RecordingVerifier {
    /// A recorder that accepts any certificate (first contact; the
    /// evidence decides).
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            seen: Mutex::new(None),
            pin: None,
            algorithms: provider().signature_verification_algorithms,
        })
    }

    /// A recorder that refuses any certificate whose SPKI hash is not
    /// `spki_sha256` (reconnect after a passing appraisal).
    pub fn pinned(spki_sha256: Digest32) -> Arc<Self> {
        Arc::new(Self {
            seen: Mutex::new(None),
            pin: Some(spki_sha256),
            algorithms: provider().signature_verification_algorithms,
        })
    }

    /// The pin, if any.
    pub fn pin(&self) -> Option<Digest32> {
        self.pin
    }

    /// The SPKI hash of the certificate presented in the handshake.
    pub fn peer_spki_sha256(&self) -> Option<Digest32> {
        match self.seen.lock() {
            Ok(g) => *g,
            Err(poisoned) => *poisoned.into_inner(),
        }
    }

    fn record(&self, d: Digest32) {
        match self.seen.lock() {
            Ok(mut g) => *g = Some(d),
            Err(poisoned) => *poisoned.into_inner() = Some(d),
        }
    }
}

impl ServerCertVerifier for RecordingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let spki = spki_sha256_of_cert(end_entity.as_ref())
            .map_err(|_| rustls::Error::InvalidCertificate(CertificateError::BadEncoding))?;
        if let Some(pin) = self.pin
            && pin != spki
        {
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        self.record(spki);
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// The ring crypto provider.
pub fn provider() -> CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// `SHA-256(SubjectPublicKeyInfo DER)` of an X.509 certificate (DER),
/// parsed with `x509-cert`. The `der` decoder accepts strict DER only, so
/// re-encoding the parsed SPKI reproduces the certificate's bytes.
pub fn spki_sha256_of_cert(cert_der: &[u8]) -> anyhow::Result<Digest32> {
    let cert = x509_cert::Certificate::from_der(cert_der)
        .map_err(|e| anyhow::anyhow!("cannot parse certificate: {e}"))?;
    let spki = cert
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(|e| anyhow::anyhow!("cannot encode SPKI: {e}"))?;
    Ok(sha256(&spki))
}

/// A rustls client config using [`RecordingVerifier`] (ring provider,
/// TLS 1.3 and 1.2, ALPN `http/1.1`, no resumption, no early data).
pub fn client_config(
    verifier: Arc<RecordingVerifier>,
) -> anyhow::Result<Arc<rustls::ClientConfig>> {
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| anyhow::anyhow!("TLS config: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.resumption = Resumption::disabled();
    config.enable_early_data = false;
    Ok(Arc::new(config))
}

/// A rustls client config that validates servers against the Mozilla
/// roots (`webpki-roots`), used for collateral downloads (AMD KDS).
pub fn webpki_client_config() -> anyhow::Result<Arc<rustls::ClientConfig>> {
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| anyhow::anyhow!("TLS config: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testcert::TestCert;

    #[test]
    fn spki_hash_matches_raw_spki() {
        let tc = TestCert::generate([7u8; 32]);
        assert_eq!(
            spki_sha256_of_cert(&tc.cert_der).unwrap(),
            sha256(&tc.spki_der)
        );
        assert!(spki_sha256_of_cert(b"not a certificate").is_err());
    }

    #[test]
    fn verifier_records_and_enforces_pin() {
        let tc = TestCert::generate([9u8; 32]);
        let cert = CertificateDer::from(tc.cert_der.clone());
        let name = ServerName::try_from("localhost").unwrap();
        let v = RecordingVerifier::new();
        assert!(v.peer_spki_sha256().is_none());
        v.verify_server_cert(&cert, &[], &name, &[], UnixTime::now())
            .unwrap();
        assert_eq!(v.peer_spki_sha256(), Some(sha256(&tc.spki_der)));

        let good = RecordingVerifier::pinned(sha256(&tc.spki_der));
        assert!(
            good.verify_server_cert(&cert, &[], &name, &[], UnixTime::now())
                .is_ok()
        );
        let bad = RecordingVerifier::pinned(Digest32([1; 32]));
        assert!(
            bad.verify_server_cert(&cert, &[], &name, &[], UnixTime::now())
                .is_err()
        );
        assert!(bad.peer_spki_sha256().is_none());

        let garbage = CertificateDer::from(vec![0x30, 0x00]);
        assert!(
            v.verify_server_cert(&garbage, &[], &name, &[], UnixTime::now())
                .is_err()
        );
    }

    #[test]
    fn configs_build() {
        let c = client_config(RecordingVerifier::new()).unwrap();
        assert_eq!(c.alpn_protocols, vec![b"http/1.1".to_vec()]);
        webpki_client_config().unwrap();
    }
}
