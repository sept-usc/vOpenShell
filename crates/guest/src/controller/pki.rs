// SPDX-License-Identifier: Apache-2.0

//! Per-boot gateway PKI (design section 6), generated with rcgen in
//! tmpfs. Upstream `generate-certs` is not used: its server certificate has
//! no EKU (so it could act as a client) and it leaves `ca.key` on disk.
//!
//! - CA `O=vopenshell, CN=vopenshell-gateway-ca` (pathlen 0, keyCertSign
//!   and cRLSign). Its key is Ed25519 held in an `ed25519_dalek::SigningKey`
//!   (zeroized on drop); it signs the two leaves below and is dropped before
//!   [`generate`] returns. It is never serialized or written to disk.
//! - Server certificate (ECDSA P-256): EKU serverAuth only, SANs
//!   `127.0.0.1` and `localhost`.
//! - One provisioning client certificate (ECDSA P-256): EKU clientAuth
//!   only, `CN=vopenshell-provision, OU=openshell-user` (upstream maps CN to
//!   the user subject and OU to roles), `notAfter` = issue time +
//!   [`PROVISION_CERT_LIFETIME`] (24 h). GATEWAY_READY records its SHA-256
//!   and `notAfter`; deploy requests are refused after it. The issue time
//!   is the guest clock, which the host influences.
//! - `gateway_jwt` bundle in upstream's format
//!   (`openshell-bootstrap/src/jwt.rs`): Ed25519 `signing.pem` (PKCS#8),
//!   `public.pem` (SPKI) and `kid` = hex of the first 16 bytes of
//!   `SHA-256(SPKI DER)`, no newline.
//!
//! Layout under `dir`: `ca.crt`, `server/tls.{crt,key}`,
//! `client/tls.{crt,key}`, `jwt/{signing.pem,public.pem,kid}`. Files are
//! 0600, directories 0700. The gateway never reads `client/`: the
//! controller shreds those files at the end of boot
//! ([`shred_client_files`]) and keeps the provisioning identity only in
//! memory until the close step of the deployment
//! ([`destroy_client_identity`]).

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, bail};
use ed25519_dalek::Signer as _;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, PKCS_ED25519, PublicKeyData, SignatureAlgorithm,
    SigningKey,
};
use vopenshell_protocol::{Digest32, sha256};
use zeroize::Zeroizing;

/// SANs of the gateway server certificate.
pub const SERVER_SANS: [&str; 2] = ["127.0.0.1", "localhost"];
/// Lifetime of the provisioning client certificate.
pub const PROVISION_CERT_LIFETIME: Duration = Duration::from_secs(24 * 3600);
/// Latest accepted issue time (year 9000), so `notAfter` stays encodable.
const MAX_ISSUE_TIME: u64 = 221_845_392_000;

/// Paths of the generated PKI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PkiPaths {
    /// Root directory.
    pub dir: PathBuf,
    /// CA certificate (PEM).
    pub ca_cert: PathBuf,
    /// Server certificate (PEM).
    pub server_cert: PathBuf,
    /// Server key (PKCS#8 PEM).
    pub server_key: PathBuf,
    /// Provisioning client certificate (PEM); shredded at the end of boot.
    pub client_cert: PathBuf,
    /// Provisioning client key; shredded at the end of boot.
    pub client_key: PathBuf,
    /// JWT signing key.
    pub jwt_signing: PathBuf,
    /// JWT public key.
    pub jwt_public: PathBuf,
    /// JWT key ID.
    pub jwt_kid: PathBuf,
}

impl PkiPaths {
    /// The layout under `dir`.
    pub fn under(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
            ca_cert: dir.join("ca.crt"),
            server_cert: dir.join("server/tls.crt"),
            server_key: dir.join("server/tls.key"),
            client_cert: dir.join("client/tls.crt"),
            client_key: dir.join("client/tls.key"),
            jwt_signing: dir.join("jwt/signing.pem"),
            jwt_public: dir.join("jwt/public.pem"),
            jwt_kid: dir.join("jwt/kid"),
        }
    }
}

/// A certificate and its private key, kept in memory.
pub struct Identity {
    /// Certificate (DER).
    pub cert_der: Vec<u8>,
    /// Certificate (PEM).
    pub cert_pem: String,
    /// PKCS#8 private key (DER).
    pub key_der: Zeroizing<Vec<u8>>,
    /// PKCS#8 private key (PEM).
    pub key_pem: Zeroizing<String>,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity")
            .field("cert_sha256", &sha256(&self.cert_der))
            .finish_non_exhaustive()
    }
}

/// The result of PKI generation.
#[derive(Debug)]
pub struct GatewayPki {
    /// File paths.
    pub paths: PkiPaths,
    /// CA certificate (DER).
    pub ca_cert_der: Vec<u8>,
    /// CA certificate (PEM).
    pub ca_cert_pem: String,
    /// `SHA-256` of the CA certificate DER (for GATEWAY_READY).
    pub ca_cert_sha256: Digest32,
    /// True once the CA private key no longer exists anywhere.
    pub ca_key_destroyed: bool,
    /// Gateway server identity (stays on disk for the gateway).
    pub server: Identity,
    /// Provisioning client identity, held in memory only; `None` after
    /// [`destroy_client_identity`] (the close step).
    pub client: Option<Identity>,
    /// `SHA-256` of the provisioning client certificate DER (for
    /// GATEWAY_READY).
    pub provision_cert_sha256: Digest32,
    /// The provisioning client certificate's `notAfter`, in Unix seconds.
    pub provision_cert_not_after: u64,
    /// JWT key ID.
    pub jwt_kid: String,
}

/// The CA signer: an Ed25519 key that zeroizes itself on drop.
struct CaSigner {
    key: ed25519_dalek::SigningKey,
    public: [u8; 32],
}

impl CaSigner {
    fn generate() -> anyhow::Result<Self> {
        let mut seed = Zeroizing::new([0u8; 32]);
        crate::os_random(seed.as_mut())?;
        let key = ed25519_dalek::SigningKey::from_bytes(&seed);
        let public = key.verifying_key().to_bytes();
        Ok(Self { key, public })
    }
}

impl PublicKeyData for CaSigner {
    fn der_bytes(&self) -> &[u8] {
        &self.public
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ED25519
    }
}

impl SigningKey for CaSigner {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        Ok(self.key.sign(msg).to_bytes().to_vec())
    }
}

fn leaf_identity(
    sans: &[&str],
    cn: &str,
    ou: Option<&str>,
    eku: ExtendedKeyUsagePurpose,
    not_after_unix: Option<u64>,
    issuer: &Issuer<'_, CaSigner>,
) -> anyhow::Result<Identity> {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let mut params =
        CertificateParams::new(sans.iter().map(|s| (*s).to_string()).collect::<Vec<_>>())?;
    params
        .distinguished_name
        .push(DnType::OrganizationName, "vopenshell");
    params.distinguished_name.push(DnType::CommonName, cn);
    if let Some(ou) = ou {
        params
            .distinguished_name
            .push(DnType::OrganizationalUnitName, ou);
    }
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![eku];
    params.use_authority_key_identifier_extension = true;
    if let Some(t) = not_after_unix {
        params.not_after = rcgen::date_time_ymd(1970, 1, 1) + Duration::from_secs(t);
    }
    let cert = params.signed_by(&key, issuer)?;
    Ok(Identity {
        cert_der: cert.der().to_vec(),
        cert_pem: cert.pem(),
        key_der: Zeroizing::new(key.serialize_der()),
        key_pem: Zeroizing::new(key.serialize_pem()),
    })
}

/// `kid` as upstream computes it.
pub fn jwt_kid(spki_der: &[u8]) -> String {
    hex::encode(&sha256(spki_der).0[..16])
}

/// Generates the PKI into `dir` (which must not exist or be empty), the
/// provisioning certificate valid until `now_unix` +
/// [`PROVISION_CERT_LIFETIME`]. The CA key exists only inside this
/// function.
pub fn generate(dir: &Path, now_unix: u64) -> anyhow::Result<GatewayPki> {
    if now_unix == 0 || now_unix > MAX_ISSUE_TIME {
        bail!("the clock is not usable for certificate validity ({now_unix})");
    }
    let provision_cert_not_after = now_unix + PROVISION_CERT_LIFETIME.as_secs();
    if dir.exists()
        && std::fs::read_dir(dir)
            .with_context(|| format!("read {}", dir.display()))?
            .next()
            .is_some()
    {
        bail!(
            "PKI directory {} is not empty (controller restart is not supported)",
            dir.display()
        );
    }
    let paths = PkiPaths::under(dir);
    for d in [
        dir.to_path_buf(),
        dir.join("server"),
        dir.join("client"),
        dir.join("jwt"),
    ] {
        crate::create_private_dir(&d)?;
    }

    let (ca_cert_der, ca_cert_pem, server, client) = {
        let signer = CaSigner::generate()?;
        let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
        ca_params
            .distinguished_name
            .push(DnType::OrganizationName, "vopenshell");
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "vopenshell-gateway-ca");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_cert = ca_params.self_signed(&signer)?;
        // The issuer owns the signer; dropping it zeroizes the CA key.
        let issuer = Issuer::new(ca_params, signer);
        let server = leaf_identity(
            &SERVER_SANS,
            "vopenshell-gateway",
            None,
            ExtendedKeyUsagePurpose::ServerAuth,
            None,
            &issuer,
        )?;
        let client = leaf_identity(
            &[],
            "vopenshell-provision",
            Some("openshell-user"),
            ExtendedKeyUsagePurpose::ClientAuth,
            Some(provision_cert_not_after),
            &issuer,
        )?;
        drop(issuer);
        (ca_cert.der().to_vec(), ca_cert.pem(), server, client)
    };

    let jwt = KeyPair::generate_for(&PKCS_ED25519)?;
    let jwt_signing = Zeroizing::new(jwt.serialize_pem());
    let jwt_public = jwt.public_key_pem();
    let kid = jwt_kid(&jwt.subject_public_key_info());
    drop(jwt);

    crate::write_private_file(&paths.ca_cert, ca_cert_pem.as_bytes())?;
    crate::write_private_file(&paths.server_cert, server.cert_pem.as_bytes())?;
    crate::write_private_file(&paths.server_key, server.key_pem.as_bytes())?;
    crate::write_private_file(&paths.client_cert, client.cert_pem.as_bytes())?;
    crate::write_private_file(&paths.client_key, client.key_pem.as_bytes())?;
    crate::write_private_file(&paths.jwt_signing, jwt_signing.as_bytes())?;
    crate::write_private_file(&paths.jwt_public, jwt_public.as_bytes())?;
    crate::write_private_file(&paths.jwt_kid, kid.as_bytes())?;

    Ok(GatewayPki {
        paths,
        ca_cert_sha256: sha256(&ca_cert_der),
        ca_cert_der,
        ca_cert_pem,
        ca_key_destroyed: true,
        server,
        provision_cert_sha256: sha256(&client.cert_der),
        provision_cert_not_after,
        client: Some(client),
        jwt_kid: kid,
    })
}

/// Overwrites and removes the provisioning client key and certificate
/// files (if they still exist) and checks that they are gone. The
/// in-memory identity is kept.
pub fn shred_client_files(pki: &GatewayPki) -> anyhow::Result<()> {
    crate::shred_file(&pki.paths.client_key)?;
    crate::shred_file(&pki.paths.client_cert)?;
    if pki.paths.client_key.exists() || pki.paths.client_cert.exists() {
        bail!("the provisioning credential files still exist after shredding");
    }
    Ok(())
}

/// Drops the in-memory provisioning identity (its key is zeroized) after
/// shredding the files ([`shred_client_files`]). Fails if the identity was
/// already destroyed.
pub fn destroy_client_identity(pki: &mut GatewayPki) -> anyhow::Result<()> {
    shred_client_files(pki)?;
    if pki.client.take().is_none() {
        bail!("the provisioning identity was already destroyed");
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::der::{
        OID_KP_CLIENT_AUTH, OID_KP_SERVER_AUTH, San, basic_constraints_ca, extended_key_usages,
        pem_decode, subject_alt_names,
    };
    use crate::testing::TempDir;
    use rustls::client::danger::ServerCertVerifier as _;
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use std::sync::Arc;

    const NOW: u64 = 1_760_000_000;

    fn provider() -> Arc<rustls::crypto::CryptoProvider> {
        Arc::new(rustls::crypto::ring::default_provider())
    }

    fn roots(pki: &GatewayPki) -> Arc<rustls::RootCertStore> {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(pki.ca_cert_der.clone()))
            .unwrap();
        Arc::new(roots)
    }

    #[test]
    fn layout_modes_and_ekus() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = TempDir::new("pki");
        let dir = tmp.path().join("pki");
        let pki = generate(&dir, NOW).unwrap();
        assert!(pki.ca_key_destroyed);
        for f in [
            &pki.paths.ca_cert,
            &pki.paths.server_cert,
            &pki.paths.server_key,
            &pki.paths.client_cert,
            &pki.paths.client_key,
            &pki.paths.jwt_signing,
            &pki.paths.jwt_public,
            &pki.paths.jwt_kid,
        ] {
            let m = std::fs::metadata(f).unwrap();
            assert_eq!(m.permissions().mode() & 0o777, 0o600, "{}", f.display());
        }
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        // No CA private key anywhere on disk: only these 8 files exist.
        let mut count = 0;
        for sub in ["", "server", "client", "jwt"] {
            for e in std::fs::read_dir(dir.join(sub)).unwrap() {
                if e.unwrap().file_type().unwrap().is_file() {
                    count += 1;
                }
            }
        }
        assert_eq!(count, 8);

        let ca = pem_decode(
            &std::fs::read_to_string(&pki.paths.ca_cert).unwrap(),
            "CERTIFICATE",
        )
        .unwrap();
        assert_eq!(ca, pki.ca_cert_der);
        assert_eq!(pki.ca_cert_sha256, sha256(&ca));
        assert_eq!(basic_constraints_ca(&ca).unwrap(), Some(true));
        assert_eq!(extended_key_usages(&ca).unwrap(), None);

        let server = &pki.server.cert_der;
        assert_eq!(
            extended_key_usages(server).unwrap(),
            Some(vec![OID_KP_SERVER_AUTH.to_vec()])
        );
        assert_eq!(basic_constraints_ca(server).unwrap(), Some(false));
        let sans = subject_alt_names(server).unwrap();
        assert!(sans.contains(&San::Ip("127.0.0.1".parse().unwrap())));
        assert!(sans.contains(&San::Dns("localhost".into())));
        assert_eq!(sans.len(), 2);

        let client = &pki.client.as_ref().unwrap().cert_der;
        assert_eq!(
            extended_key_usages(client).unwrap(),
            Some(vec![OID_KP_CLIENT_AUTH.to_vec()])
        );
        assert!(subject_alt_names(client).unwrap().is_empty());

        // JWT bundle in upstream's format.
        let signing = std::fs::read_to_string(&pki.paths.jwt_signing).unwrap();
        assert!(signing.contains("BEGIN PRIVATE KEY"));
        let public = std::fs::read_to_string(&pki.paths.jwt_public).unwrap();
        let spki = pem_decode(&public, "PUBLIC KEY").unwrap();
        let kid = std::fs::read_to_string(&pki.paths.jwt_kid).unwrap();
        assert_eq!(kid, jwt_kid(&spki));
        assert_eq!(kid.len(), 32);
        // Ed25519 SPKI: SEQ { SEQ { 1.3.101.112 }, BIT STRING (32 bytes) }.
        assert_eq!(spki.len(), 44);
        assert_eq!(
            &spki[..12],
            &[
                0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00
            ]
        );

        // A second generation into the same directory is refused.
        assert!(generate(&dir, NOW).is_err());
    }

    #[test]
    fn webpki_enforces_ekus() {
        let tmp = TempDir::new("pki-eku");
        let pki = generate(&tmp.path().join("pki"), crate::now_unix()).unwrap();
        let now = UnixTime::now();
        let server = CertificateDer::from(pki.server.cert_der.clone());
        let client = CertificateDer::from(pki.client.as_ref().unwrap().cert_der.clone());

        // The gateway's view: client certificates verified against the CA.
        let cv =
            rustls::server::WebPkiClientVerifier::builder_with_provider(roots(&pki), provider())
                .allow_unauthenticated()
                .build()
                .unwrap();
        assert!(cv.verify_client_cert(&client, &[], now).is_ok());
        let err = cv.verify_client_cert(&server, &[], now).unwrap_err();
        assert!(
            format!("{err:?}").contains("Eku") || format!("{err:?}").contains("Purpose"),
            "{err:?}"
        );

        // The CLI's and supervisor's view: the server certificate.
        let sv =
            rustls::client::WebPkiServerVerifier::builder_with_provider(roots(&pki), provider())
                .build()
                .unwrap();
        for name in ["127.0.0.1", "localhost"] {
            let sn = ServerName::try_from(name.to_string()).unwrap();
            assert!(
                sv.verify_server_cert(&server, &[], &sn, &[], now).is_ok(),
                "{name}"
            );
        }
        let sn = ServerName::try_from("127.0.0.1".to_string()).unwrap();
        assert!(sv.verify_server_cert(&client, &[], &sn, &[], now).is_err());
        let other = ServerName::try_from("example.com".to_string()).unwrap();
        assert!(
            sv.verify_server_cert(&server, &[], &other, &[], now)
                .is_err()
        );
    }

    #[test]
    fn provisioning_certificate_expires_after_24_hours() {
        let tmp = TempDir::new("pki-life");
        let pki = generate(&tmp.path().join("pki"), NOW).unwrap();
        assert_eq!(pki.provision_cert_not_after, NOW + 24 * 3600);
        let client = pki.client.as_ref().unwrap();
        assert_eq!(pki.provision_cert_sha256, sha256(&client.cert_der));
        let cv =
            rustls::server::WebPkiClientVerifier::builder_with_provider(roots(&pki), provider())
                .allow_unauthenticated()
                .build()
                .unwrap();
        let cert = CertificateDer::from(client.cert_der.clone());
        let at = |t: u64| UnixTime::since_unix_epoch(Duration::from_secs(t));
        assert!(cv.verify_client_cert(&cert, &[], at(NOW)).is_ok());
        assert!(
            cv.verify_client_cert(&cert, &[], at(pki.provision_cert_not_after))
                .is_ok()
        );
        let e = cv
            .verify_client_cert(&cert, &[], at(pki.provision_cert_not_after + 1))
            .unwrap_err();
        assert!(format!("{e:?}").contains("Expired"), "{e:?}");
        // The server certificate keeps the long default lifetime.
        let server = CertificateDer::from(pki.server.cert_der.clone());
        let sv =
            rustls::client::WebPkiServerVerifier::builder_with_provider(roots(&pki), provider())
                .build()
                .unwrap();
        let sn = ServerName::try_from("127.0.0.1".to_string()).unwrap();
        assert!(
            sv.verify_server_cert(&server, &[], &sn, &[], at(NOW + 30 * 24 * 3600))
                .is_ok()
        );
        // An unusable clock is refused.
        assert!(generate(&tmp.path().join("pki0"), 0).is_err());
    }

    #[test]
    fn shreds_files_then_destroys_the_identity() {
        let tmp = TempDir::new("pki-destroy");
        let mut pki = generate(&tmp.path().join("pki"), NOW).unwrap();
        shred_client_files(&pki).unwrap();
        assert!(!pki.paths.client_key.exists());
        assert!(!pki.paths.client_cert.exists());
        assert!(pki.client.is_some());
        // Idempotent for the files.
        shred_client_files(&pki).unwrap();
        destroy_client_identity(&mut pki).unwrap();
        assert!(pki.client.is_none());
        assert!(pki.paths.server_key.exists());
        assert!(destroy_client_identity(&mut pki).is_err());
    }
}
