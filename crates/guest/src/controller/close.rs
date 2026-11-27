// SPDX-License-Identifier: Apache-2.0

//! The close step of the deployment (design section 6), after READBACK and
//! before CLOSED ([`run_close`]):
//! 1. The caller re-reads the sandbox and the global settings; both must
//!    equal READBACK's (CLOSED records them, and the ledger tracker checks
//!    the equality again).
//! 2. Positive controls, so that the negative probes below can only pass
//!    for the right reason: the provisioning identity (materialized in the
//!    private CLI home at ADMIT, [`materialize_cli_home`]) can call an
//!    admin RPC through the CLI, and the gateway's TLS layer accepts it.
//! 3. Every copy of the provisioning identity is destroyed: the on-disk
//!    key and certificate files (already shredded after GATEWAY_READY,
//!    [`shred_disk_credentials`]; checked again), everything in the private
//!    CLI home (the directory itself stays, see [`materialize_cli_home`])
//!    and the identity the controller held in memory (non-dumpable
//!    process). CLOSED records exactly this ([`CLOSED_DESTROYED`]). The CA
//!    key was never stored and was dropped before GATEWAY_READY.
//! 4. Negative probes:
//!    - the server certificate used as a client certificate is refused:
//!      the CLI fails with a crafted mTLS directory, and a direct rustls
//!      probe receives a certificate alert from the gateway (its EKU is
//!      serverAuth only);
//!    - an admin RPC (`sandbox list`) without a client certificate is
//!      refused by the gateway itself: first a direct TLS handshake without
//!      a client certificate must complete against the gateway's
//!      CA-verified server certificate, then the CLI (which cannot verify
//!      without a client identity, so it runs with `--gateway-insecure` to
//!      the same loopback address) must report the structured gRPC status
//!      `Unauthenticated`. A local CLI failure never counts as a refusal.
//!
//! After CLOSED no admin credential exists, provided no root compromise of
//! the CVM occurred before it; a credential copied before CLOSED can open
//! new admin connections until the provisioning certificate's `notAfter`
//! (which relies on the guest clock). The pinned gateway checks a client
//! certificate only when a TLS connection is established and keeps the
//! authenticated identity for that connection, so an admin connection
//! opened before `notAfter` can keep working after it: `notAfter` is no
//! cutoff for admin access.
//!
//! Any failed step returns an error (FAULT), never a CLOSED body.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, bail};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use vopenshell_protocol::events::CLOSED_DESTROYED;
use vopenshell_protocol::{ClosedBody, Digest32, SandboxState};

use super::openshell::{CliProbe, GATEWAY_NAME, OpenShellCli};
use super::pki::{GatewayPki, destroy_client_identity, shred_client_files};

/// Gateway name used for the server-certificate probe.
pub const PROBE_SERVER_CERT: &str = "vos-probe-servercert";
/// Gateway name used for the no-certificate probe.
pub const PROBE_NO_CERT: &str = "vos-probe-nocert";

/// Result of a direct TLS probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsProbe {
    /// The peer sent a certificate-related alert.
    Rejected(String),
    /// The handshake finished and no alert arrived while waiting for a
    /// response (data, close or silence).
    NotRejected(String),
    /// TCP failure or another TLS error.
    Error(String),
}

fn cert_alert(desc: rustls::AlertDescription) -> bool {
    use rustls::AlertDescription as A;
    matches!(
        desc,
        A::BadCertificate
            | A::UnsupportedCertificate
            | A::CertificateRevoked
            | A::CertificateExpired
            | A::CertificateUnknown
            | A::UnknownCA
            | A::CertificateRequired
            | A::AccessDenied
            | A::HandshakeFailure
    )
}

fn classify_io_error(e: &std::io::Error) -> TlsProbe {
    if let Some(rustls::Error::AlertReceived(desc)) = e
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    {
        if cert_alert(*desc) {
            return TlsProbe::Rejected(format!("{desc:?}"));
        }
        return TlsProbe::Error(format!("alert {desc:?}"));
    }
    TlsProbe::Error(e.to_string())
}

/// Connects to the gateway with an optional client identity (certificate
/// and PKCS#8 key, DER), sends one HTTP/1.1 request and classifies what the
/// gateway's TLS layer does.
pub async fn tls_probe(
    addr: SocketAddr,
    ca_der: &[u8],
    identity: Option<(&[u8], &[u8])>,
) -> TlsProbe {
    let config = (|| -> anyhow::Result<rustls::ClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(ca_der.to_vec()))?;
        let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
        .with_root_certificates(roots);
        Ok(match identity {
            Some((cert, key)) => builder.with_client_auth_cert(
                vec![CertificateDer::from(cert.to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec())),
            )?,
            None => builder.with_no_client_auth(),
        })
    })();
    let config = match config {
        Ok(c) => c,
        Err(e) => return TlsProbe::Error(format!("client config: {e}")),
    };
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let tcp =
        match tokio::time::timeout(Duration::from_secs(5), tokio::net::TcpStream::connect(addr))
            .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => return TlsProbe::Error(format!("connect: {e}")),
            Err(_) => return TlsProbe::Error("connect timed out".into()),
        };
    let _ = tcp.set_nodelay(true);
    let name = ServerName::IpAddress(addr.ip().into());
    let mut tls =
        match tokio::time::timeout(Duration::from_secs(10), connector.connect(name, tcp)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => return classify_io_error(&e),
            Err(_) => return TlsProbe::Error("handshake timed out".into()),
        };
    let req = format!("GET /readyz HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    if let Err(e) = tls.write_all(req.as_bytes()).await {
        return classify_io_error(&e);
    }
    let _ = tls.flush().await;
    let mut buf = [0u8; 64];
    match tokio::time::timeout(Duration::from_secs(3), tls.read(&mut buf)).await {
        Ok(Ok(0)) => TlsProbe::NotRejected("closed without alert".into()),
        Ok(Ok(n)) => TlsProbe::NotRejected(
            String::from_utf8_lossy(&buf[..n])
                .lines()
                .next()
                .unwrap_or("")
                .to_string(),
        ),
        Ok(Err(e)) => classify_io_error(&e),
        Err(_) => TlsProbe::NotRejected("no response".into()),
    }
}

/// Inputs of the close step.
pub struct CloseInputs<'a> {
    /// The CLI (its home is shredded here).
    pub cli: &'a OpenShellCli,
    /// The PKI (its in-memory provisioning identity is destroyed here).
    pub pki: &'a mut GatewayPki,
    /// Gateway address.
    pub gateway: SocketAddr,
    /// Scratch directory for probe homes (tmpfs).
    pub probe_dir: &'a Path,
}

/// Installs the in-memory provisioning identity into the private CLI home
/// (the deployment needs it for admin RPCs from ADMIT on; [`run_close`]
/// destroys it). The home must be an existing, empty directory.
///
/// The CLI home directory itself is never removed (`shred_cli_home`):
/// the endpoint's unit masks it with `InaccessiblePaths=`, a mount on it in
/// the endpoint's mount namespace, and removing the directory would detach
/// that mask, so a recreated home would no longer be covered. tmpfiles
/// creates it on the appliance (elsewhere the boot's first install does);
/// if it is missing later, something else removed it and the mask may be
/// gone, so the controller refuses to recreate it.
pub fn materialize_cli_home(cli: &OpenShellCli, pki: &GatewayPki) -> anyhow::Result<()> {
    let client = pki
        .client
        .as_ref()
        .context("the provisioning identity was destroyed")?;
    if !crate::dir_is_empty(&cli.home)? {
        bail!("the CLI home is not an existing, empty directory");
    }
    OpenShellCli::install_identity(
        &cli.home,
        GATEWAY_NAME,
        &pki.ca_cert_pem,
        &client.cert_pem,
        &client.key_pem,
    )?;
    Ok(())
}

/// Shreds every on-disk copy of the provisioning credentials (the PKI's
/// client files and the CLI home) and checks that none is left. The
/// identity stays in memory (after GATEWAY_READY, until ADMIT; and before
/// a FAULT).
pub fn shred_disk_credentials(cli: &OpenShellCli, pki: &GatewayPki) -> anyhow::Result<()> {
    shred_client_files(pki)?;
    shred_cli_home(cli)?;
    if pki.paths.client_key.exists()
        || cli.mtls_dir().join("tls.key").exists()
        || !crate::dir_is_empty(&cli.home)?
    {
        bail!("provisioning credentials still exist on disk after shredding");
    }
    Ok(())
}

/// Shreds everything in the CLI home and keeps the directory with its
/// inode, so the endpoint's `InaccessiblePaths=` mask on it stays in place
/// ([`materialize_cli_home`]). Fails if the home is missing: the boot
/// created it and nothing in the controller removes it.
fn shred_cli_home(cli: &OpenShellCli) -> anyhow::Result<()> {
    if !crate::shred_dir_contents(&cli.home).context("shred the CLI home")? {
        bail!(
            "the CLI home {} is missing (removed after boot)",
            cli.home.display()
        );
    }
    Ok(())
}

async fn positive_controls(
    cli: &OpenShellCli,
    pki: &GatewayPki,
    gateway: SocketAddr,
) -> anyhow::Result<()> {
    cli.sandbox_list()
        .await
        .context("positive control: admin RPC with the provisioning identity failed")?;
    let client = pki
        .client
        .as_ref()
        .context("provisioning identity already destroyed")?;
    match tls_probe(
        gateway,
        &pki.ca_cert_der,
        Some((&client.cert_der, &client.key_der)),
    )
    .await
    {
        TlsProbe::NotRejected(_) => Ok(()),
        other => {
            bail!("positive control: gateway TLS refused the provisioning identity: {other:?}")
        }
    }
}

/// Runs the negative probes and removes their homes.
async fn probes(
    cli: &OpenShellCli,
    pki: &GatewayPki,
    gateway: SocketAddr,
    probe_dir: &Path,
) -> anyhow::Result<()> {
    let result = negative_probes(cli, pki, gateway, probe_dir).await;
    let cleanup = crate::shred_tree(probe_dir);
    result?;
    cleanup.context("remove probe homes")?;
    Ok(())
}

/// The close step (see the module docs). `sandbox` and
/// `settings_global_sha256` are the sandbox state and the global settings'
/// hash the caller re-read right before, each equal to READBACK's (checked
/// by the caller and again by the ledger tracker at append).
pub async fn run_close(
    inputs: CloseInputs<'_>,
    sandbox: SandboxState,
    more_sandboxes: Vec<SandboxState>,
    settings_global_sha256: Digest32,
) -> anyhow::Result<ClosedBody> {
    let CloseInputs {
        cli,
        pki,
        gateway,
        probe_dir,
    } = inputs;

    // Positive controls.
    if !cli.mtls_dir().join("tls.key").is_file() {
        bail!("CLI copy of the provisioning key is missing before the close step");
    }
    positive_controls(cli, pki, gateway).await?;

    // Every copy of the identity: the files, the CLI home, the memory.
    destroy_client_identity(pki)?;
    shred_cli_home(cli)?;
    if pki.client.is_some()
        || !crate::dir_is_empty(&cli.home)?
        || pki.paths.client_key.exists()
        || pki.paths.client_cert.exists()
    {
        bail!("provisioning credentials still exist after destruction");
    }

    // Negative probes.
    probes(cli, pki, gateway, probe_dir).await?;

    Ok(ClosedBody {
        destroyed: CLOSED_DESTROYED.iter().map(|s| (*s).to_string()).collect(),
        admin_rpc_without_cert_refused: true,
        server_cert_as_client_refused: true,
        sandbox,
        settings_global_sha256,
        more_sandboxes,
    })
}

async fn negative_probes(
    cli: &OpenShellCli,
    pki: &GatewayPki,
    gateway: SocketAddr,
    probe_dir: &Path,
) -> anyhow::Result<()> {
    crate::create_private_dir(probe_dir)?;

    // Server certificate as a client certificate: CLI.
    let server_home = probe_dir.join("servercert");
    OpenShellCli::install_identity(
        &server_home,
        PROBE_SERVER_CERT,
        &pki.ca_cert_pem,
        &pki.server.cert_pem,
        &pki.server.key_pem,
    )?;
    match cli.probe(&server_home, PROBE_SERVER_CERT, false).await? {
        CliProbe::Accepted => {
            bail!("the gateway accepted its server certificate as a client certificate")
        }
        CliProbe::RefusedByGateway(e) | CliProbe::Failed(e) => {
            tracing::info!(detail = %crate::redact::truncate(&e, 200), "server-certificate CLI probe refused");
        }
    }
    crate::shred_tree(&server_home)?;

    // Server certificate as a client certificate: TLS layer.
    match tls_probe(
        gateway,
        &pki.ca_cert_der,
        Some((&pki.server.cert_der, &pki.server.key_der)),
    )
    .await
    {
        TlsProbe::Rejected(alert) => {
            tracing::info!(%alert, "gateway TLS rejected the server certificate as a client certificate");
        }
        other => {
            bail!("server certificate as client certificate was not rejected by TLS: {other:?}")
        }
    }

    // Admin RPC without a client certificate. The TLS layer must accept a
    // client without a certificate and present the CA-verified server
    // certificate, so the refusal below can only come from the gateway's
    // RPC authentication.
    match tls_probe(gateway, &pki.ca_cert_der, None).await {
        TlsProbe::NotRejected(_) => {}
        other => bail!(
            "the gateway's TLS layer did not complete a verified handshake without a client certificate: {other:?}"
        ),
    }
    let nocert_home = probe_dir.join("nocert");
    crate::create_private_dir(&nocert_home)?;
    match cli.probe(&nocert_home, PROBE_NO_CERT, true).await? {
        CliProbe::RefusedByGateway(_) => {}
        CliProbe::Accepted => bail!("admin RPC without a client certificate was accepted"),
        CliProbe::Failed(e) => bail!(
            "admin RPC probe without a client certificate did not reach the gateway: {}",
            crate::redact::truncate(&e, 200)
        ),
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::controller::pki::generate;
    use crate::testing::TempDir;
    use rustls::server::WebPkiClientVerifier;

    /// A TLS server that verifies client certificates like the gateway
    /// (CA roots, unauthenticated clients allowed) and answers HTTP/1.1.
    pub(crate) async fn fake_gateway_tls(pki: &GatewayPki) -> SocketAddr {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(pki.ca_cert_der.clone()))
            .unwrap();
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .allow_unauthenticated()
                .build()
                .unwrap();
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![CertificateDer::from(pki.server.cert_der.clone())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pki.server.key_der.to_vec())),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(mut s) = acceptor.accept(tcp).await {
                        let mut buf = [0u8; 1024];
                        if let Ok(n) = s.read(&mut buf).await
                            && n > 0
                        {
                            let _ = s
                                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
                                .await;
                            let _ = s.shutdown().await;
                        }
                    }
                });
            }
        });
        addr
    }

    /// The CLI home keeps its inode across shredding and re-materializing:
    /// the endpoint's `InaccessiblePaths=` mask on it is a mount on that
    /// directory, which removing the directory would detach.
    #[test]
    fn cli_home_keeps_its_inode() {
        use std::os::unix::fs::MetadataExt as _;
        let tmp = TempDir::new("close-home");
        let mut pki = generate(&tmp.path().join("pki"), crate::now_unix()).unwrap();
        let home = tmp.path().join("cli");
        // As tmpfiles creates it on the appliance.
        crate::create_private_dir(&home).unwrap();
        let ino = std::fs::metadata(&home).unwrap().ino();
        let cli = OpenShellCli::new("/bin/false", &home, "127.0.0.1:1".parse().unwrap());
        for _ in 0..2 {
            materialize_cli_home(&cli, &pki).unwrap();
            assert!(cli.mtls_dir().join("tls.key").is_file());
            assert_eq!(std::fs::metadata(&home).unwrap().ino(), ino);
            // A home that is not empty is refused.
            let e = materialize_cli_home(&cli, &pki).unwrap_err();
            assert!(
                e.to_string().contains("not an existing, empty directory"),
                "{e}"
            );
            shred_disk_credentials(&cli, &pki).unwrap();
            assert_eq!(std::fs::metadata(&home).unwrap().ino(), ino);
            assert!(crate::dir_is_empty(&home).unwrap());
            assert!(!pki.paths.client_key.exists());
        }
        // A stray file in the home is shredded too, and refused until then.
        std::fs::write(home.join("stray"), b"x").unwrap();
        let e = materialize_cli_home(&cli, &pki).unwrap_err();
        assert!(
            e.to_string().contains("not an existing, empty directory"),
            "{e}"
        );
        shred_disk_credentials(&cli, &pki).unwrap();
        assert!(crate::dir_is_empty(&home).unwrap());
        // A home that is not a directory is neither shredded through nor
        // used.
        let file_home = tmp.path().join("file-home");
        std::fs::write(&file_home, b"x").unwrap();
        let file_cli = OpenShellCli::new("/bin/false", &file_home, "127.0.0.1:1".parse().unwrap());
        assert!(shred_disk_credentials(&file_cli, &pki).is_err());
        let e = materialize_cli_home(&file_cli, &pki).unwrap_err();
        assert!(
            e.to_string().contains("not an existing, empty directory"),
            "{e}"
        );
        // A home removed after boot (its mask may be gone) is neither
        // recreated nor accepted as shredded.
        let gone = tmp.path().join("gone");
        let gone_cli = OpenShellCli::new("/bin/false", &gone, "127.0.0.1:1".parse().unwrap());
        let e = materialize_cli_home(&gone_cli, &pki).unwrap_err();
        assert!(
            e.to_string().contains("not an existing, empty directory"),
            "{e}"
        );
        assert!(!gone.exists());
        let e = shred_disk_credentials(&gone_cli, &pki).unwrap_err();
        assert!(e.to_string().contains("is missing"), "{e}");
        assert!(shred_cli_home(&gone_cli).is_err());
        assert!(!gone.exists());
        // The close step's destruction keeps the directory as well.
        materialize_cli_home(&cli, &pki).unwrap();
        destroy_client_identity(&mut pki).unwrap();
        shred_cli_home(&cli).unwrap();
        assert_eq!(std::fs::metadata(&home).unwrap().ino(), ino);
        assert!(crate::dir_is_empty(&home).unwrap());
    }

    #[tokio::test]
    async fn tls_probe_distinguishes_identities() {
        let tmp = TempDir::new("close-tls");
        let pki = generate(&tmp.path().join("pki"), crate::now_unix()).unwrap();
        let addr = fake_gateway_tls(&pki).await;
        let client = pki.client.as_ref().unwrap();
        assert!(matches!(
            tls_probe(
                addr,
                &pki.ca_cert_der,
                Some((&client.cert_der, &client.key_der))
            )
            .await,
            TlsProbe::NotRejected(_)
        ));
        assert!(matches!(
            tls_probe(addr, &pki.ca_cert_der, None).await,
            TlsProbe::NotRejected(_)
        ));
        let r = tls_probe(
            addr,
            &pki.ca_cert_der,
            Some((&pki.server.cert_der, &pki.server.key_der)),
        )
        .await;
        assert!(matches!(r, TlsProbe::Rejected(_)), "{r:?}");
        // Nothing listening.
        let dead: SocketAddr = "127.0.0.1:1".parse().unwrap();
        assert!(matches!(
            tls_probe(dead, &pki.ca_cert_der, None).await,
            TlsProbe::Error(_)
        ));
    }
}
