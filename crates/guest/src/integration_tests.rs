// SPDX-License-Identifier: Apache-2.0

//! In-process tests of whole flows against the mock attestd and fake
//! `docker`/`openshell`/`systemctl`/gateway processes:
//! - the endpoint: ENDPOINT_KEY, evidence over attested TLS, deploy
//!   authorization, one session at a time, reopening after a refusal
//!   before ADMIT and closing for the boot after the deployment, the
//!   controller hand-off, `/agent/<sandbox>/` routing once the deployment
//!   is closed, and call authorization per access mode (restricted, with
//!   caller keys, and public);
//! - the controller: boot to GATEWAY_READY, the deployment to CLOSED (an
//!   uploaded image), refusals before ADMIT that record
//!   nothing and keep deploy open, and fixed FAULT reasons after ADMIT.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt as _, Full};
use hyper_util::rt::TokioIo;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, BufReader};
use tokio::net::UnixListener;
use vopenshell_protocol::call::CallKind;
use vopenshell_protocol::endpoint_api::{
    DeployResponse, EndpointStatus, HDR_CALLER, HDR_DEPLOY, HDR_KEY, HDR_SECRETS, HDR_SIG, HDR_TS,
    format_key_header,
};
use vopenshell_protocol::{
    AccessMode, Base64Bytes, DeployRequest, DeploySecrets, Digest32, EventKind, EvidenceBundle,
    ImageSource, LiveScope, Phase, ServiceSpec, SignedDeployRequest, sha256,
};

use crate::controller::BootStep;
use crate::controller::deploy::{Channel, DeployContext};
use crate::controller::readback;
use crate::controller::session::SessionEnd;
use crate::ipc::{ControllerMessage, ControllerRequest, read_msg, write_msg};
use crate::testing::{
    CONTROLLER_TOKEN, ENDPOINT_TOKEN, MockAttestd, MockLive, MockState, SUPERVISOR_IMAGE_ID,
    TEST_POLICY, TempDir, UNIT, caller_key, deployment_bodies, other_key, owner_key, public,
    push_deployment, sample_request, sign, test_policy, write_script,
};

/// This process's uid, as `--endpoint-user`.
fn own_uid() -> String {
    nix::unistd::geteuid().as_raw().to_string()
}

// ---------------------------------------------------------------- client

#[derive(Debug)]
struct AcceptAny(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

pub(crate) fn tls_client_config() -> rustls::ClientConfig {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny(provider)))
        .with_no_client_auth()
}

/// [`tls_client_config`] limited to TLS 1.2.
pub(crate) fn tls12_client_config() -> rustls::ClientConfig {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny(provider)))
        .with_no_client_auth()
}

/// One HTTP/1.1 connection over TLS, like the real client.
pub(crate) struct TestClient {
    sender: hyper::client::conn::http1::SendRequest<Full<Bytes>>,
    pub(crate) peer_spki_sha256: Digest32,
    /// This connection's exporter value for the connection proof (design
    /// D.5.1), `None` unless TLS 1.3.
    pub(crate) exporter: Option<[u8; 32]>,
    addr: SocketAddr,
    /// The last answer said `Connection: close` (the endpoint closes the
    /// connection after refusing a deploy): the next call reconnects, as
    /// an HTTP client must.
    reconnect: bool,
}

impl TestClient {
    pub(crate) async fn connect(addr: SocketAddr) -> Self {
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let tls = tokio_rustls::TlsConnector::from(Arc::new(tls_client_config()))
            .connect(ServerName::try_from("vopenshell".to_string()).unwrap(), tcp)
            .await
            .unwrap();
        let cert = tls.get_ref().1.peer_certificates().unwrap()[0].to_vec();
        let peer_spki_sha256 = sha256(crate::der::spki_from_cert(&cert).unwrap());
        let exporter = client_exporter(tls.get_ref().1);
        let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .unwrap();
        tokio::spawn(conn);
        Self {
            sender,
            peer_spki_sha256,
            exporter,
            addr,
            reconnect: false,
        }
    }

    pub(crate) async fn call(
        &mut self,
        method: &str,
        path: &str,
        headers: &[(&str, String)],
        body: Bytes,
    ) -> (u16, Bytes) {
        let mut req = hyper::Request::builder()
            .method(method)
            .uri(path)
            .header("host", "vopenshell");
        for (k, v) in headers {
            req = req.header(*k, v);
        }
        if self.reconnect {
            let fresh = Self::connect(self.addr).await;
            assert_eq!(
                fresh.peer_spki_sha256, self.peer_spki_sha256,
                "the endpoint key changed"
            );
            *self = fresh;
        }
        let resp = self
            .sender
            .send_request(req.body(Full::new(body)).unwrap())
            .await
            .unwrap();
        let status = resp.status().as_u16();
        self.reconnect = resp
            .headers()
            .get_all(http::header::CONNECTION)
            .iter()
            .any(|v| v.as_bytes().eq_ignore_ascii_case(b"close"));
        (status, resp.into_body().collect().await.unwrap().to_bytes())
    }

    async fn status(&mut self) -> EndpointStatus {
        let (code, body) = self.call("GET", "/v1/status", &[], Bytes::new()).await;
        assert_eq!(code, 200);
        serde_json::from_slice(&body).unwrap()
    }

    /// A signed agent call (call signature v2; `key` signs; `x-vos-key`
    /// is sent unless the key is the owner's and `explicit_key` is false).
    pub(crate) async fn signed_call(
        &mut self,
        key: &ed25519_dalek::SigningKey,
        explicit_key: bool,
        method: &str,
        path: &str,
        body: &'static [u8],
        spki: &Digest32,
    ) -> (u16, Bytes) {
        let headers = signed_headers(key, explicit_key, method, path, body, spki);
        self.call(method, path, &headers, Bytes::from_static(body))
            .await
    }

    /// Sends a request and returns the response head with its streaming
    /// body.
    pub(crate) async fn send(
        &mut self,
        method: &str,
        path: &str,
        headers: &[(&str, String)],
        body: Bytes,
    ) -> hyper::Response<hyper::body::Incoming> {
        let mut req = hyper::Request::builder()
            .method(method)
            .uri(path)
            .header("host", "vopenshell");
        for (k, v) in headers {
            req = req.header(*k, v);
        }
        self.sender
            .send_request(req.body(Full::new(body)).unwrap())
            .await
            .unwrap()
    }
}

/// A client connection's exporter value for the connection proof (design
/// D.5.1), as the real client computes it: TLS 1.3 only.
pub(crate) fn client_exporter(c: &rustls::ClientConnection) -> Option<[u8; 32]> {
    if c.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3) {
        return None;
    }
    c.export_keying_material(
        [0u8; 32],
        vopenshell_protocol::call::CONN_BIND_EXPORTER_LABEL,
        None,
    )
    .ok()
}

/// The `x-vos-conn-sig` header of `key` for a connection with `exporter`.
pub(crate) fn conn_proof(
    key: &ed25519_dalek::SigningKey,
    spki: &Digest32,
    exporter: &[u8; 32],
) -> (&'static str, String) {
    use ed25519_dalek::Signer as _;
    let msg = vopenshell_protocol::call::conn_bind_signing_message(spki, exporter);
    (
        vopenshell_protocol::endpoint_api::HDR_CONN_SIG,
        vopenshell_protocol::bytes::b64_encode(&key.sign(&msg).to_bytes()),
    )
}

/// The headers of a call signed with signature v2 by `key`, with
/// `Content-Length` (a signed call must carry it).
pub(crate) fn signed_headers(
    key: &ed25519_dalek::SigningKey,
    explicit_key: bool,
    method: &str,
    path: &str,
    body: &[u8],
    spki: &Digest32,
) -> Vec<(&'static str, String)> {
    let mut headers = crate::endpoint::auth::tests::sign_call(
        key,
        CallKind::Request,
        method,
        path,
        body,
        crate::now_unix(),
        spki,
    );
    headers.push(("content-length", body.len().to_string()));
    if explicit_key {
        headers.push((HDR_KEY, format_key_header(&public(key))));
    }
    headers
}

// --------------------------------------------------------------- endpoint

/// A running endpoint against `mock`, proxying to a fake service route.
pub(crate) struct EndpointFixture {
    pub(crate) tmp: TempDir,
    pub(crate) mock: MockAttestd,
    pub(crate) state: Arc<crate::endpoint::EndpointState>,
    pub(crate) addr: SocketAddr,
    pub(crate) seen: crate::endpoint::proxy::tests::Seen,
    pub(crate) stats: Arc<crate::endpoint::proxy::tests::FakeStats>,
}

async fn endpoint_fixture(access: AccessMode) -> EndpointFixture {
    endpoint_fixture_with(access, crate::endpoint::EndpointLimits::default()).await
}

/// [`endpoint_fixture`] with other limits.
pub(crate) async fn endpoint_fixture_with(
    access: AccessMode,
    limits: crate::endpoint::EndpointLimits,
) -> EndpointFixture {
    let tmp = TempDir::new("ep");
    let mock = MockAttestd::start(tmp.path(), &owner_key(), access);
    std::fs::write(tmp.path().join("endpoint.token"), ENDPOINT_TOKEN).unwrap();
    let seen: crate::endpoint::proxy::tests::Seen = Arc::new(Mutex::new(Vec::new()));
    let stats = Arc::new(crate::endpoint::proxy::tests::FakeStats::default());
    let service = crate::endpoint::proxy::tests::fake_agent(seen.clone(), stats.clone()).await;
    let mut config = crate::endpoint::tests::config(&tmp, &mock, service);
    config.limits = limits;
    let (state, listener) = crate::endpoint::start(config).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(crate::endpoint::serve(state.clone(), listener));
    assert_eq!(mock.phase(), Phase::EndpointKey);
    EndpointFixture {
        tmp,
        mock,
        state,
        addr,
        seen,
        stats,
    }
}

/// What a fake controller session does after the `Deploy` line.
enum FakeOutcome {
    /// Asks for the upload, records the whole deployment in the mock
    /// ledger and reports success.
    Deploy(Box<DeployRequest>),
    /// Asks for the upload, reads until EOF and refuses before ADMIT.
    RefuseAfterUpload,
}

/// What a fake controller session saw.
struct FakeSeen {
    request: ControllerRequest,
    upload: Vec<u8>,
}

/// Plays one controller session on the next connection to `listener`.
async fn fake_session(
    listener: &UnixListener,
    state: &Arc<Mutex<MockState>>,
    upload_len: usize,
    outcome: FakeOutcome,
) -> FakeSeen {
    let (s, _) = listener.accept().await.unwrap();
    let (r, mut w) = s.into_split();
    let mut r = BufReader::new(r);
    let request: ControllerRequest = read_msg(&mut r).await.unwrap();
    write_msg(&mut w, &ControllerMessage::SendImage {})
        .await
        .unwrap();
    let mut upload = Vec::new();
    let response = match outcome {
        FakeOutcome::Deploy(req) => {
            upload = vec![0u8; upload_len];
            r.read_exact(&mut upload).await.unwrap();
            push_deployment(state, &req);
            DeployResponse {
                ok: true,
                phase: Phase::Closed,
                ledger_len: state.lock().unwrap().events.len() as u64,
                error: None,
            }
        }
        FakeOutcome::RefuseAfterUpload => {
            r.read_to_end(&mut upload).await.unwrap();
            let st = state.lock().unwrap();
            DeployResponse {
                ok: false,
                phase: st.tracker.phase(),
                ledger_len: st.events.len() as u64,
                error: Some("the image stream ended early".into()),
            }
        }
    };
    let _ = write_msg(&mut w, &ControllerMessage::Done { response }).await;
    FakeSeen { request, upload }
}

fn gh_secrets() -> DeploySecrets {
    let mut creds = std::collections::BTreeMap::new();
    creds.insert("GITHUB_TOKEN".to_string(), "ghp_secret_value".to_string());
    let mut secrets = DeploySecrets::default();
    secrets.provider_credentials.insert("gh".into(), creds);
    secrets
}

fn deploy_headers(
    signed: &SignedDeployRequest,
    secrets: &DeploySecrets,
) -> Vec<(&'static str, String)> {
    vec![
        (HDR_DEPLOY, signed.to_header().unwrap()),
        (HDR_SECRETS, secrets.to_header().unwrap()),
    ]
}

#[tokio::test]
async fn endpoint_private_deploy_routing_and_signatures() {
    let fx = endpoint_fixture(AccessMode::Restricted).await;
    let mut c = TestClient::connect(fx.addr).await;
    assert_eq!(c.peer_spki_sha256, fx.state.identity.spki_sha256);
    let spki = fx.state.identity.spki_sha256;

    // Status and evidence.
    let st = c.status().await;
    assert_eq!(st.phase, Phase::EndpointKey);
    assert_eq!(st.access, Some(AccessMode::Restricted));
    assert!(!st.deploy_open);
    assert_eq!(st.serving_sandbox, None);
    let nonce = Base64Bytes(vec![0x5a; 32]);
    let (code, body) = c
        .call(
            "POST",
            "/v1/evidence",
            &[],
            Bytes::from(json!({"nonce_b64": nonce}).to_string()),
        )
        .await;
    assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
    let bundle: EvidenceBundle = serde_json::from_slice(&body).unwrap();
    assert_eq!(bundle.endpoint_spki_sha256, c.peer_spki_sha256);
    assert_eq!(bundle.nonce_b64, nonce);
    assert_eq!(bundle.live.units.dockerd, UNIT);
    assert_eq!(bundle.ledger.last().unwrap().kind, EventKind::EndpointKey);
    let (code, _) = c
        .call(
            "POST",
            "/v1/evidence",
            &[],
            Bytes::from(r#"{"nonce_b64":"AAAA"}"#),
        )
        .await;
    assert_eq!(code, 400);
    let (code, _) = c.call("GET", "/v1/evidence", &[], Bytes::new()).await;
    assert_eq!(code, 405);
    let (code, _) = c.call("GET", "/nope", &[], Bytes::new()).await;
    assert_eq!(code, 404);

    // Deploy before GATEWAY_READY is refused.
    let req = sample_request(AccessMode::Restricted);
    let signed = sign(req.clone(), &owner_key());
    let secrets = gh_secrets();
    let tar = Bytes::from_static(b"0123456789abcdef");
    let (code, _) = c
        .call(
            "POST",
            "/v1/deploy",
            &deploy_headers(&signed, &secrets),
            tar.clone(),
        )
        .await;
    assert_eq!(code, 409);
    fx.mock.gateway_ready();

    // A request signed by another key does not claim deploy.
    let forged = sign(req.clone(), &other_key());
    let (code, body) = c
        .call(
            "POST",
            "/v1/deploy",
            &deploy_headers(&forged, &secrets),
            tar.clone(),
        )
        .await;
    assert_eq!(code, 403, "{}", String::from_utf8_lossy(&body));
    assert!(c.status().await.deploy_open);
    // A request for another boot is refused before the upload.
    let other_boot = sign(
        DeployRequest {
            boot_id: vopenshell_protocol::BootId([1; 16]),
            ..req.clone()
        },
        &owner_key(),
    );
    let (code, body) = c
        .call(
            "POST",
            "/v1/deploy",
            &deploy_headers(&other_boot, &secrets),
            tar.clone(),
        )
        .await;
    assert_eq!(code, 403, "{}", String::from_utf8_lossy(&body));
    // Wrong Content-Length; missing secrets.
    let (code, _) = c
        .call(
            "POST",
            "/v1/deploy",
            &deploy_headers(&signed, &secrets),
            Bytes::from_static(b"short"),
        )
        .await;
    assert_eq!(code, 400);
    let (code, _) = c
        .call(
            "POST",
            "/v1/deploy",
            &[(HDR_DEPLOY, signed.to_header().unwrap())],
            tar.clone(),
        )
        .await;
    assert_eq!(code, 400);

    // The deployment through a fake controller.
    let ctl = UnixListener::bind(fx.tmp.path().join("controller.sock")).unwrap();
    let state = fx.mock.state.clone();
    let session = tokio::spawn(async move {
        let seen = fake_session(&ctl, &state, 16, FakeOutcome::Deploy(Box::new(req))).await;
        (ctl, seen)
    });
    let (code, body) = c
        .call(
            "POST",
            "/v1/deploy",
            &deploy_headers(&signed, &secrets),
            tar.clone(),
        )
        .await;
    assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
    let resp: DeployResponse = serde_json::from_slice(&body).unwrap();
    assert!(resp.ok);
    assert_eq!((resp.phase, resp.ledger_len), (Phase::Closed, 8));
    let (ctl, seen) = session.await.unwrap();
    let ControllerRequest::Deploy {
        signed: got_signed,
        secrets: got_secrets,
        endpoint_spki_sha256,
    } = seen.request;
    assert_eq!(*got_signed, signed);
    assert_eq!(got_secrets, secrets);
    assert_eq!(endpoint_spki_sha256, spki);
    assert_eq!(&seen.upload[..], &tar[..]);
    // One deployment per boot: deploy is closed, the sandbox serves.
    let st = c.status().await;
    assert!(!st.deploy_open, "{st:?}");
    assert_eq!(st.phase, Phase::Closed);
    assert_eq!(st.serving_sandbox.as_deref(), Some("demo"));
    let (code, body) = c
        .call(
            "POST",
            "/v1/deploy",
            &deploy_headers(&signed, &secrets),
            tar.clone(),
        )
        .await;
    assert_eq!(code, 409, "{}", String::from_utf8_lossy(&body));
    assert!(String::from_utf8_lossy(&body).contains("closed for this boot"));
    assert!(
        tokio::time::timeout(Duration::from_millis(50), ctl.accept())
            .await
            .is_err(),
        "the controller was contacted"
    );

    // Agent calls: unsigned, badly signed, signed, replayed.
    let (code, _) = c
        .call(
            "POST",
            "/agent/demo/run?x=1",
            &[],
            Bytes::from_static(b"hi"),
        )
        .await;
    assert_eq!(code, 401);
    let bad = signed_headers(
        &owner_key(),
        false,
        "POST",
        "/agent/demo/run?x=2",
        b"hi",
        &spki,
    );
    let (code, _) = c
        .call(
            "POST",
            "/agent/demo/run?x=1",
            &bad,
            Bytes::from_static(b"hi"),
        )
        .await;
    assert_eq!(code, 401);
    let mut signed_hdrs = signed_headers(
        &owner_key(),
        false,
        "POST",
        "/agent/demo/run?x=1",
        b"hi",
        &spki,
    );
    signed_hdrs.push((HDR_CALLER, "forged".to_string()));
    let (code, body) = c
        .call(
            "POST",
            "/agent/demo/run?x=1",
            &signed_hdrs,
            Bytes::from_static(b"hi"),
        )
        .await;
    assert_eq!(code, 201, "{}", String::from_utf8_lossy(&body));
    assert_eq!(&body[..], b"echo:hi");
    let (code, body) = c
        .call(
            "POST",
            "/agent/demo/run?x=1",
            &signed_hdrs,
            Bytes::from_static(b"hi"),
        )
        .await;
    assert_eq!(code, 401, "{}", String::from_utf8_lossy(&body));
    assert!(String::from_utf8_lossy(&body).contains("already used"));
    // A signature that is not 64 bytes, a timestamp and signature without
    // the other signature headers, or a key the deployment does not list, is
    // refused before the body is read.
    let now = crate::now_unix();
    let mut short = signed_hdrs.clone();
    short[1].1 = "AAAA".to_string();
    let (code, _) = c
        .call(
            "POST",
            "/agent/demo/run?x=1",
            &short,
            Bytes::from_static(b"hi"),
        )
        .await;
    assert_eq!(code, 401);
    let (code, body) = c
        .call(
            "POST",
            "/agent/demo/run?x=3",
            &[
                (HDR_TS, now.to_string()),
                (HDR_SIG, Base64Bytes(vec![7; 64]).to_b64()),
            ],
            Bytes::from_static(b"hi"),
        )
        .await;
    assert_eq!(code, 401);
    assert!(
        String::from_utf8_lossy(&body).contains("a valid call signature is required"),
        "{}",
        String::from_utf8_lossy(&body)
    );
    let (code, _) = c
        .signed_call(&caller_key(), true, "GET", "/agent/demo/", b"", &spki)
        .await;
    assert_eq!(code, 401);
    // The owner may name its own key.
    let (code, _) = c
        .signed_call(&owner_key(), true, "GET", "/agent/demo", b"", &spki)
        .await;
    assert_eq!(code, 201);
    // Other sandbox names and the legacy form are 404 before any check.
    for path in [
        "/agent",
        "/agent/",
        "/agent/run",
        "/agent/two/x",
        "/agent/Demo/x",
    ] {
        let (code, _) = c.call("GET", path, &[], Bytes::new()).await;
        assert_eq!(code, 404, "{path}");
    }
    let seen = fx.seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].1, "/run?x=1");
    assert_eq!(
        seen[0].2.get("host").unwrap(),
        "default--demo.openshell.localhost"
    );
    assert!(seen[0].2.get(HDR_SIG).is_none());
    // The owner's verified key replaced the forged caller header.
    assert_eq!(seen[0].2.get_all(HDR_CALLER).iter().count(), 1);
    assert_eq!(
        seen[0].2.get(HDR_CALLER).unwrap().to_str().unwrap(),
        format_key_header(&public(&owner_key()))
    );
    // The endpoint asserts the verified body hash.
    assert_eq!(
        seen[0]
            .2
            .get("x-vos-body-sha256")
            .unwrap()
            .to_str()
            .unwrap(),
        sha256(b"hi").to_hex()
    );
    assert_eq!(seen[1].1, "/");
}

#[tokio::test]
async fn endpoint_restricted_callers() {
    let fx = endpoint_fixture(AccessMode::Restricted).await;
    let spki = fx.state.identity.spki_sha256;
    fx.mock.gateway_ready();
    let mut c = TestClient::connect(fx.addr).await;
    // The owner key is not listed: only the caller may call.
    let mut req = sample_request(AccessMode::Restricted);
    req.callers = vec![Base64Bytes(public(&caller_key()).to_vec())];
    // Before CLOSED nothing serves and the callers are not effective.
    let (code, _) = c
        .signed_call(&caller_key(), true, "GET", "/agent/demo/", b"", &spki)
        .await;
    assert_eq!(code, 404);
    // Callers become effective once the deployment is closed.
    fx.mock.deploy(&req);
    // A listed caller, with its key selected.
    let (code, body) = c
        .signed_call(&caller_key(), true, "POST", "/agent/demo/run", b"x", &spki)
        .await;
    assert_eq!(code, 201, "{}", String::from_utf8_lossy(&body));
    // The owner, not listed, is refused before the body, with or without
    // naming its key.
    for explicit in [false, true] {
        let (code, _) = c
            .signed_call(&owner_key(), explicit, "GET", "/agent/demo/", b"", &spki)
            .await;
        assert_eq!(code, 401, "owner, x-vos-key {explicit}");
    }
    // An unknown key is refused before the body.
    let (code, _) = c
        .signed_call(&other_key(), true, "GET", "/agent/demo/", b"", &spki)
        .await;
    assert_eq!(code, 401);
    // A caller's key with another key's signature.
    let mut impostor = signed_headers(&other_key(), false, "GET", "/agent/demo/", b"", &spki);
    impostor.push((HDR_KEY, format_key_header(&public(&caller_key()))));
    let (code, _) = c.call("GET", "/agent/demo/", &impostor, Bytes::new()).await;
    assert_eq!(code, 401);
    let seen = fx.seen.lock().unwrap();
    assert_eq!(
        seen.len(),
        1,
        "only the listed caller's call reached the agent"
    );
    assert_eq!(
        seen[0].2.get(HDR_CALLER).unwrap().to_str().unwrap(),
        format_key_header(&public(&caller_key()))
    );
    assert!(seen[0].2.get(HDR_KEY).is_none());
}

/// A restricted deployment that lists the owner key with a caller: both
/// call, and the agent sees which key called.
#[tokio::test]
async fn endpoint_restricted_owner_listed() {
    let fx = endpoint_fixture(AccessMode::Restricted).await;
    let spki = fx.state.identity.spki_sha256;
    fx.mock.gateway_ready();
    let mut c = TestClient::connect(fx.addr).await;
    let mut req = sample_request(AccessMode::Restricted);
    req.callers = vec![
        Base64Bytes(public(&owner_key()).to_vec()),
        Base64Bytes(public(&caller_key()).to_vec()),
    ];
    fx.mock.deploy(&req);
    let (code, _) = c
        .signed_call(&caller_key(), true, "GET", "/agent/demo/", b"", &spki)
        .await;
    assert_eq!(code, 201);
    // Without a connection proof nothing binds the connection (design
    // D.5.1): the other key signs on the same connection.
    let (code, _) = c
        .signed_call(&owner_key(), false, "GET", "/agent/demo/", b"", &spki)
        .await;
    assert_eq!(code, 201);
    let seen = fx.seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert_eq!(
        seen[1].2.get(HDR_CALLER).unwrap().to_str().unwrap(),
        format_key_header(&public(&owner_key()))
    );
}

/// `/agent` serves only once the deployment is closed: while it is in
/// progress (ADMIT, IMAGE or READBACK recorded, not CLOSED) the admitted
/// sandbox is not reachable in any access mode, neither by the owner nor
/// by a listed caller nor, in public mode, by anyone; CLOSED opens it.
#[tokio::test]
async fn endpoint_serves_agent_calls_only_once_closed() {
    for access in [AccessMode::Restricted, AccessMode::Public] {
        let fx = endpoint_fixture(access).await;
        let spki = fx.state.identity.spki_sha256;
        fx.mock.gateway_ready();
        let mut req = sample_request(access);
        if access == AccessMode::Restricted {
            req.callers = vec![
                Base64Bytes(public(&owner_key()).to_vec()),
                Base64Bytes(public(&caller_key()).to_vec()),
            ];
        }
        let bodies = deployment_bodies(&fx.mock.tracker(), &req);
        assert_eq!(
            bodies.iter().map(|b| b.kind()).collect::<Vec<_>>(),
            [
                EventKind::Admit,
                EventKind::Image,
                EventKind::Readback,
                EventKind::Closed
            ]
        );
        let mut c = TestClient::connect(fx.addr).await;
        for (step, body) in bodies.iter().enumerate() {
            fx.mock.push_body(body);
            let kind = body.kind();
            let closed = kind == EventKind::Closed;
            let st = c.status().await;
            assert_eq!(st.phase, fx.mock.phase(), "{access} {kind}");
            assert_eq!(
                st.serving_sandbox.as_deref(),
                closed.then_some("demo"),
                "{access} {kind}"
            );
            // A fresh path per step, so that no signature is a replay.
            let path = format!("/agent/demo/?step={step}");
            let mut calls = vec![signed_headers(&owner_key(), true, "GET", &path, b"", &spki)];
            match access {
                AccessMode::Restricted => calls.push(signed_headers(
                    &caller_key(),
                    true,
                    "GET",
                    &path,
                    b"",
                    &spki,
                )),
                AccessMode::Public => calls.push(Vec::new()),
            }
            // Each key on its own connection.
            for headers in calls {
                let mut c = TestClient::connect(fx.addr).await;
                let (code, body) = c.call("GET", &path, &headers, Bytes::new()).await;
                let body = String::from_utf8_lossy(&body);
                if closed {
                    assert_eq!(code, 201, "{access} {kind}: {body}");
                } else {
                    assert_eq!(code, 404, "{access} {kind}: {body}");
                    assert!(body.contains("no such sandbox"), "{access} {kind}: {body}");
                }
            }
        }
        // Only the calls after CLOSED reached the workload.
        let seen = fx.seen.lock().unwrap();
        assert_eq!(seen.len(), 2, "{access}");
        assert!(seen.iter().all(|s| s.1 == "/?step=3"), "{access}");
    }
}

/// Public mode: an interrupted upload ends the controller stream early,
/// the controller refuses the deploy before ADMIT and deploy reopens; once
/// the deployment is closed, agent calls need no signature and get no
/// caller header.
#[tokio::test]
async fn endpoint_public_refusal_reopens_and_open_calls() {
    use tokio::io::AsyncWriteExt as _;
    let fx = endpoint_fixture(AccessMode::Public).await;
    fx.mock.gateway_ready();
    let ctl = UnixListener::bind(fx.tmp.path().join("controller.sock")).unwrap();
    let state = fx.mock.state.clone();
    let session = tokio::spawn(async move {
        let seen = fake_session(&ctl, &state, 16, FakeOutcome::RefuseAfterUpload).await;
        (ctl, seen)
    });

    // Raw TLS client: headers say 16 bytes, send 5, then hang up.
    let req = sample_request(AccessMode::Public);
    let signed = sign(req.clone(), &owner_key());
    let secrets = gh_secrets();
    let tcp = tokio::net::TcpStream::connect(fx.addr).await.unwrap();
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(tls_client_config()))
        .connect(ServerName::try_from("vopenshell".to_string()).unwrap(), tcp)
        .await
        .unwrap();
    let head = format!(
        "POST /v1/deploy HTTP/1.1\r\nhost: vopenshell\r\n{HDR_DEPLOY}: {}\r\n{HDR_SECRETS}: {}\r\ncontent-length: 16\r\n\r\n01234",
        signed.to_header().unwrap(),
        secrets.to_header().unwrap()
    );
    tls.write_all(head.as_bytes()).await.unwrap();
    tls.flush().await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    drop(tls);
    let (_ctl, seen) = tokio::time::timeout(Duration::from_secs(10), session)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        seen.upload.len(),
        5,
        "the controller must see EOF after the partial upload"
    );
    // Nothing was recorded and deploy reopened.
    let mut c = TestClient::connect(fx.addr).await;
    let mut st = c.status().await;
    for _ in 0..50 {
        if st.deploy_open {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        st = c.status().await;
    }
    assert!(st.deploy_open, "{st:?}");
    assert_eq!(st.phase, Phase::GatewayReady);
    assert_eq!(fx.mock.kinds().len(), 4);

    // Once the deployment is closed, calls are open and carry no caller
    // header.
    fx.mock.deploy(&req);
    let (code, body) = c
        .call(
            "GET",
            "/agent/demo",
            &[(HDR_CALLER, "forged".to_string()), (HDR_SIG, "x".into())],
            Bytes::new(),
        )
        .await;
    assert_eq!(code, 201, "{}", String::from_utf8_lossy(&body));
    {
        let seen = fx.seen.lock().unwrap();
        assert_eq!(seen[0].1, "/");
        assert!(seen[0].2.get(HDR_CALLER).is_none());
        assert!(seen[0].2.get(HDR_SIG).is_none());
    }
    let (code, _) = c.call("GET", "/agent/other", &[], Bytes::new()).await;
    assert_eq!(code, 404);
    let (code, _) = c.call("POST", "/v1/deploy", &[], Bytes::new()).await;
    assert_eq!(code, 409);
}

// ------------------------------------------------------------- controller

const SUP: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const SBX: &str = "3333333333333333333333333333333333333333333333333333333333333333";
const IMG: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const SECRET: &str = "ghp_do_not_leak_0123456789";
/// A policy that passes the Landlock path rules without the working
/// directory (`include_workdir: false`).
const NO_WORKDIR_POLICY: &str = "version: 1\nfilesystem_policy:\n  include_workdir: false\n  read_write: [/sandbox]\nlandlock:\n  compatibility: hard_requirement\n";

/// The workload and supervisor container IDs the fake `openshell` creates.
fn fake_container_ids(sandbox: &str) -> (String, String) {
    crate::testing::container_ids(sandbox)
}

struct ControllerFixture {
    tmp: TempDir,
    mock: MockAttestd,
    args: crate::controller::ControllerArgs,
    os_log: PathBuf,
    state: PathBuf,
}

impl ControllerFixture {
    fn docker_log(&self) -> String {
        std::fs::read_to_string(self.state.join("docker.log")).unwrap_or_default()
    }

    fn file(&self, name: &str) -> String {
        std::fs::read_to_string(self.state.join(name)).unwrap_or_default()
    }

    /// The workspace root the fake `openshell` gives the supervisor of the
    /// sandbox it creates from now on (`--workdir`; `/sandbox` before).
    fn set_workdir(&self, root: &str) {
        std::fs::write(self.state.join("workdir"), root).unwrap();
    }

    /// The `RepoDigests` the fake `docker image inspect` reports for image
    /// `sha256:<id>` from now on (`null` before).
    fn set_repo_digests(&self, id: &str, digests: &[String]) {
        std::fs::write(
            self.state.join(format!("repo-digests/sha256:{id}")),
            serde_json::to_vec(digests).unwrap(),
        )
        .unwrap();
    }
}

/// A controller fixture: a stateful fake `docker` (images, tags,
/// containers with labels), a fake `openshell` whose `sandbox create`
/// creates the workload and supervisor containers, a fake `systemctl`, a
/// health server, and a mock attestd that reads `live` through the fake
/// `docker`. `load_ids` are the image IDs successive `docker load`s report;
/// `docker image inspect` reports each image's `RepoDigests` from
/// [`ControllerFixture::set_repo_digests`].
async fn controller_fixture(access: AccessMode, load_ids: &[&str]) -> ControllerFixture {
    let tmp = TempDir::new("ctl");
    let d = tmp.path().to_path_buf();
    let s = d.join("fake");
    for sub in ["containers", "tags", "created", "repo-digests"] {
        std::fs::create_dir_all(s.join(sub)).unwrap();
    }
    std::fs::write(s.join("loads"), "0").unwrap();
    std::fs::write(
        s.join("load-ids"),
        load_ids
            .iter()
            .map(|i| format!("sha256:{i}\n"))
            .collect::<String>(),
    )
    .unwrap();
    std::fs::write(d.join("controller.token"), CONTROLLER_TOKEN).unwrap();
    std::fs::create_dir_all(d.join("profiles")).unwrap();
    // The profile of the `github` provider type the requests use (the
    // controller refuses types without an imported profile before ADMIT).
    std::fs::write(
        d.join("profiles/github.yaml"),
        crate::controller::profiles::tests::GITHUB_PROFILE,
    )
    .unwrap();
    let os_log = d.join("openshell.log");
    let global = json!({"scope": "global", "settings_revision": 2, "settings": {
        "agent_policy_proposals_enabled": "false", "proposal_approval_mode": "manual"}});
    let openshell = write_script(
        &d,
        "openshell",
        &format!(
            r#"S="{s}"
GW="$2"
shift 6
INSECURE=0
if [ "$1" = "--gateway-insecure" ]; then INSECURE=1; shift; fi
echo "$GW $INSECURE $*" >> "{log}"
cjson() {{
  H=''
  if [ "$3" = sandbox ] && [ -f "$S/healthcheck" ]; then H='"Healthcheck":{{"Test":["CMD","/bin/true"]}},'; fi
  printf '{{"Id":"%s","Name":"/openshell-%s-%s","Image":"%s","Args":%s,"RestartCount":0,"State":{{"Running":true,"Pid":4242,"StartedAt":"2026-10-06T00:00:00.000000001Z"}},"Config":{{%s"Labels":{{"openshell.ai/managed-by":"openshell","openshell.ai/sandbox-name":"%s","openshell.ai/isolation-role":"%s"}}}},"HostConfig":{{"NetworkMode":"%s","CapDrop":["ALL"],"CapAdd":null,"Privileged":false,"ReadonlyRootfs":false,"SecurityOpt":["no-new-privileges"]%s}},"Mounts":[{{"Type":"volume","Name":"openshell-channel-'"$1"'","Destination":"/.openshell/channel","RW":true}}]}}' "$1" "$3" "$4" "$2" "$6" "$H" "$4" "$3" "$5" "$7" > "$S/containers/$1.json"
  printf 'openshell.ai/managed-by=openshell\nopenshell.ai/sandbox-name=%s\nopenshell.ai/isolation-role=%s\n' "$4" "$3" > "$S/containers/$1.labels"
}}
case "$1 $2" in
  "sandbox list")
    case "$GW" in
      vos-probe-nocert) echo "Error: code: 'The request does not have valid authentication credentials', message: \"missing authorization header\"" >&2; exit 1 ;;
      vos-probe-servercert) test -s "$XDG_CONFIG_HOME/openshell/gateways/vos-probe-servercert/mtls/tls.key" || exit 5; echo "Error: transport error" >&2; exit 1 ;;
      vopenshell) test -s "$XDG_CONFIG_HOME/openshell/gateways/vopenshell/mtls/tls.key" || exit 3; ls "$S/created"; exit 0 ;;
    esac
    exit 9 ;;
  "settings set") exit 0 ;;
  "settings get")
    if [ "$3" = "--global" ]; then
      echo '{global}'
    else
      printf '{{"sandbox":"%s","config_revision":2,"settings":{{"agent_policy_proposals_enabled":{{"value":"false","scope":"global"}}}}}}\n' "$3"
    fi ;;
  "provider profile") test -d "$6" || exit 6 ;;
  "provider create") test "$GITHUB_TOKEN" = "{secret}" || test "$GH_TOKEN" = "{secret}" || {{ echo "bad credential" >&2; exit 4; }} ;;
  "sandbox create")
    touch "$S/created/$4"
    : > "$S/services-$4"
    prev=""
    limits=""
    for a in "$@"; do
      if [ "$prev" = "--expose" ]; then echo "- $a" >> "$S/services-$4"; fi
      # As upstream's Docker driver: `<n>m` millicores to NanoCpus, plain
      # bytes to Memory, and the gateway-wide PIDs limit.
      if [ "$prev" = "--cpu" ]; then
        n=$(( ${{a%m}} * 1000000 ))
        if [ -f "$S/nano-cpus-override" ]; then n=$(cat "$S/nano-cpus-override"); fi
        limits="$limits,\"NanoCpus\":$n"
      fi
      if [ "$prev" = "--memory" ]; then limits="$limits,\"Memory\":$a"; fi
      prev="$a"
    done
    if [ -n "$limits" ]; then
      limits="$limits,\"PidsLimit\":2048"
      # The kernel's view, as runc writes it for Docker: cpu.max in the
      # NanoCpus ratio (period 100000), memory.max the limit, pids.max.
      cq=max; cm=max
      p2=""
      for a in "$@"; do
        if [ "$p2" = "--cpu" ]; then cq=$(( ${{a%m}} * 100 )); fi
        if [ "$p2" = "--memory" ]; then cm=$a; fi
        p2="$a"
      done
      if [ -f "$S/cgroup-memory-override" ]; then cm=$(cat "$S/cgroup-memory-override"); fi
      mkdir -p "$S/fakeproc/4242" "$S/fakecg/system.slice/docker-w.scope"
      echo "0::/system.slice/docker-w.scope" > "$S/fakeproc/4242/cgroup"
      echo "$cq 100000" > "$S/fakecg/system.slice/docker-w.scope/cpu.max"
      echo "$cm" > "$S/fakecg/system.slice/docker-w.scope/memory.max"
      echo 2048 > "$S/fakecg/system.slice/docker-w.scope/pids.max"
    fi
    wd=/sandbox
    if [ -f "$S/workdir" ]; then wd=$(cat "$S/workdir"); fi
    w=$(printf 'w-%s' "$4" | sha256sum | cut -c1-64)
    s=$(printf 's-%s' "$4" | sha256sum | cut -c1-64)
    cjson "$w" "$6" sandbox "$4" none '[]' "$limits"
    cjson "$s" "sha256:{sup}" supervisor "$4" host "[\"--backend-descriptor-file\",\"/run/backend.json\",\"--workdir\",\"$wd\",\"--health-socket-path=/run/health.sock\"]" ""
    echo '{{}}' ;;
  "service expose")
    test -f "$S/created/$3" || {{ echo "sandbox $3 not found" >&2; exit 10; }}
    grep -v "^$5 " "$S/services-$3" > "$S/services-$3.new"
    echo "$5 $4" >> "$S/services-$3.new"
    mv "$S/services-$3.new" "$S/services-$3"
    echo "Exposed service $5" ;;
  "service list")
    test "$4 $5" = "-o json" || exit 11
    k=$(( $(cat "$S/service-lists" 2>/dev/null || echo 0) + 1 )); echo $k > "$S/service-lists"
    f="$S/services-$3"
    if [ -f "$S/repoint-after" ] && [ "$k" -gt "$(cat "$S/repoint-after")" ]; then f="$S/repointed-$3"; fi
    printf '{{"services":['
    sep=''
    while read -r n p; do
      if [ "$n" = "-" ]; then n=""; fi
      printf '%s{{"workspace":"default","sandbox":"%s","service":"%s","target_port":%s,"authorization_mode":"strip","url":""}}' "$sep" "$3" "$n" "$p"
      sep=','
    done < "$f"
    printf '],"next_page_token":""}}\n' ;;
  "sandbox get")
    printf '{{"id":"sb-%s","name":"%s","phase":"Ready","configuration_admission":{{"state":"accepted","error":"","policy_version":1,"policy_hash":"abc","config_revision":2,"provider_env_revision":3}},"policy":{{"version":1,"network_policies":{{}}}}}}\n' "$3" "$3" ;;
  "policy get") echo '{{"version":1,"hash":"abc","status":"effective","policy_source":"sandbox","config_revision":2}}' ;;
  *) echo "unexpected $*" >&2; exit 8 ;;
esac"#,
            s = s.display(),
            log = os_log.display(),
            secret = SECRET,
            sup = SUP,
        ),
    );
    let docker = write_script(
        &d,
        "docker",
        &format!(
            r#"S="{s}"
echo "$*" >> "$S/docker.log"
case "$1" in
  load)
    test -n "$(cat)" || exit 2
    n=$(( $(cat "$S/loads") + 1 )); echo $n > "$S/loads"
    echo "Loaded image ID: $(sed -n "${{n}}p" "$S/load-ids")" ;;
  image)
    if [ "$3" = "--format" ]; then ref="$6"; else ref="$4"; fi
    case "$ref" in
      openshell/supervisor:vos1) id=sha256:{sup} ;;
      openshell/sandbox:vos1) id=sha256:{sbx} ;;
      sha256:*) id="$ref" ;;
      *) if [ -f "$S/tags/$ref" ]; then id=$(cat "$S/tags/$ref"); else echo "Error: No such image: $ref" >&2; exit 1; fi ;;
    esac
    if [ "$3" = "--format" ]; then echo "$id"; else
      rd=null
      if [ -f "$S/repo-digests/$id" ]; then rd=$(cat "$S/repo-digests/$id"); fi
      echo "[{{\"Id\":\"$id\",\"RepoDigests\":$rd,\"Config\":{{\"Labels\":null,\"Volumes\":null}}}}]"
    fi ;;
  tag) echo "$2" > "$S/tags/$3" ;;
  ps)
    shift 4
    filters=""
    while [ $# -gt 0 ]; do filters="$filters ${{2#label=}}"; shift 2; done
    for f in "$S"/containers/*.labels; do
      [ -e "$f" ] || continue
      ok=1
      for kv in $filters; do grep -qxF "$kv" "$f" || ok=0; done
      if [ $ok = 1 ]; then basename "$f" .labels; fi
    done ;;
  container)
    shift 2
    printf '['
    sep=''
    for id in "$@"; do printf '%s' "$sep"; cat "$S/containers/$id.json"; sep=','; done
    printf ']\n' ;;
  *) exit 7 ;;
esac"#,
            s = s.display(),
            sup = SUP,
            sbx = SBX,
        ),
    );
    let systemctl = write_script(
        &d,
        "systemctl",
        &format!(
            r#"echo "$*" >> "{s}/systemctl.log"
case "$1" in
  start) exit 0 ;;
  *) exit 1 ;;
esac"#,
            s = s.display()
        ),
    );
    let gateway_bin = write_script(
        &d,
        "openshell-gateway",
        "echo 'openshell-gateway 0.1.3-test'",
    );
    // attestd reads `live` with the same fake docker.
    let mock = MockAttestd::start_with_live(
        &d,
        &owner_key(),
        access,
        MockLive::Docker {
            docker: crate::docker::DockerCli::new(&docker),
            scope: LiveScope::All,
            supervisor_image_id: Some(SUPERVISOR_IMAGE_ID.into()),
        },
    );
    mock.push(
        EventKind::EndpointKey,
        json!({"spki_sha256": Digest32([5; 32]).to_hex()}),
    );
    // Health endpoint.
    let health = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let health_addr = health.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = health.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(
                    |_req: hyper::Request<hyper::body::Incoming>| async {
                        Ok::<_, std::convert::Infallible>(hyper::Response::new(Full::new(
                            Bytes::from_static(b"ok"),
                        )))
                    },
                );
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    let args = crate::controller::ControllerArgs {
        attestd_socket: mock.socket.clone(),
        token_file: d.join("controller.token"),
        socket: d.join("controller.sock"),
        endpoint_user: own_uid(),
        pki_dir: d.join("pki"),
        cli_home: d.join("cli"),
        work_dir: d.join("work"),
        upload_dir: d.join("upload"),
        gateway_toml: d.join("gateway.toml"),
        gateway_ready_file: d.join("gateway.ready"),
        gateway_launch: crate::controller::gateway::GatewayLaunch::Await,
        gateway_unit: "openshell-gateway.service".into(),
        gateway_bin,
        gateway_state_dir: d.join("gw-state"),
        gateway_addr: "127.0.0.1:17670".parse().unwrap(),
        gateway_health_addr: health_addr,
        openshell_bin: openshell,
        docker_bin: docker,
        docker_socket: "/var/run/docker.sock".into(),
        systemctl_bin: systemctl,
        supervisor_image: "openshell/supervisor:vos1".into(),
        sandbox_image: "openshell/sandbox:vos1".into(),
        sandbox_label: "vopenshell".into(),
        provider_profiles_dir: d.join("profiles"),
        endpoint_key_timeout_secs: 5,
        gateway_ready_timeout_secs: 5,
        sandbox_ready_timeout_secs: 5,
    };
    ControllerFixture {
        tmp,
        mock,
        args,
        os_log,
        state: s,
    }
}

/// What the endpoint side sends when the controller asks for the image.
enum EndpointImage {
    /// The upload's bytes.
    Upload(Vec<u8>),
}

/// Plays the endpoint side of one IPC session on a duplex pipe; returns
/// the controller's response and whether it asked for the image.
async fn drive_endpoint_side(
    io: tokio::io::DuplexStream,
    request: ControllerRequest,
    image: EndpointImage,
) -> (DeployResponse, bool) {
    use tokio::io::AsyncWriteExt as _;
    let (r, mut w) = tokio::io::split(io);
    let mut r = BufReader::new(r);
    write_msg(&mut w, &request).await.unwrap();
    let mut asked = false;
    loop {
        match read_msg::<_, ControllerMessage>(&mut r).await.unwrap() {
            ControllerMessage::SendImage {} => {
                asked = true;
                match &image {
                    EndpointImage::Upload(bytes) => w.write_all(bytes).await.unwrap(),
                }
                w.flush().await.unwrap();
            }
            ControllerMessage::Done { response } => return (response, asked),
        }
    }
}

/// Boots the controller of `fx` (to GATEWAY_READY), with the fake gateway
/// TLS layer for the close step's probes.
async fn boot_controller(fx: &ControllerFixture) -> DeployContext {
    let config = fx.args.clone().into_config().unwrap();
    let attestd = crate::attestd_client::AttestdClient::with_token_file(
        &fx.args.attestd_socket,
        &fx.args.token_file,
    )
    .unwrap();
    let (mut ctx, listener) = crate::controller::boot(&config, attestd, &mut BootStep::Ledger)
        .await
        .unwrap();
    drop(listener);
    assert_eq!(fx.mock.phase(), Phase::GatewayReady);
    // The gateway's TLS layer, with the PKI the controller generated.
    ctx.gateway = crate::controller::close::tests::fake_gateway_tls(&ctx.pki).await;
    ctx.settle_interval = Duration::from_millis(20);
    // The fake Docker writes the workload's cgroup files here.
    ctx.cgroup_fs = crate::controller::readback::CgroupFs {
        proc_root: fx.state.join("fakeproc"),
        cgroup_root: fx.state.join("fakecg"),
    };
    // Docker's storage has room, whatever the test host's disk has.
    ctx
}

/// Runs one session of `ctx` against `request`, sending `image` when the
/// controller asks for it.
async fn run_deploy(
    ctx: &mut DeployContext,
    request: ControllerRequest,
    image: EndpointImage,
) -> (anyhow::Result<SessionEnd>, DeployResponse, bool) {
    let (a, b) = tokio::io::duplex(1 << 16);
    let endpoint = tokio::spawn(drive_endpoint_side(b, request, image));
    let (r, w) = tokio::io::split(a);
    let mut ch = Channel::new(r, w);
    let result = crate::controller::session::run_session(ctx, &mut ch).await;
    let (resp, asked) = endpoint.await.unwrap();
    (result, resp, asked)
}

fn controller_request(signed: SignedDeployRequest, secrets: DeploySecrets) -> ControllerRequest {
    ControllerRequest::Deploy {
        signed: Box::new(signed),
        secrets,
        endpoint_spki_sha256: Digest32([5; 32]),
    }
}

/// A request for sandbox `demo` uploading `tar`, with provider `gh`, and
/// its secrets ([`SECRET`]).
fn deploy_request(access: AccessMode, tar: &[u8]) -> (DeployRequest, DeploySecrets) {
    let mut req = sample_request(access);
    req.image = ImageSource::Upload {
        tar_sha256: sha256(tar),
        tar_size: tar.len() as u64,
    };
    let mut creds = std::collections::BTreeMap::new();
    creds.insert("GITHUB_TOKEN".to_string(), SECRET.to_string());
    let mut secrets = DeploySecrets::default();
    secrets.provider_credentials.insert("gh".into(), creds);
    (req, secrets)
}

/// The tar most controller tests upload.
fn demo_tar() -> Vec<u8> {
    b"fake docker save tar contents".to_vec()
}

/// The signed request of [`deploy_request`] in restricted mode for `tar`,
/// changed by `edit`, without providers (so without secrets).
fn request_with(tar: &[u8], edit: impl FnOnce(&mut DeployRequest)) -> ControllerRequest {
    let (mut req, _) = deploy_request(AccessMode::Restricted, tar);
    req.providers.clear();
    edit(&mut req);
    controller_request(sign(req, &owner_key()), DeploySecrets::default())
}

/// [`request_with`] for a request whose sandbox policy is `policy`.
fn request_with_policy(tar: &[u8], policy: &str) -> ControllerRequest {
    request_with(tar, |r| r.sandbox.policy_yaml = policy.to_string())
}

fn assert_no_secret_anywhere(fx: &ControllerFixture) {
    let log = std::fs::read_to_string(&fx.os_log).unwrap();
    assert!(!log.contains(SECRET));
    let ledger = serde_json::to_string(&fx.mock.state.lock().unwrap().events).unwrap();
    assert!(!ledger.contains(SECRET));
    assert!(!ledger.contains("BEGIN"));
}

fn files_under(dir: &Path) -> Vec<String> {
    fn walk(base: &Path, dir: &Path, out: &mut Vec<String>) {
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    walk(base, &p, out);
                } else {
                    out.push(p.strip_prefix(base).unwrap().display().to_string());
                }
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, dir, &mut out);
    out.sort();
    out
}

fn kinds_after_boot(fx: &ControllerFixture) -> Vec<EventKind> {
    fx.mock.kinds()[4..].to_vec()
}

/// Asserts that the CLI home holds nothing and returns its inode. The
/// controller shreds the home's contents and keeps the directory, on which
/// the endpoint's unit has an `InaccessiblePaths=` mask.
fn cli_home_empty(fx: &ControllerFixture) -> u64 {
    use std::os::unix::fs::MetadataExt as _;
    let home = &fx.args.cli_home;
    let meta = std::fs::symlink_metadata(home).unwrap();
    assert!(meta.is_dir());
    assert!(
        std::fs::read_dir(home).unwrap().next().is_none(),
        "the CLI home is not empty"
    );
    meta.ino()
}

/// Asserts that nothing of a refused deploy was recorded, loaded or
/// created: the ledger is at GATEWAY_READY, deploy is open, and the
/// provisioning identity is only in memory.
fn assert_nothing_recorded(fx: &ControllerFixture) {
    assert_eq!(fx.mock.kinds().len(), 4);
    assert_eq!(fx.mock.phase(), Phase::GatewayReady);
    assert!(fx.mock.tracker().deploy_open());
    assert!(!fx.docker_log().contains("load"), "{}", fx.docker_log());
    let log = std::fs::read_to_string(&fx.os_log).unwrap();
    assert!(
        !log.contains("sandbox create") && !log.contains("provider create"),
        "{log}"
    );
    cli_home_empty(fx);
}

/// Runs a session with `request` and `image` and asserts it is refused
/// before ADMIT with an error containing every one of `why`, with nothing
/// recorded ([`assert_nothing_recorded`]); returns the error.
async fn assert_refused(
    fx: &ControllerFixture,
    ctx: &mut DeployContext,
    request: ControllerRequest,
    image: EndpointImage,
    why: &[&str],
) -> String {
    let (result, resp, _) = run_deploy(ctx, request, image).await;
    assert!(
        matches!(result.unwrap(), SessionEnd::Refused(_)),
        "{why:?}: {resp:?}"
    );
    assert!(!resp.ok);
    assert_eq!(resp.phase, Phase::GatewayReady);
    let error = resp.error.unwrap();
    for w in why {
        assert!(error.contains(w), "{w}: {error}");
    }
    assert_nothing_recorded(fx);
    error
}

/// Runs a session with `request` and `image` and asserts the deployment
/// closes.
async fn assert_closes(
    ctx: &mut DeployContext,
    request: ControllerRequest,
    image: EndpointImage,
) -> DeployResponse {
    let (result, resp, asked) = run_deploy(ctx, request, image).await;
    let end = result.unwrap_or_else(|e| panic!("{e:#} {resp:?}"));
    assert!(matches!(end, SessionEnd::Closed(_)), "{resp:?}");
    assert!(resp.ok && asked, "{resp:?}");
    assert_eq!(resp.phase, Phase::Closed);
    resp
}

#[tokio::test]
async fn controller_deploys_and_closes() {
    let fx = controller_fixture(AccessMode::Restricted, &[IMG]).await;
    let mut ctx = boot_controller(&fx).await;
    // After boot the provisioning identity exists only in memory.
    let home_ino = cli_home_empty(&fx);
    assert!(!fx.args.pki_dir.join("client/tls.key").exists());
    assert!(ctx.pki.client.is_some());
    let gr = fx.mock.event_body(EventKind::GatewayReady).unwrap();
    assert_eq!(gr["ca_key_destroyed"], json!(true));
    let not_after = gr["provision_cert_not_after"].as_u64().unwrap();
    assert!(not_after.abs_diff(crate::now_unix() + 24 * 3600) < 120);
    assert_eq!(
        gr["provision_cert_sha256"],
        json!(ctx.pki.provision_cert_sha256.to_hex())
    );
    let toml = std::fs::read(&fx.args.gateway_toml).unwrap();
    assert_eq!(gr["gateway_toml_sha256"], json!(sha256(&toml).to_hex()));
    assert_eq!(gr["gateway_version"], json!("openshell-gateway 0.1.3-test"));

    let tar = demo_tar();
    let (req, secrets) = deploy_request(AccessMode::Restricted, &tar);
    let (result, resp, asked) = run_deploy(
        &mut ctx,
        controller_request(sign(req, &owner_key()), secrets),
        EndpointImage::Upload(tar),
    )
    .await;
    let end = result.unwrap();
    assert!(matches!(end, SessionEnd::Closed(_)), "{end:?}");
    assert!(resp.ok && asked, "{resp:?}");
    assert_eq!(end.response(), &resp);
    assert_eq!((resp.phase, resp.ledger_len), (Phase::Closed, 8));
    assert_eq!(
        kinds_after_boot(&fx),
        vec![
            EventKind::Admit,
            EventKind::Image,
            EventKind::Readback,
            EventKind::Closed
        ]
    );
    let image = fx.mock.event_body(EventKind::Image).unwrap();
    assert_eq!(
        image,
        json!({"image_id": format!("sha256:{IMG}"), "repo_digests": []})
    );
    let rb = fx.mock.event_body(EventKind::Readback).unwrap();
    let sb = &rb["sandbox"];
    assert_eq!(sb["workload"]["image_id"], json!(format!("sha256:{IMG}")));
    assert_eq!(sb["supervisor_image_id"], json!(SUPERVISOR_IMAGE_ID));
    let (wid, sid) = fake_container_ids("demo");
    assert_eq!(sb["workload_container_id"], json!(wid));
    assert_eq!(sb["supervisor_container_id"], json!(sid));
    assert_eq!(sb["settings"]["sandbox"], json!("demo"));
    assert_eq!(rb["live"]["containers"].as_array().unwrap().len(), 2);
    assert_eq!(
        rb["settings_global"]["settings"][readback::PROPOSALS_KEY],
        json!("false")
    );
    let closed = fx.mock.event_body(EventKind::Closed).unwrap();
    assert_eq!(
        closed["destroyed"],
        json!([
            "provision-cli-home",
            "provision-client-key",
            "provision-client-key-file"
        ])
    );
    assert_eq!(closed["admin_rpc_without_cert_refused"], json!(true));
    assert_eq!(closed["server_cert_as_client_refused"], json!(true));
    assert_eq!(closed["sandbox"]["sandbox"], json!("demo"));
    let t = fx.mock.tracker();
    assert_eq!(
        closed["settings_global_sha256"],
        json!(
            t.readback()
                .unwrap()
                .settings_global_sha256()
                .unwrap()
                .to_hex()
        )
    );
    assert!(t.is_serving("demo"));

    // Credentials are gone; only the gateway's own files remain. The CLI
    // home is the same directory throughout.
    assert!(ctx.pki.client.is_none());
    assert_eq!(cli_home_empty(&fx), home_ino);
    assert!(!fx.args.work_dir.join("probes").exists());
    assert!(!fx.args.work_dir.join("policy.yaml").exists());
    assert!(files_under(&fx.args.upload_dir).is_empty());
    assert_eq!(
        files_under(&fx.args.pki_dir),
        vec![
            "ca.crt",
            "jwt/kid",
            "jwt/public.pem",
            "jwt/signing.pem",
            "server/tls.crt",
            "server/tls.key"
        ]
    );
    // The image is tagged in the controller's repository.
    assert_eq!(
        fx.file("tags/vos-agent:111111111111").trim(),
        format!("sha256:{IMG}")
    );

    // The CLI saw every step, and the probes ran with the right identities.
    let log = std::fs::read_to_string(&fx.os_log).unwrap();
    assert!(log.contains("vopenshell 0 settings set --global --key agent_policy_proposals_enabled --value false --yes"));
    assert!(log.contains(
        "vopenshell 0 provider create --name gh --type github --credential GITHUB_TOKEN"
    ));
    // The sandbox is created from the immutable image ID, with the
    // request's provider attached.
    assert!(log.contains(&format!(
        "vopenshell 0 sandbox create --name demo --from sha256:{IMG}"
    )));
    assert!(log.contains("--provider gh"));
    assert!(log.contains("vos-probe-servercert 0 sandbox list --names"));
    assert!(log.contains("vos-probe-nocert 1 sandbox list --names"));
    assert_no_secret_anywhere(&fx);
    drop(fx.tmp);
}

/// IMAGE records the repo digests Docker reports for the loaded image.
#[tokio::test]
async fn controller_records_repo_digests() {
    let fx = controller_fixture(AccessMode::Restricted, &[IMG]).await;
    let mut ctx = boot_controller(&fx).await;
    fx.set_repo_digests(IMG, &[format!("acme/demo@sha256:{IMG}")]);
    let tar = demo_tar();
    let (req, secrets) = deploy_request(AccessMode::Restricted, &tar);
    assert_closes(
        &mut ctx,
        controller_request(sign(req, &owner_key()), secrets),
        EndpointImage::Upload(tar),
    )
    .await;
    let image = fx.mock.event_body(EventKind::Image).unwrap();
    assert_eq!(
        image["repo_digests"],
        json!([format!("acme/demo@sha256:{IMG}")])
    );
    assert_no_secret_anywhere(&fx);
}

/// An image Docker reports more repo digests for than IMAGE can hold (a tar
/// tagging it into five repositories, one with a long name) still closes:
/// IMAGE records the first four that fit.
#[tokio::test]
async fn controller_records_at_most_four_repo_digests() {
    let fx = controller_fixture(AccessMode::Restricted, &[IMG]).await;
    let mut ctx = boot_controller(&fx).await;
    let mut reported: Vec<String> = ["e", "d", "c", "b", "a"]
        .iter()
        .map(|r| format!("acme/{r}@sha256:{IMG}"))
        .collect();
    reported.push(format!("acme/{}@sha256:{IMG}", "x".repeat(100)));
    fx.set_repo_digests(IMG, &reported);
    let tar = demo_tar();
    let (req, secrets) = deploy_request(AccessMode::Restricted, &tar);
    assert_closes(
        &mut ctx,
        controller_request(sign(req, &owner_key()), secrets),
        EndpointImage::Upload(tar),
    )
    .await;
    let image = fx.mock.event_body(EventKind::Image).unwrap();
    let want: Vec<String> = ["a", "b", "c", "d"]
        .iter()
        .map(|r| format!("acme/{r}@sha256:{IMG}"))
        .collect();
    assert_eq!(image["repo_digests"], json!(want));
    assert_no_secret_anywhere(&fx);
}

#[tokio::test]
async fn controller_refuses_tampered_upload_before_admit() {
    let fx = controller_fixture(AccessMode::Restricted, &[IMG]).await;
    let mut ctx = boot_controller(&fx).await;
    let tar = demo_tar();
    let (req, secrets) = deploy_request(AccessMode::Restricted, &tar);
    let signed = sign(req, &owner_key());
    let mut other = tar.clone();
    other[0] ^= 1;
    assert_refused(
        &fx,
        &mut ctx,
        controller_request(signed.clone(), secrets.clone()),
        EndpointImage::Upload(other),
        &["does not match the request's tar_sha256"],
    )
    .await;
    // The controller keeps serving: the same request with the right tar
    // closes.
    assert_closes(
        &mut ctx,
        controller_request(signed, secrets),
        EndpointImage::Upload(tar),
    )
    .await;
    assert_no_secret_anywhere(&fx);
}

/// attestd answers `{"ok":false}` to ADMIT and the ledger is unchanged:
/// the deploy is refused before ADMIT (no FAULT) and deploy stays open.
#[tokio::test]
async fn controller_refuses_deploy_when_attestd_rejects_admit() {
    use crate::testing::MockAppendFault;
    let fx = controller_fixture(AccessMode::Restricted, &[IMG]).await;
    let mut ctx = boot_controller(&fx).await;
    let tar = demo_tar();
    let (req, secrets) = deploy_request(AccessMode::Restricted, &tar);
    let signed = sign(req, &owner_key());
    fx.mock.state.lock().unwrap().append_fault = Some((EventKind::Admit, MockAppendFault::Reject));
    let (result, resp, _) = run_deploy(
        &mut ctx,
        controller_request(signed.clone(), secrets.clone()),
        EndpointImage::Upload(tar.clone()),
    )
    .await;
    assert!(
        matches!(result.unwrap(), SessionEnd::Refused(_)),
        "{resp:?}"
    );
    assert!(!resp.ok);
    assert_eq!(resp.phase, Phase::GatewayReady);
    let error = resp.error.unwrap();
    assert!(error.contains("ADMIT was not recorded"), "{error}");
    assert!(error.contains("mock refuses ADMIT"), "{error}");
    assert_nothing_recorded(&fx);
    // The same request closes.
    assert_closes(
        &mut ctx,
        controller_request(signed, secrets),
        EndpointImage::Upload(tar),
    )
    .await;
    assert_no_secret_anywhere(&fx);
}

/// An ADMIT append whose reply never arrives leaves its outcome unknown:
/// attestd finishes an append after its client has gone, so ADMIT can land
/// after a `status` that still shows the old length (the mock records it
/// right after answering the next `status`), or before the reply is lost.
/// Either way the deployment FAULTs instead of being refused with the
/// ledger left in a deployment that never closes.
#[tokio::test]
async fn controller_faults_when_the_admit_reply_is_lost() {
    use crate::testing::MockAppendFault;
    for fault in [
        MockAppendFault::RecordAfterStatus,
        MockAppendFault::RecordWithoutReply,
    ] {
        let fx = controller_fixture(AccessMode::Restricted, &[IMG]).await;
        let mut ctx = boot_controller(&fx).await;
        ctx.attestd = ctx
            .attestd
            .clone()
            .with_short_timeout(Duration::from_millis(500));
        let tar = demo_tar();
        let (req, secrets) = deploy_request(AccessMode::Restricted, &tar);
        fx.mock.state.lock().unwrap().append_fault = Some((EventKind::Admit, fault));
        let (result, resp, _) = run_deploy(
            &mut ctx,
            controller_request(sign(req, &owner_key()), secrets),
            EndpointImage::Upload(tar),
        )
        .await;
        let e = result.unwrap_err();
        assert!(!resp.ok, "{fault:?}");
        assert_eq!(resp.phase, Phase::Faulted, "{fault:?}: {e:#}");
        let error = resp.error.unwrap();
        assert!(error.contains("ADMIT may have been recorded"), "{error}");
        let kinds = fx.mock.kinds();
        assert_eq!(
            kinds.last(),
            Some(&EventKind::Fault),
            "{fault:?}: {kinds:?}"
        );
        assert_eq!(fx.mock.phase(), Phase::Faulted, "{fault:?}");
        let reason = fx.mock.event_body(EventKind::Fault).unwrap();
        assert_eq!(reason["reason"], json!("deploy failed at step admit"));
        if fault == MockAppendFault::RecordWithoutReply {
            assert_eq!(kinds[4..], [EventKind::Admit, EventKind::Fault]);
        }
        assert!(!fx.docker_log().contains("load"), "{fault:?}");
    }
}

#[tokio::test]
async fn controller_refuses_wrong_signature_and_bad_policy_before_admit() {
    let fx = controller_fixture(AccessMode::Restricted, &[IMG]).await;
    let mut ctx = boot_controller(&fx).await;
    let tar = demo_tar();
    let (req, secrets) = deploy_request(AccessMode::Restricted, &tar);
    let (result, resp, asked) = run_deploy(
        &mut ctx,
        controller_request(sign(req.clone(), &other_key()), secrets.clone()),
        EndpointImage::Upload(tar.clone()),
    )
    .await;
    assert!(matches!(result.unwrap(), SessionEnd::Refused(_)));
    assert!(resp.error.unwrap().contains("signature"));
    // Refused before the image was asked for.
    assert!(!asked);
    // A policy the verifier would refuse.
    let mut bad = req;
    bad.sandbox.policy_yaml = "version: 1\nnetwork_policies:\n  local:\n    endpoints:\n      - host: host.docker.internal\n        port: 80\n    binaries:\n      - path: /usr/bin/curl\n".into();
    assert_refused(
        &fx,
        &mut ctx,
        controller_request(sign(bad, &owner_key()), secrets),
        EndpointImage::Upload(tar),
        &["policy of sandbox demo"],
    )
    .await;
    // A restarted controller refuses to run.
    let config = fx.args.clone().into_config().unwrap();
    let attestd = crate::attestd_client::AttestdClient::with_token_file(
        &fx.args.attestd_socket,
        &fx.args.token_file,
    )
    .unwrap();
    let mut step = BootStep::GatewayReady;
    assert!(
        crate::controller::boot(&config, attestd, &mut step)
            .await
            .is_err()
    );
    assert_eq!(step, BootStep::Ledger);
}

/// The controller's socket serves sessions one after another: a refusal
/// before ADMIT keeps it listening, and the closed deployment ends it (the
/// socket is removed; the boot's one deployment is over).
#[tokio::test]
async fn controller_serves_until_the_deployment_closes() {
    let fx = controller_fixture(AccessMode::Restricted, &[IMG]).await;
    let mut ctx = boot_controller(&fx).await;
    let socket = fx.args.socket.clone();
    let listener =
        crate::controller::session::bind_socket(&socket, nix::unistd::geteuid().as_raw()).unwrap();
    let uid = nix::unistd::geteuid().as_raw();
    let serve_socket = socket.clone();
    let server = tokio::spawn(async move {
        let resp = crate::controller::session::serve(listener, &serve_socket, uid, &mut ctx).await;
        (resp, ctx)
    });
    let tar = demo_tar();
    let (req, secrets) = deploy_request(AccessMode::Restricted, &tar);
    let session = |request: ControllerRequest, image: EndpointImage| {
        let socket = socket.clone();
        async move {
            let stream = tokio::net::UnixStream::connect(&socket).await.unwrap();
            let (a, b) = tokio::io::duplex(1 << 16);
            let endpoint = tokio::spawn(drive_endpoint_side(b, request, image));
            let (mut sr, mut sw) = stream.into_split();
            let (mut ar, mut aw) = tokio::io::split(a);
            let pump = async {
                let up = tokio::io::copy(&mut ar, &mut sw);
                let down = tokio::io::copy(&mut sr, &mut aw);
                let _ = tokio::join!(up, down);
            };
            tokio::select! {
                biased;
                r = endpoint => r.unwrap().0,
                () = pump => panic!("the session ended without Done"),
            }
        }
    };
    let refused = session(
        controller_request(sign(req.clone(), &other_key()), secrets.clone()),
        EndpointImage::Upload(tar.clone()),
    )
    .await;
    assert!(
        !refused.ok && refused.phase == Phase::GatewayReady,
        "{refused:?}"
    );
    assert!(socket.exists());
    let closed = session(
        controller_request(sign(req, &owner_key()), secrets),
        EndpointImage::Upload(tar),
    )
    .await;
    assert!(closed.ok, "{closed:?}");
    let (resp, _ctx) = tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resp.unwrap().phase, Phase::Closed);
    assert!(!socket.exists());
}

/// Provider prerequisites are checked against the imported profiles before
/// ADMIT (and before the image is asked for): a provider with a missing,
/// undeclared or blank credential, or of a type without a profile, is
/// refused with nothing recorded (`provider create` would fail after ADMIT
/// and FAULT the boot). The request with its credential closes.
#[tokio::test]
async fn controller_refuses_provider_prerequisites_before_admit() {
    let fx = controller_fixture(AccessMode::Restricted, &[IMG]).await;
    let mut ctx = boot_controller(&fx).await;
    let tar = demo_tar();
    let signed = |provider_type: &str| {
        let (mut req, _) = deploy_request(AccessMode::Restricted, &tar);
        req.providers[0].provider_type = provider_type.into();
        sign(req, &owner_key())
    };
    let creds = |pairs: &[(&str, &str)]| {
        let mut s = DeploySecrets::default();
        if !pairs.is_empty() {
            s.provider_credentials.insert(
                "gh".into(),
                pairs
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
            );
        }
        s
    };
    for (provider_type, secrets, why) in [
        // Canonical empty secrets: the profile requires GITHUB_TOKEN.
        (
            "github",
            creds(&[]),
            "requires the credentials GITHUB_TOKEN",
        ),
        ("github", creds(&[("GH_TOKEN", "  ")]), "blank"),
        ("github", creds(&[("OTHER_TOKEN", SECRET)]), "not declared"),
        (
            "gitlab",
            creds(&[("GITHUB_TOKEN", SECRET)]),
            "no provider profile",
        ),
    ] {
        let (result, resp, asked) = run_deploy(
            &mut ctx,
            controller_request(signed(provider_type), secrets),
            EndpointImage::Upload(tar.clone()),
        )
        .await;
        assert!(matches!(result.unwrap(), SessionEnd::Refused(_)), "{why}");
        assert!(!resp.ok && !asked);
        assert_eq!(resp.phase, Phase::GatewayReady);
        let error = resp.error.unwrap();
        assert!(error.contains(why), "{why}: {error}");
        assert!(!error.contains(SECRET));
        assert_nothing_recorded(&fx);
    }
    // The controller keeps serving: the request with its credential
    // closes.
    assert_closes(
        &mut ctx,
        controller_request(signed("github"), creds(&[("GITHUB_TOKEN", SECRET)])),
        EndpointImage::Upload(tar),
    )
    .await;
    assert_no_secret_anywhere(&fx);
}

/// The sandbox policy may attach no network middleware, neither upstream's
/// built-in `openshell/regex` nor another: vOpenShell runs none. Such a
/// policy is refused before ADMIT with nothing recorded.
#[tokio::test]
async fn controller_refuses_network_middlewares_before_admit() {
    let fx = controller_fixture(AccessMode::Restricted, &[IMG]).await;
    let mut ctx = boot_controller(&fx).await;
    let tar = demo_tar();
    for middleware in ["openshell/regex", "acme/guard"] {
        let policy = test_policy(&format!(
            "network_middlewares:\n  guard:\n    middleware: {middleware}\n    endpoints:\n      include: [api.example.com]\nnetwork_policies:\n  api:\n    endpoints:\n      - host: api.example.com\n        port: 443\n"
        ));
        assert_refused(
            &fx,
            &mut ctx,
            request_with_policy(&tar, &policy),
            EndpointImage::Upload(tar.clone()),
            &[
                "policy of sandbox demo",
                "vOpenShell runs no network middleware",
            ],
        )
        .await;
    }
    assert_closes(
        &mut ctx,
        request_with_policy(&tar, TEST_POLICY),
        EndpointImage::Upload(tar),
    )
    .await;
}

/// The gateway's check of the composed policy is made before ADMIT: a
/// sandbox with the `github` provider whose policy allows one of the
/// provider's credentialed hosts without L7 inspection (L4 only, or
/// `tls: skip`) is refused with nothing recorded (`sandbox create` would
/// refuse it after ADMIT, a FAULT). A `tls: skip` endpoint with request
/// checks is refused as authored, also with nothing recorded. An explicit
/// opt-in closes.
#[tokio::test]
async fn controller_refuses_uninspected_credentials_before_admit() {
    let fx = controller_fixture(AccessMode::Restricted, &[IMG]).await;
    let mut ctx = boot_controller(&fx).await;
    let tar = demo_tar();
    let request = |endpoint: &str| {
        let (mut req, secrets) = deploy_request(AccessMode::Restricted, &tar);
        req.sandbox.policy_yaml = test_policy(&format!(
            "network_policies:\n  github_api:\n    endpoints:\n      - host: api.github.com\n        port: 443\n{endpoint}    binaries:\n      - path: /usr/bin/curl\n"
        ));
        controller_request(sign(req, &owner_key()), secrets)
    };
    for (endpoint, want) in [
        (
            "",
            "credentialed endpoint 'api.github.com:443' in rule 'github_api' uses L4-only",
        ),
        (
            "        protocol: tcp\n        tls: skip\n",
            "network_policies.github_api.endpoints[0] sets tls: skip on the host \"api.github.com\": the appliance relays traffic to a host name only through TLS that validates the server (receiver binding)",
        ),
        (
            "        protocol: rest\n        access: read-only\n        tls: skip\n",
            "network_policies.github_api.endpoints[0] sets tls: skip together with protocol \"rest\", access",
        ),
    ] {
        assert_refused(
            &fx,
            &mut ctx,
            request(endpoint),
            EndpointImage::Upload(tar.clone()),
            &[want],
        )
        .await;
    }
    // An explicit opt-in is accepted, as upstream accepts it.
    assert_closes(
        &mut ctx,
        request("        allow_uninspected_credentials: true\n"),
        EndpointImage::Upload(tar.clone()),
    )
    .await;
    assert_no_secret_anywhere(&fx);
}

/// A request has at most one provider (`MAX_PROVIDERS`), so no two
/// providers can export the same environment key. A request with a second
/// `github` provider is refused before ADMIT with nothing recorded and no
/// provider or sandbox created.
#[tokio::test]
async fn controller_refuses_a_second_provider_before_admit() {
    let fx = controller_fixture(AccessMode::Restricted, &[IMG]).await;
    let mut ctx = boot_controller(&fx).await;
    let tar = demo_tar();
    let (mut req, mut secrets) = deploy_request(AccessMode::Restricted, &tar);
    req.providers.push(vopenshell_protocol::ProviderRef {
        name: "gh2".into(),
        provider_type: "github".into(),
    });
    secrets.provider_credentials.insert(
        "gh2".into(),
        std::collections::BTreeMap::from([("GH_TOKEN".to_string(), SECRET.to_string())]),
    );
    let error = assert_refused(
        &fx,
        &mut ctx,
        controller_request(sign(req, &owner_key()), secrets),
        EndpointImage::Upload(tar.clone()),
        &["2 providers, limit is 1"],
    )
    .await;
    assert!(!error.contains(SECRET));
    assert_no_secret_anywhere(&fx);
}

/// A sandbox whose environment or command the request format allows but
/// upstream's `sandbox create` refuses (a reserved `OPENSHELL_` key, a
/// value with a newline, more than 256 KiB of arguments) is refused before
/// ADMIT with nothing recorded.
#[tokio::test]
async fn controller_refuses_sandbox_specs_upstream_refuses_before_admit() {
    let fx = controller_fixture(AccessMode::Restricted, &[IMG]).await;
    let mut ctx = boot_controller(&fx).await;
    let tar = demo_tar();
    let request = |edit: &dyn Fn(&mut vopenshell_protocol::SandboxSpec)| {
        request_with(&tar, |r| edit(&mut r.sandbox))
    };
    for (request, why) in [
        (
            request(&|s| {
                s.env =
                    std::collections::BTreeMap::from([("OPENSHELL_ENDPOINT".into(), "x".into())]);
            }),
            "sandbox demo: environment variable OPENSHELL_ENDPOINT uses the prefix OPENSHELL_",
        ),
        (
            request(&|s| {
                s.env = std::collections::BTreeMap::from([("MOTD".into(), "a\nb".into())]);
            }),
            "sandbox demo: the value of environment variable MOTD contains a newline",
        ),
        (
            request(&|s| s.command = vec!["a".repeat(8192); 40]),
            "sandbox demo: the command has 327680 bytes of arguments",
        ),
    ] {
        assert_refused(
            &fx,
            &mut ctx,
            request,
            EndpointImage::Upload(tar.clone()),
            &[why],
        )
        .await;
    }
}

/// The gateway's checks of the composed policy are made before ADMIT: a
/// sandbox with the `github` provider and a REST rule for
/// `api.github.com:443` that audits, where the `github` profile's rule for
/// the same host and port enforces, is accepted by upstream as authored
/// but refused with the profile's rule composed in (endpoint ambiguity, at
/// `sandbox create` and again by the supervisor; after ADMIT a FAULT). It
/// is refused with nothing recorded and nothing created, and the same
/// request with the profile's enforcement then closes.
#[tokio::test]
async fn controller_refuses_composed_provider_ambiguity_before_admit() {
    let fx = controller_fixture(AccessMode::Restricted, &[IMG]).await;
    let mut ctx = boot_controller(&fx).await;
    let tar = demo_tar();
    let policy = |enforcement: &str| {
        test_policy(&format!(
            "network_policies:\n  github_api:\n    endpoints:\n      - host: api.github.com\n        port: 443\n        protocol: rest\n        access: read-only\n        enforcement: {enforcement}\n    binaries:\n      - path: /usr/bin/curl\n"
        ))
    };
    let request = |enforcement: &str| {
        let (mut req, secrets) = deploy_request(AccessMode::Restricted, &tar);
        req.sandbox.policy_yaml = policy(enforcement);
        controller_request(sign(req, &owner_key()), secrets)
    };
    // The policy as authored passes every check that does not need the
    // providers.
    vopenshell_policy_check::admitted_policy(&policy("audit")).unwrap();
    assert_refused(
        &fx,
        &mut ctx,
        request("audit"),
        EndpointImage::Upload(tar.clone()),
        &[
            "sandbox demo",
            "network policies '_provider_gh' endpoint[0] and 'github_api' endpoint[0] overlap on port(s) 443 with conflicting metadata: enforcement=1 vs 2",
        ],
    )
    .await;
    // The controller keeps serving: the profile's enforcement closes.
    assert_closes(
        &mut ctx,
        request("enforce"),
        EndpointImage::Upload(tar.clone()),
    )
    .await;
}

#[tokio::test]
async fn controller_faults_after_admit_with_a_fixed_reason() {
    let fx = controller_fixture(AccessMode::Restricted, &[IMG]).await;
    let mut ctx = boot_controller(&fx).await;
    // The provider credential is wrong: `provider create` fails after ADMIT.
    let tar = demo_tar();
    let (req, mut secrets) = deploy_request(AccessMode::Restricted, &tar);
    secrets
        .provider_credentials
        .get_mut("gh")
        .unwrap()
        .insert("GITHUB_TOKEN".into(), "ghp_wrong_value_123".into());
    let (result, resp, _) = run_deploy(
        &mut ctx,
        controller_request(sign(req, &owner_key()), secrets),
        EndpointImage::Upload(tar),
    )
    .await;
    assert!(result.is_err());
    assert!(!resp.ok);
    assert_eq!(resp.phase, Phase::Faulted);
    assert_eq!(fx.mock.phase(), Phase::Faulted);
    // The public FAULT names only the step; the owner's detail has no secret.
    assert_eq!(
        fx.mock.event_body(EventKind::Fault).unwrap()["reason"],
        json!("deploy failed at step providers")
    );
    assert!(!resp.error.unwrap().contains("ghp_wrong_value_123"));
    assert_eq!(
        kinds_after_boot(&fx),
        vec![EventKind::Admit, EventKind::Image, EventKind::Fault]
    );
    let ledger = serde_json::to_string(&fx.mock.state.lock().unwrap().events).unwrap();
    assert!(!ledger.contains("ghp_wrong_value_123"));
    // The CLI home materialized at ADMIT is shredded on the way out.
    cli_home_empty(&fx);
}

/// The sandbox's routes: `sandbox create --expose` for the default route,
/// then `service expose` for each named route, before the sandbox is Ready;
/// READBACK records the routes as `service list` reports them (sorted by
/// name, upstream's `strip` mode) and, when the policy includes the working
/// directory, the supervisor's workspace root; CLOSED's re-read hashes the
/// same routes.
#[tokio::test]
async fn controller_creates_named_routes_and_reads_them_back() {
    let fx = controller_fixture(AccessMode::Restricted, &[IMG]).await;
    let mut ctx = boot_controller(&fx).await;
    let tar = demo_tar();
    let (mut req, secrets) = deploy_request(AccessMode::Restricted, &tar);
    let route = |name: &str, port: u16, websocket: bool| ServiceSpec {
        name: name.into(),
        port,
        websocket,
        max_request_bytes: 4096,
        max_sessions: u32::from(websocket),
    };
    req.sandbox.services = vec![
        ServiceSpec::default_route(8080),
        route("api", 9000, false),
        route("term", 7681, true),
    ];
    req.sandbox.interactive = true;
    assert_closes(
        &mut ctx,
        controller_request(sign(req, &owner_key()), secrets),
        EndpointImage::Upload(tar),
    )
    .await;
    let log = std::fs::read_to_string(&fx.os_log).unwrap();
    let at = |what: &str| {
        log.find(what)
            .unwrap_or_else(|| panic!("{what} not in {log}"))
    };
    assert!(log.contains(&format!(
        "vopenshell 0 sandbox create --name demo --from sha256:{IMG} --policy "
    )));
    assert!(log.contains("policy.yaml --expose 8080 --detach"), "{log}");
    // The named routes are exposed before the sandbox is waited for.
    let first_get = at("vopenshell 0 sandbox get demo");
    assert!(at("vopenshell 0 service expose demo 9000 api") < first_get);
    assert!(at("vopenshell 0 service expose demo 7681 term") < first_get);
    assert!(log.contains("vopenshell 0 service list demo -o json"));
    let rb = fx.mock.event_body(EventKind::Readback).unwrap();
    let sb = &rb["sandbox"];
    assert_eq!(
        sb["services"],
        json!([
            {"name": "", "target_port": 8080, "authorization_mode": "strip"},
            {"name": "api", "target_port": 9000, "authorization_mode": "strip"},
            {"name": "term", "target_port": 7681, "authorization_mode": "strip"},
        ])
    );
    assert_eq!(sb["workspace_root"], json!("/sandbox"));
    let t = fx.mock.tracker();
    assert_eq!(
        t.closed().unwrap().sandbox,
        t.readback_state().unwrap().clone()
    );
}

/// A sandbox without a default route gets no `--expose`, and one whose
/// policy sets `include_workdir: false` reads back no workspace root.
#[tokio::test]
async fn controller_creates_a_sandbox_without_a_default_route() {
    let fx = controller_fixture(AccessMode::Restricted, &[IMG]).await;
    let mut ctx = boot_controller(&fx).await;
    let tar = demo_tar();
    let request = request_with(&tar, |r| {
        r.sandbox.services = vec![ServiceSpec {
            name: "ui".into(),
            port: 3000,
            websocket: true,
            max_request_bytes: 4096,
            max_sessions: 1,
        }];
        r.sandbox.policy_yaml = NO_WORKDIR_POLICY.into();
    });
    assert_closes(&mut ctx, request, EndpointImage::Upload(tar)).await;
    let log = std::fs::read_to_string(&fx.os_log).unwrap();
    let create = log
        .lines()
        .find(|l| l.contains("sandbox create --name demo"))
        .unwrap();
    assert!(!create.contains("--expose"), "{create}");
    assert!(log.contains("vopenshell 0 service expose demo 3000 ui"));
    let rb = fx.mock.event_body(EventKind::Readback).unwrap();
    let sb = &rb["sandbox"];
    assert_eq!(
        sb["services"],
        json!([{"name": "ui", "target_port": 3000, "authorization_mode": "strip"}])
    );
    assert!(sb.get("workspace_root").is_none(), "{sb}");
}

/// A route re-pointed after READBACK (here in the fake gateway's state; on
/// a real boot it needs the admin identity) changes the sandbox's state:
/// the close step's re-read fails and the deployment FAULTs before CLOSED,
/// naming the routes to the owner, with the identity destroyed.
#[tokio::test]
async fn controller_faults_when_a_route_changed_before_close() {
    let fx = controller_fixture(AccessMode::Restricted, &[IMG]).await;
    let mut ctx = boot_controller(&fx).await;
    // READBACK lists the routes twice (two equal observations); the close
    // step's re-read sees the route re-pointed.
    std::fs::write(fx.state.join("repoint-after"), "2").unwrap();
    std::fs::write(fx.state.join("repointed-demo"), "- 9090\n").unwrap();
    let tar = demo_tar();
    let (req, secrets) = deploy_request(AccessMode::Restricted, &tar);
    let (result, resp, _) = run_deploy(
        &mut ctx,
        controller_request(sign(req, &owner_key()), secrets),
        EndpointImage::Upload(tar),
    )
    .await;
    assert!(result.is_err());
    assert_eq!(resp.phase, Phase::Faulted);
    let error = resp.error.unwrap();
    assert!(
        error.contains("sandbox demo changed since its READBACK (service routes)"),
        "{error}"
    );
    assert_eq!(
        kinds_after_boot(&fx),
        vec![
            EventKind::Admit,
            EventKind::Image,
            EventKind::Readback,
            EventKind::Fault
        ]
    );
    assert_eq!(
        fx.mock.event_body(EventKind::Fault).unwrap()["reason"],
        json!("deploy failed at step close")
    );
    // No credential copy is left on disk.
    cli_home_empty(&fx);
    assert!(!fx.args.pki_dir.join("client/tls.key").exists());
}

/// READBACK requires the Landlock text rules to accept the workspace root
/// the supervisor runs with: a root the policy does not list read-write
/// FAULTs the boot.
#[tokio::test]
async fn controller_faults_on_a_workspace_root_the_policy_does_not_list() {
    let fx = controller_fixture(AccessMode::Restricted, &[IMG]).await;
    let mut ctx = boot_controller(&fx).await;
    fx.set_workdir("/elsewhere");
    let tar = demo_tar();
    let (req, secrets) = deploy_request(AccessMode::Restricted, &tar);
    let (result, resp, _) = run_deploy(
        &mut ctx,
        controller_request(sign(req, &owner_key()), secrets),
        EndpointImage::Upload(tar),
    )
    .await;
    assert!(result.is_err());
    assert_eq!(resp.phase, Phase::Faulted);
    let error = resp.error.unwrap();
    assert!(
        error.contains("the Landlock path rules refuse the workspace root \"/elsewhere\""),
        "{error}"
    );
    assert_eq!(
        fx.mock.event_body(EventKind::Fault).unwrap()["reason"],
        json!("deploy failed at step readback")
    );
}

/// Docker runs an image's `HEALTHCHECK` inside the workload container, outside
/// the sandbox's Landlock and seccomp confinement, and upstream's Docker driver
/// does not turn it off. The controller does not read the image, so it finds
/// the health check on the container Docker created: the boot FAULTs before
/// READBACK, and no caller's data has reached the agent.
#[tokio::test]
async fn controller_faults_on_a_workload_health_check() {
    let fx = controller_fixture(AccessMode::Restricted, &[IMG]).await;
    let mut ctx = boot_controller(&fx).await;
    std::fs::write(fx.state.join("healthcheck"), "").unwrap();
    let tar = demo_tar();
    let (req, secrets) = deploy_request(AccessMode::Restricted, &tar);
    let (result, resp, _) = run_deploy(
        &mut ctx,
        controller_request(sign(req, &owner_key()), secrets),
        EndpointImage::Upload(tar),
    )
    .await;
    assert!(result.is_err());
    assert_eq!(resp.phase, Phase::Faulted);
    let error = resp.error.unwrap();
    assert!(error.contains("it has a health check"), "{error}");
    assert!(
        !kinds_after_boot(&fx).contains(&EventKind::Readback),
        "{:?}",
        kinds_after_boot(&fx)
    );
}

/// The owner-signed resource limits of the sandbox: the controller passes
/// them to `sandbox create` as `--cpu <n>m --memory <bytes>`, and READBACK
/// records what Docker then reports for the workload container.
#[tokio::test]
async fn controller_applies_and_reads_back_resource_limits() {
    let fx = controller_fixture(AccessMode::Restricted, &[IMG]).await;
    let mut ctx = boot_controller(&fx).await;
    let tar = demo_tar();
    let (mut req, secrets) = deploy_request(AccessMode::Restricted, &tar);
    req.sandbox.resources = Some(vopenshell_protocol::SandboxResources {
        cpu_millis: Some(1500),
        memory_bytes: Some(512 << 20),
    });
    assert_closes(
        &mut ctx,
        controller_request(sign(req, &owner_key()), secrets),
        EndpointImage::Upload(tar),
    )
    .await;
    let log = std::fs::read_to_string(&fx.os_log).unwrap();
    let create = log
        .lines()
        .find(|l| l.contains("sandbox create --name demo"))
        .unwrap();
    assert!(
        create.contains("--cpu 1500m --memory 536870912 --detach"),
        "{create}"
    );
    let rb = fx.mock.event_body(EventKind::Readback).unwrap();
    assert_eq!(
        rb["sandbox"]["workload"]["resources"],
        json!({"nano_cpus": 1_500_000_000i64, "memory_bytes": 536_870_912i64, "pids_limit": 2048,
            "cgroup": {"cpu_quota": 150_000, "cpu_period": 100_000,
                "memory_max": 536_870_912i64, "pids_max": 2048}})
    );
    // The admitted spec carries the limits the owner signed.
    let admit = fx.mock.event_body(EventKind::Admit).unwrap();
    assert_eq!(
        admit["request"]["sandbox"]["resources"],
        json!({"cpu_millis": 1500, "memory_bytes": 536_870_912i64})
    );
}

/// A sandbox without limits gets neither flag and records no limits.
#[tokio::test]
async fn controller_without_limits_passes_no_flags_and_records_none() {
    let fx = controller_fixture(AccessMode::Restricted, &[IMG]).await;
    let mut ctx = boot_controller(&fx).await;
    let tar = demo_tar();
    let (req, secrets) = deploy_request(AccessMode::Restricted, &tar);
    assert_closes(
        &mut ctx,
        controller_request(sign(req, &owner_key()), secrets),
        EndpointImage::Upload(tar),
    )
    .await;
    let log = std::fs::read_to_string(&fx.os_log).unwrap();
    let create = log
        .lines()
        .find(|l| l.contains("sandbox create --name demo"))
        .unwrap();
    assert!(
        !create.contains("--cpu") && !create.contains("--memory"),
        "{create}"
    );
    let rb = fx.mock.event_body(EventKind::Readback).unwrap();
    assert!(rb["sandbox"]["workload"].get("resources").is_none(), "{rb}");
}

/// A runtime that does not apply the signed CPU limit (here the fake
/// Docker reports no `NanoCpus`): the read-back fails the ledger rules, so
/// the deployment FAULTs after ADMIT instead of recording a sandbox that
/// runs without its limit.
#[tokio::test]
async fn controller_faults_when_docker_does_not_apply_a_limit() {
    let fx = controller_fixture(AccessMode::Restricted, &[IMG]).await;
    let mut ctx = boot_controller(&fx).await;
    std::fs::write(fx.state.join("nano-cpus-override"), "0").unwrap();
    let tar = demo_tar();
    let (mut req, secrets) = deploy_request(AccessMode::Restricted, &tar);
    req.sandbox.resources = Some(vopenshell_protocol::SandboxResources {
        cpu_millis: Some(500),
        memory_bytes: None,
    });
    let (result, resp, _) = run_deploy(
        &mut ctx,
        controller_request(sign(req, &owner_key()), secrets),
        EndpointImage::Upload(tar),
    )
    .await;
    assert!(result.is_err());
    assert_eq!(resp.phase, Phase::Faulted);
    let error = resp.error.unwrap();
    assert!(
        error.contains(
            "the workload of demo reads back with CPU not limited, memory not limited, PIDs limit 2048 (gateway-wide), not the admitted CPU 500 millicores, memory not limited"
        ),
        "{error}"
    );
    assert!(
        !kinds_after_boot(&fx).contains(&EventKind::Readback),
        "{:?}",
        kinds_after_boot(&fx)
    );
}

/// A CPU limit above the CPUs of the machine is refused before ADMIT
/// (Docker would refuse it at `sandbox create`, after ADMIT): nothing is
/// recorded or loaded, and deploy reopens.
#[tokio::test]
async fn controller_refuses_a_cpu_limit_above_the_machine_before_admit() {
    let fx = controller_fixture(AccessMode::Restricted, &[IMG]).await;
    let mut ctx = boot_controller(&fx).await;
    let tar = demo_tar();
    let (mut req, secrets) = deploy_request(AccessMode::Restricted, &tar);
    req.sandbox.resources = Some(vopenshell_protocol::SandboxResources {
        cpu_millis: Some(vopenshell_protocol::deploy::MAX_SANDBOX_CPU_MILLIS),
        memory_bytes: None,
    });
    assert_refused(
        &fx,
        &mut ctx,
        controller_request(sign(req, &owner_key()), secrets),
        EndpointImage::Upload(tar),
        &["sandbox demo: its CPU limit of 1024000 millicores exceeds the"],
    )
    .await;
}

#[tokio::test]
async fn controller_boot_failure_records_a_fixed_fault() {
    let mut fx = controller_fixture(AccessMode::Restricted, &[]).await;
    // `systemctl start` of the gateway fails with output that must stay
    // out of the public ledger.
    fx.args.gateway_launch = crate::controller::gateway::GatewayLaunch::Systemctl;
    fx.args.systemctl_bin = write_script(
        fx.tmp.path(),
        "systemctl-broken",
        "echo 'detail-only-for-the-journal' >&2; exit 1",
    );
    let config = fx.args.clone().into_config().unwrap();
    let e = crate::controller::run(config).await.unwrap_err();
    assert!(format!("{e:#}").contains("detail-only-for-the-journal"));
    assert_eq!(fx.mock.phase(), Phase::Faulted);
    assert_eq!(
        fx.mock.event_body(EventKind::Fault).unwrap()["reason"],
        json!("boot failed at step gateway-start")
    );
    let ledger = serde_json::to_string(&fx.mock.state.lock().unwrap().events).unwrap();
    assert!(!ledger.contains("detail-only-for-the-journal"));
}

#[tokio::test]
async fn controller_boot_failure_after_identity_install_removes_credentials() {
    let fx = controller_fixture(AccessMode::Restricted, &[]).await;
    let identity_seen = fx.state.join("identity-seen");
    let script = std::fs::read_to_string(&fx.args.openshell_bin).unwrap();
    let success = "  \"settings set\") exit 0 ;;";
    assert!(script.contains(success));
    let failure = format!(
        r#"  "settings set")
    test -s "$XDG_CONFIG_HOME/openshell/gateways/vopenshell/mtls/tls.key" || exit 42
    touch "{}"
    echo 'settings-failure-detail-only' >&2
    exit 1 ;;"#,
        identity_seen.display()
    );
    std::fs::write(&fx.args.openshell_bin, script.replace(success, &failure)).unwrap();

    let config = fx.args.clone().into_config().unwrap();
    let e = crate::controller::run(config).await.unwrap_err();
    assert!(format!("{e:#}").contains("settings-failure-detail-only"));
    // The CLI really received a nonempty provisioning key before the
    // failure; an early boot refusal must not satisfy this regression.
    assert!(identity_seen.exists());
    let paths = crate::controller::pki::PkiPaths::under(&fx.args.pki_dir);
    assert!(!paths.client_key.exists());
    assert!(!paths.client_cert.exists());
    assert!(crate::dir_is_empty(&fx.args.cli_home).unwrap());
    assert_eq!(fx.mock.phase(), Phase::Faulted);
    assert_eq!(
        fx.mock.event_body(EventKind::Fault).unwrap()["reason"],
        json!("boot failed at step settings")
    );
    let ledger = serde_json::to_string(&fx.mock.state.lock().unwrap().events).unwrap();
    assert!(!ledger.contains("settings-failure-detail-only"));
}

// ----------------------------------------------------- real upstream gateway

/// The pinned upstream `openshell-gateway` and `openshell` for the
/// real-gateway tests: from `$OPENSHELL_BIN_DIR` if it is set (and then
/// only from there), else this checkout's `out/openshell`
/// (scripts/build-openshell.sh), else the installed `/usr/bin` ones.
/// `Ok(None)` if `$OPENSHELL_BIN_DIR` is unset and neither directory has
/// both. `Err` if `$OPENSHELL_BIN_DIR` lacks them, or if they are not the
/// pinned build ([`check_pinned_openshell`]).
fn real_openshell_bins() -> Result<Option<(PathBuf, PathBuf)>, String> {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let both = |d: &Path| {
        let (gw, cli) = (d.join("openshell-gateway"), d.join("openshell"));
        (gw.is_file() && cli.is_file()).then_some((gw, cli))
    };
    let found = match std::env::var_os("OPENSHELL_BIN_DIR") {
        Some(d) => Some(both(Path::new(&d)).ok_or_else(|| {
            format!(
                "OPENSHELL_BIN_DIR={} does not hold openshell-gateway and openshell",
                Path::new(&d).display()
            )
        })?),
        None => [repo.join("out/openshell"), PathBuf::from("/usr/bin")]
            .iter()
            .find_map(|d| both(d)),
    };
    let Some((gw, cli)) = found else {
        return Ok(None);
    };
    check_pinned_openshell(&repo, &gw, &cli)?;
    Ok(Some((gw, cli)))
}

/// Whether an OpenShell `--version` line names the pinned commit `pin`:
/// everything after `+g` must be at least 7 hex digits that `pin` starts
/// with, so a suffix such as `.dirty` (a build of a modified checkout) is
/// refused.
fn version_names_pin(version: &str, pin: &str) -> bool {
    let commit = version.split_once("+g").map_or("", |(_, c)| c);
    commit.len() >= 7 && commit.bytes().all(|b| b.is_ascii_hexdigit()) && pin.starts_with(commit)
}

#[test]
fn openshell_version_must_name_the_pinned_commit() {
    let pin = "8719fc9f37a93dd96435cf6753ae53c8ee8809e6";
    for ok in [
        "openshell 0.1.3-dev.61+g8719fc9f3",
        "openshell-gateway 0.1.3-dev.61+g8719fc9",
        "openshell 0.1.3+g8719fc9f37a93dd96435cf6753ae53c8ee8809e6",
    ] {
        assert!(version_names_pin(ok, pin), "{ok}");
    }
    for bad in [
        "openshell 0.1.3-dev.61+g8719fc9f3.dirty",
        "openshell 0.1.3-dev.61+g8719fc9f3 extra",
        "openshell 0.1.3-dev.61+g0123456789",
        "openshell 0.1.3-dev.61+g8719fc",
        "openshell 0.1.3-dev.61+g",
        "openshell 0.1.3-dev.61",
        "openshell 0.1.3-dev.61+g8719FC9F3",
        "",
    ] {
        assert!(!version_names_pin(bad, pin), "{bad}");
    }
}

/// Requires `gw` and `cli` to be the pinned upstream build: each one's
/// `--version` ends in a commit (`+g<hex>`, at least 7 digits, nothing
/// after it) that `OPENSHELL_COMMIT` of scripts/lib/common.sh starts with,
/// and binaries from this checkout's `out/openshell` must also have the
/// SHA-256 that `out/openshell-artifacts.json` records for them, for that
/// commit. Binaries from elsewhere are checked by `--version` only, not
/// byte for byte, so their build features are not checked.
fn check_pinned_openshell(repo: &Path, gw: &Path, cli: &Path) -> Result<(), String> {
    let common = repo.join("scripts/lib/common.sh");
    let pin = std::fs::read_to_string(&common)
        .map_err(|e| format!("{}: {e}", common.display()))?
        .lines()
        .find_map(|l| {
            l.strip_prefix("OPENSHELL_COMMIT=\"")
                .and_then(|r| r.strip_suffix('"'))
                .map(str::to_string)
        })
        .filter(|c| c.len() == 40 && c.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| format!("{} has no OPENSHELL_COMMIT", common.display()))?;
    for bin in [gw, cli] {
        let out = std::process::Command::new(bin)
            .arg("--version")
            .output()
            .map_err(|e| format!("{} --version: {e}", bin.display()))?;
        let version = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !version_names_pin(&version, &pin) {
            return Err(format!(
                "{} reports {version:?}, not a build of the pinned OpenShell commit {pin} \
                 (rebuild with scripts/build-openshell.sh)",
                bin.display()
            ));
        }
        eprintln!("{}: {version}", bin.display());
    }
    let canonical = |p: &Path| std::fs::canonicalize(p).ok();
    let from_out = gw.parent().and_then(canonical).is_some()
        && gw.parent().and_then(canonical) == canonical(&repo.join("out/openshell"));
    if from_out {
        let path = repo.join("out/openshell-artifacts.json");
        let record: serde_json::Value = std::fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .ok_or_else(|| format!("{} cannot be read", path.display()))?;
        if record["openshell_commit"] != json!(pin) {
            return Err(format!(
                "{} is for OpenShell {}, not the pinned {pin}",
                path.display(),
                record["openshell_commit"]
            ));
        }
        for (name, bin) in [("openshell-gateway", gw), ("openshell", cli)] {
            let bytes = std::fs::read(bin).map_err(|e| format!("{}: {e}", bin.display()))?;
            let got = sha256(&bytes).to_hex();
            if record["files"][name]["sha256"] != json!(got) {
                return Err(format!(
                    "{} has SHA-256 {got}, not the one {} records",
                    bin.display(),
                    path.display()
                ));
            }
        }
    }
    Ok(())
}

/// [`real_openshell_bins`] for a test that cannot run without them:
/// `None` (the test returns, and libtest counts it as passed) only when
/// the binaries are missing and `VOS_SKIP_REAL_GATEWAY=1` says to skip;
/// otherwise a panic, so that a selected test that did not run never
/// passes.
fn real_openshell_bins_or_skip() -> Option<(PathBuf, PathBuf)> {
    match real_openshell_bins() {
        Ok(Some(bins)) => Some(bins),
        Ok(None) if std::env::var("VOS_SKIP_REAL_GATEWAY").as_deref() == Ok("1") => {
            eprintln!(
                "SKIPPED (VOS_SKIP_REAL_GATEWAY=1): no openshell binaries in out/openshell or \
                 /usr/bin"
            );
            None
        }
        Ok(None) => panic!(
            "no openshell binaries in out/openshell or /usr/bin: build the pinned runtime with \
             scripts/build-openshell.sh, set OPENSHELL_BIN_DIR, or set VOS_SKIP_REAL_GATEWAY=1 \
             to skip"
        ),
        Err(e) => panic!("{e}"),
    }
}

/// The upstream gateway with the controller's PKI and gateway.toml on free
/// loopback ports (Docker driver, its own `sandbox_label`, so it never
/// touches other gateways' containers). The process is killed on drop.
struct RealGateway {
    _tmp: TempDir,
    dir: PathBuf,
    bind: SocketAddr,
    pki: crate::controller::pki::GatewayPki,
    cli_bin: PathBuf,
    log_path: PathBuf,
    _child: tokio::process::Child,
}

impl RealGateway {
    /// Generates the PKI as issued at `issued` (Unix seconds), runs the
    /// gateway's preflight, starts it and waits until it is ready. `None`
    /// only if the binaries are missing and `VOS_SKIP_REAL_GATEWAY=1`
    /// ([`real_openshell_bins_or_skip`]; the caller then returns without
    /// running).
    async fn start(issued: u64) -> Option<Self> {
        use crate::controller::gateway::{
            GatewaySettings, render_gateway_toml, wait_ready, write_config,
        };

        let (gw_bin, cli_bin) = real_openshell_bins_or_skip()?;
        eprintln!("gateway binary: {}", gw_bin.display());
        let tmp = TempDir::new("realgw");
        let d = tmp.path().to_path_buf();
        let pki = crate::controller::pki::generate(&d.join("pki"), issued).unwrap();
        let free = || {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap()
        };
        let bind = free();
        let health = free();
        let settings = GatewaySettings {
            bind,
            health_bind: health,
            docker_socket: "/var/run/docker.sock".into(),
            supervisor_image: "openshell/supervisor:vos1".into(),
            sandbox_image: "openshell/sandbox:vos1".into(),
            sandbox_label: format!("vos-smoke-{}", std::process::id()),
        };
        let toml = render_gateway_toml(&pki.paths, &settings).unwrap();
        let toml_path = d.join("gateway.toml");
        write_config(&toml_path, &toml, &d.join("gateway.ready")).unwrap();
        let state = d.join("gw");
        crate::create_private_dir(&state).unwrap();
        let db_url = format!("sqlite:{}/gateway.db?mode=rwc", state.display());

        let out = crate::process::Cmd::new(&gw_bin)
            .args(["config", "preflight", "--", "--config"])
            .arg(&toml_path)
            .args(["--db-url", &db_url])
            .env("XDG_STATE_HOME", state.join("state"))
            .env("XDG_CONFIG_HOME", state.join("config"))
            .env("OPENSHELL_TELEMETRY_ENABLED", "false")
            .output()
            .await
            .unwrap();
        assert!(
            out.success,
            "preflight: {}\n{}",
            out.stderr_excerpt(),
            String::from_utf8_lossy(&out.stdout)
        );

        let log_path = state.join("gateway.log");
        let log = std::fs::File::create(&log_path).unwrap();
        let child = tokio::process::Command::new(&gw_bin)
            .arg("--config")
            .arg(&toml_path)
            .args(["--db-url", &db_url])
            .env("XDG_STATE_HOME", state.join("state"))
            .env("XDG_CONFIG_HOME", state.join("config"))
            .env("OPENSHELL_TELEMETRY_ENABLED", "false")
            .stdin(std::process::Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let gw = Self {
            _tmp: tmp,
            dir: d,
            bind,
            pki,
            cli_bin,
            log_path,
            _child: child,
        };
        if let Err(e) = wait_ready(health, Duration::from_secs(120)).await {
            panic!("{}", gw.dump(&e.to_string()));
        }
        Some(gw)
    }

    /// `what`, followed by the tail of the gateway's log.
    fn dump(&self, what: &str) -> String {
        let l = std::fs::read_to_string(&self.log_path).unwrap_or_default();
        let lines: Vec<&str> = l.lines().collect();
        let tail = lines[lines.len().saturating_sub(40)..].join("\n");
        format!("{what}\n--- gateway log ---\n{tail}")
    }

    /// The CLI with the provisioning identity in its own home, once the
    /// gateway's API accepts it; also returns that home.
    async fn cli(&self) -> (crate::controller::openshell::OpenShellCli, PathBuf) {
        use crate::controller::openshell::{GATEWAY_NAME, OpenShellCli};
        let home = self.dir.join("cli");
        let cli = OpenShellCli::new(&self.cli_bin, &home, self.bind);
        let client = self.pki.client.as_ref().unwrap();
        OpenShellCli::install_identity(
            &home,
            GATEWAY_NAME,
            &self.pki.ca_cert_pem,
            &client.cert_pem,
            &client.key_pem,
        )
        .unwrap();
        if let Err(e) = cli.wait_api(Duration::from_secs(60)).await {
            panic!("{}", self.dump(&format!("{e:#}")));
        }
        (cli, home)
    }
}

/// Runs the pinned upstream gateway and CLI ([`real_openshell_bins`]) with
/// the controller's PKI and gateway.toml on free loopback ports and checks
/// preflight, the provisioning identity, the settings commands and every
/// close-step probe against the real gateway, and finally that the gateway
/// refuses the provisioning certificate on new connections once its
/// `notAfter` has passed (the PKI is issued so that it expires about a
/// minute into the test). Needs Docker and the
/// `openshell/{supervisor,sandbox}:vos1` images. Run with
/// `cargo test -p vopenshell-guest -- --ignored real_gateway`.
#[tokio::test]
#[ignore]
async fn real_gateway_pki_and_close_probes() {
    use crate::controller::close::{PROBE_NO_CERT, PROBE_SERVER_CERT, TlsProbe, tls_probe};
    use crate::controller::openshell::{CliProbe, GATEWAY_NAME, OpenShellCli};

    // Issued so that the 24 h lifetime ends 60 s from now.
    let Some(gw) = RealGateway::start(crate::now_unix() - 24 * 3600 + 60).await else {
        return;
    };
    let (cli, cli_home) = gw.cli().await;
    let (pki, bind, d) = (&gw.pki, gw.bind, &gw.dir);
    let client = pki.client.as_ref().unwrap();
    cli.set_global_setting(readback::PROPOSALS_KEY, "false")
        .await
        .unwrap();
    cli.set_global_setting(readback::APPROVAL_MODE_KEY, "manual")
        .await
        .unwrap();
    let g = cli.global_settings().await.unwrap();
    eprintln!("global settings: {g}");
    assert_eq!(g["settings"][readback::PROPOSALS_KEY], json!("false"));
    assert_eq!(g["settings"][readback::APPROVAL_MODE_KEY], json!("manual"));

    // TLS layer.
    let r = tls_probe(
        bind,
        &pki.ca_cert_der,
        Some((&client.cert_der, &client.key_der)),
    )
    .await;
    eprintln!("tls probe (provisioning identity): {r:?}");
    assert!(matches!(r, TlsProbe::NotRejected(_)));
    let r = tls_probe(bind, &pki.ca_cert_der, None).await;
    eprintln!("tls probe (no identity): {r:?}");
    assert!(matches!(r, TlsProbe::NotRejected(_)));
    let r = tls_probe(
        bind,
        &pki.ca_cert_der,
        Some((&pki.server.cert_der, &pki.server.key_der)),
    )
    .await;
    eprintln!("tls probe (server certificate as client): {r:?}");
    assert!(
        matches!(r, TlsProbe::Rejected(_)),
        "{}",
        gw.dump(&format!("{r:?}"))
    );

    // CLI probes.
    let probes = d.join("probes");
    let server_home = probes.join("servercert");
    OpenShellCli::install_identity(
        &server_home,
        PROBE_SERVER_CERT,
        &pki.ca_cert_pem,
        &pki.server.cert_pem,
        &pki.server.key_pem,
    )
    .unwrap();
    let p = cli
        .probe(&server_home, PROBE_SERVER_CERT, false)
        .await
        .unwrap();
    eprintln!("cli probe (server certificate): {p:?}");
    assert!(!matches!(p, CliProbe::Accepted));
    let nocert = probes.join("nocert");
    crate::create_private_dir(&nocert).unwrap();
    let p = cli.probe(&nocert, PROBE_NO_CERT, true).await.unwrap();
    eprintln!("cli probe (no certificate): {p:?}");
    assert!(matches!(p, CliProbe::RefusedByGateway(_)), "{p:?}");
    let p = cli.probe(&cli_home, GATEWAY_NAME, false).await.unwrap();
    assert_eq!(p, CliProbe::Accepted);

    // After `notAfter` the gateway refuses the provisioning certificate on
    // a new connection.
    let now = crate::now_unix();
    if pki.provision_cert_not_after + 2 > now {
        tokio::time::sleep(Duration::from_secs(pki.provision_cert_not_after + 2 - now)).await;
    }
    let r = tls_probe(
        bind,
        &pki.ca_cert_der,
        Some((&client.cert_der, &client.key_der)),
    )
    .await;
    eprintln!("tls probe (expired provisioning identity): {r:?}");
    assert!(
        matches!(r, TlsProbe::Rejected(_)),
        "{}",
        gw.dump(&format!("{r:?}"))
    );
    let p = cli.probe(&cli_home, GATEWAY_NAME, false).await.unwrap();
    eprintln!("cli probe (expired provisioning identity): {p:?}");
    assert_ne!(p, CliProbe::Accepted);
}

/// The few protobuf messages the admin-connection test sends and reads,
/// encoded and decoded by hand (field numbers from upstream's
/// `proto/openshell.proto` and `proto/sandbox.proto` at the pinned commit).
mod grpc_wire {
    fn varint(out: &mut Vec<u8>, mut v: u64) {
        while v >= 0x80 {
            out.push((v as u8 & 0x7f) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
    }

    fn len_field(out: &mut Vec<u8>, field: u64, bytes: &[u8]) {
        varint(out, field << 3 | 2);
        varint(out, bytes.len() as u64);
        out.extend_from_slice(bytes);
    }

    /// `ListSandboxesRequest { workspace_scope: 4 (WorkspaceSelector {
    /// workspace: 1 }) }` for the `default` workspace (what the close step
    /// probes' `sandbox list` asks).
    pub fn list_sandboxes_default() -> Vec<u8> {
        let mut selector = Vec::new();
        len_field(&mut selector, 1, b"default");
        let mut out = Vec::new();
        len_field(&mut out, 4, &selector);
        out
    }

    /// `UpdateConfigRequest { setting_key: 3, setting_value: 4
    /// (SettingValue { string_value: 1 }), global: 6 }`: one global string
    /// setting.
    pub fn update_global_string(key: &str, value: &str) -> Vec<u8> {
        let mut setting = Vec::new();
        len_field(&mut setting, 1, value.as_bytes());
        let mut out = Vec::new();
        len_field(&mut out, 3, key.as_bytes());
        len_field(&mut out, 4, &setting);
        varint(&mut out, 6 << 3);
        varint(&mut out, 1);
        out
    }

    /// One field: its number and its varint or length-delimited value.
    enum Field<'a> {
        Varint(u64),
        Bytes(&'a [u8]),
    }

    fn read_varint(b: &mut &[u8]) -> Option<u64> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let (&byte, rest) = b.split_first()?;
            *b = rest;
            v |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Some(v);
            }
        }
        None
    }

    /// The fields of a message; `None` for wire types other than varint
    /// and length-delimited, or truncated input.
    fn fields(mut b: &[u8]) -> Option<Vec<(u64, Field<'_>)>> {
        let mut out = Vec::new();
        while !b.is_empty() {
            let tag = read_varint(&mut b)?;
            let value = match tag & 7 {
                0 => Field::Varint(read_varint(&mut b)?),
                2 => {
                    let len = usize::try_from(read_varint(&mut b)?).ok()?;
                    if len > b.len() {
                        return None;
                    }
                    let (v, rest) = b.split_at(len);
                    b = rest;
                    Field::Bytes(v)
                }
                _ => return None,
            };
            out.push((tag >> 3, value));
        }
        Some(out)
    }

    /// From a `GetGatewayConfigResponse { settings: 1 (map<string,
    /// SettingValue>), settings_revision: 2 }`: the string value of `key`
    /// (`None` if unset or not a string) and the revision.
    pub fn global_string_setting(msg: &[u8], key: &str) -> Option<(Option<String>, u64)> {
        let mut found = None;
        let mut revision = 0;
        for (n, f) in fields(msg)? {
            match (n, f) {
                (1, Field::Bytes(entry)) => {
                    let mut k = None;
                    let mut v = None;
                    for (n, f) in fields(entry)? {
                        match (n, f) {
                            (1, Field::Bytes(b)) => k = Some(b),
                            (2, Field::Bytes(b)) => v = Some(b),
                            _ => {}
                        }
                    }
                    if k == Some(key.as_bytes()) {
                        for (n, f) in fields(v.unwrap_or_default())? {
                            if let (1, Field::Bytes(s)) = (n, f) {
                                found = Some(String::from_utf8(s.to_vec()).ok()?);
                            }
                        }
                    }
                }
                (2, Field::Varint(r)) => revision = r,
                _ => {}
            }
        }
        Some((found, revision))
    }
}

/// The outcome of one unary gRPC call.
#[derive(Debug)]
struct GrpcReply {
    /// `grpc-status` (from the trailers, or the headers of a trailers-only
    /// response); empty if absent.
    status: String,
    /// `grpc-message`, if any.
    message: String,
    /// The response message (without the 5-byte gRPC prefix).
    body: Vec<u8>,
}

/// One HTTP/2 connection to the gateway over TLS 1.3, with or without a
/// client identity; every call goes over this same connection.
struct GrpcConn {
    send: hyper::client::conn::http2::SendRequest<Full<Bytes>>,
    authority: String,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for GrpcConn {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl GrpcConn {
    async fn connect(
        addr: SocketAddr,
        ca_der: &[u8],
        identity: Option<(&[u8], &[u8])>,
    ) -> anyhow::Result<Self> {
        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(ca_der.to_vec()))?;
        let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots);
        let mut config = match identity {
            Some((cert, key)) => builder.with_client_auth_cert(
                vec![CertificateDer::from(cert.to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec())),
            )?,
            None => builder.with_no_client_auth(),
        };
        config.alpn_protocols = vec![b"h2".to_vec()];
        let tcp = tokio::net::TcpStream::connect(addr).await?;
        tcp.set_nodelay(true)?;
        let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(ServerName::IpAddress(addr.ip().into()), tcp)
            .await?;
        anyhow::ensure!(
            tls.get_ref().1.alpn_protocol() == Some(&b"h2"[..]),
            "the gateway did not select h2"
        );
        let (send, conn) = hyper::client::conn::http2::handshake(
            hyper_util::rt::TokioExecutor::new(),
            TokioIo::new(tls),
        )
        .await?;
        let task = tokio::spawn(async move {
            if let Err(e) = conn.await {
                eprintln!("http2 connection ended: {e}");
            }
        });
        Ok(Self {
            send,
            authority: addr.to_string(),
            task,
        })
    }

    /// Calls `openshell.v1.OpenShell/<method>` with the encoded `request`.
    async fn unary(&mut self, method: &str, request: &[u8]) -> anyhow::Result<GrpcReply> {
        let mut framed = Vec::with_capacity(5 + request.len());
        framed.push(0);
        framed.extend_from_slice(&u32::try_from(request.len())?.to_be_bytes());
        framed.extend_from_slice(request);
        let req = http::Request::post(format!(
            "https://{}/openshell.v1.OpenShell/{method}",
            self.authority
        ))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(Full::new(Bytes::from(framed)))?;
        self.send.ready().await?;
        let resp = self.send.send_request(req).await?;
        anyhow::ensure!(resp.status() == 200, "HTTP status {}", resp.status());
        let headers = resp.headers().clone();
        let collected = resp.into_body().collect().await?;
        let trailers = collected.trailers().cloned().unwrap_or_default();
        let field = |name: &str| {
            trailers
                .get(name)
                .or_else(|| headers.get(name))
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_string()
        };
        let data = collected.to_bytes();
        let body = match data.len() {
            0 => Vec::new(),
            n if n >= 5 => {
                let len = u32::from_be_bytes([data[1], data[2], data[3], data[4]]) as usize;
                anyhow::ensure!(data[0] == 0 && n == 5 + len, "unexpected gRPC framing");
                data[5..].to_vec()
            }
            _ => anyhow::bail!("short gRPC message"),
        };
        Ok(GrpcReply {
            status: field("grpc-status"),
            message: field("grpc-message"),
            body,
        })
    }

    /// `GetGatewayConfig`: the global string setting `key` and the
    /// settings revision.
    async fn global_setting(&mut self, key: &str) -> anyhow::Result<(Option<String>, u64)> {
        let r = self.unary("GetGatewayConfig", &[]).await?;
        anyhow::ensure!(r.status == "0", "GetGatewayConfig: {r:?}");
        grpc_wire::global_string_setting(&r.body, key)
            .ok_or_else(|| anyhow::anyhow!("GetGatewayConfig: undecodable response"))
    }
}

/// Keeps one HTTP/2 connection, authenticated with the provisioning
/// identity before its `notAfter`, open across `notAfter` against the
/// pinned gateway and records what that gateway does with it
/// (ARCHITECTURE.md section 5). Observed at the pinned commit: a new TLS
/// connection with the identity is refused after `notAfter` (alert
/// `CertificateExpired`), but the gateway keeps the identity it
/// authenticated for the open connection and authorizes every later RPC on
/// it without an expiry check, so admin RPCs on that connection still
/// succeed after `notAfter`, including a write of a global setting. The
/// gateway pings the connection every 20 s (hyper answers) and the test
/// calls an admin RPC on it every 10 s while it waits. If upstream starts
/// to check expiry on open connections, this test fails and the documents
/// that state the open-connection caveat must change with it. Needs what
/// `real_gateway_pki_and_close_probes` needs. Run with
/// `cargo test -p vopenshell-guest -- --ignored real_gateway_admin_connection`.
#[tokio::test]
#[ignore]
async fn real_gateway_admin_connection_across_not_after() {
    use crate::controller::close::{TlsProbe, tls_probe};
    use readback::APPROVAL_MODE_KEY;

    // Issued so that the 24 h lifetime ends 60 s from now.
    let Some(gw) = RealGateway::start(crate::now_unix() - 24 * 3600 + 60).await else {
        return;
    };
    let (cli, _home) = gw.cli().await;
    cli.set_global_setting(APPROVAL_MODE_KEY, "manual")
        .await
        .unwrap();
    let pki = &gw.pki;
    let client = pki.client.as_ref().unwrap();
    let identity = Some((&client.cert_der[..], &client.key_der[..]));
    let list = grpc_wire::list_sandboxes_default();
    let not_after = pki.provision_cert_not_after;
    assert!(
        crate::now_unix() + 10 < not_after,
        "the gateway took too long to start; notAfter is too close"
    );

    // Before notAfter: one connection with the identity; admin RPCs pass.
    let mut conn = GrpcConn::connect(gw.bind, &pki.ca_cert_der, identity)
        .await
        .unwrap_or_else(|e| panic!("{}", gw.dump(&format!("connect: {e:#}"))));
    let r = conn.unary("ListSandboxes", &list).await.unwrap();
    eprintln!("before notAfter, open connection: ListSandboxes {r:?}");
    assert_eq!(r.status, "0", "{}", gw.dump(&format!("{r:?}")));
    let (mode, revision_before) = conn.global_setting(APPROVAL_MODE_KEY).await.unwrap();
    assert_eq!(mode.as_deref(), Some("manual"));
    // Control: without a client certificate the same RPC is refused, so
    // the identity is what authorizes the connection.
    let mut anonymous = GrpcConn::connect(gw.bind, &pki.ca_cert_der, None)
        .await
        .unwrap();
    let r = anonymous.unary("ListSandboxes", &list).await.unwrap();
    eprintln!("no client certificate: ListSandboxes {r:?}");
    assert_eq!(r.status, "16", "Unauthenticated expected: {r:?}");
    drop(anonymous);

    // Across notAfter: an admin RPC on the open connection every 10 s.
    loop {
        let now = crate::now_unix();
        if now > not_after + 2 {
            break;
        }
        let r = conn.unary("ListSandboxes", &list).await.unwrap();
        eprintln!(
            "open connection, {} s to notAfter: ListSandboxes grpc-status {}",
            not_after as i64 - now as i64,
            r.status
        );
        assert_eq!(r.status, "0", "{r:?}");
        tokio::time::sleep(Duration::from_secs((not_after + 3 - now).min(10))).await;
    }

    // After notAfter a new connection with the identity is refused.
    let r = tls_probe(gw.bind, &pki.ca_cert_der, identity).await;
    eprintln!("after notAfter, new connection: tls probe {r:?}");
    assert_eq!(
        r,
        TlsProbe::Rejected("CertificateExpired".into()),
        "{}",
        gw.dump(&format!("{r:?}"))
    );
    let fresh = match GrpcConn::connect(gw.bind, &pki.ca_cert_der, identity).await {
        Ok(mut c) => c.unary("ListSandboxes", &list).await.map(|r| r.status),
        Err(e) => Err(e),
    };
    eprintln!("after notAfter, new connection: ListSandboxes {fresh:?}");
    assert!(fresh.is_err(), "a new connection was accepted: {fresh:?}");

    // The connection opened before notAfter keeps its authenticated
    // identity: admin reads and a global settings write still succeed.
    let r = conn.unary("ListSandboxes", &list).await.unwrap();
    eprintln!("after notAfter, open connection: ListSandboxes {r:?}");
    assert_eq!(r.status, "0", "{r:?}");
    let r = conn
        .unary(
            "UpdateConfig",
            &grpc_wire::update_global_string(APPROVAL_MODE_KEY, "auto"),
        )
        .await
        .unwrap();
    eprintln!(
        "after notAfter, open connection: UpdateConfig {APPROVAL_MODE_KEY}=auto grpc-status {} {}",
        r.status, r.message
    );
    assert_eq!(r.status, "0", "{r:?}");
    let (mode, revision_after) = conn.global_setting(APPROVAL_MODE_KEY).await.unwrap();
    eprintln!(
        "after notAfter, open connection: {APPROVAL_MODE_KEY} = {mode:?}, settings revision {revision_before} -> {revision_after}"
    );
    assert_eq!(mode.as_deref(), Some("auto"));
    assert!(revision_after > revision_before);
}

/// Removes everything the local end-to-end test created in Docker.
struct DockerCleanup {
    label: String,
    tags: Vec<String>,
}

impl Drop for DockerCleanup {
    fn drop(&mut self) {
        let run = |args: &[&str]| {
            std::process::Command::new("docker")
                .args(args)
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
                .unwrap_or_default()
        };
        let filter = format!("label=openshell.ai/sandbox-namespace={}", self.label);
        let ids = run(&["ps", "-aq", "--filter", &filter]);
        let ids: Vec<&str> = ids.split_whitespace().collect();
        if !ids.is_empty() {
            let mut a = vec!["rm", "-f"];
            a.extend(ids);
            run(&a);
        }
        let vols = run(&["volume", "ls", "-q", "--filter", &filter]);
        let vols: Vec<&str> = vols.split_whitespace().collect();
        if !vols.is_empty() {
            let mut a = vec!["volume", "rm", "-f"];
            a.extend(vols);
            run(&a);
        }
        for tag in &self.tags {
            run(&["image", "rm", tag]);
        }
    }
}

/// The whole v0 flow on this host with the real upstream gateway and CLI,
/// the real Docker engine and the demo agent, against the mock attestd:
/// client -> endpoint (TLS) -> controller -> gateway -> sandbox, the
/// private deployment to CLOSED, then evidence (live must equal READBACK)
/// and signed agent calls through the service route. Needs
/// `out/images/demo-agent-vos1.tar` and the
/// `openshell/{supervisor,sandbox}:vos1` images. Everything runs under a
/// unique `sandbox_label` and is removed afterwards.
/// Run with `cargo test -p vopenshell-guest -- --ignored real_gateway_full`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn real_gateway_full_deploy_private() {
    use crate::controller::gateway::GatewayLaunch;
    use crate::endpoint::EndpointConfig;

    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let tar_path = repo.join("out/images/demo-agent-vos1.tar");
    // This test fails whenever the binaries are missing (no opt-out).
    let (gw_bin, cli_bin) = real_openshell_bins()
        .unwrap_or_else(|e| panic!("{e}"))
        .expect(
            "build the pinned runtime with scripts/build-openshell.sh or set OPENSHELL_BIN_DIR",
        );
    assert!(
        tar_path.is_file(),
        "build the demo image with scripts/build-demo-agent.sh"
    );
    let policy = std::fs::read_to_string(repo.join("examples/private-agent/policy.yaml"))
        .expect("the private-agent example policy");
    // Upstream `providers/` directory; without it the deploy uses no provider.
    let profiles_dir = std::env::var_os("VOS_E2E_PROVIDER_PROFILES").map(PathBuf::from);
    let supervisor_id = crate::docker::DockerCli::new("/usr/bin/docker")
        .image_id("openshell/supervisor:vos1")
        .await
        .unwrap();
    let tmp = TempDir::new("e2e");
    let d = tmp.path().to_path_buf();
    let label = format!("vos-e2e-{}", std::process::id());
    let mock = MockAttestd::start_with_live(
        &d,
        &owner_key(),
        AccessMode::Restricted,
        MockLive::Docker {
            docker: crate::docker::DockerCli::new("/usr/bin/docker"),
            scope: LiveScope::Namespace(label.clone()),
            supervisor_image_id: Some(supervisor_id),
        },
    );
    std::fs::write(d.join("endpoint.token"), ENDPOINT_TOKEN).unwrap();
    std::fs::write(d.join("controller.token"), CONTROLLER_TOKEN).unwrap();
    let mut cleanup = DockerCleanup {
        label: label.clone(),
        tags: Vec::new(),
    };
    let free = || {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };
    let bind = free();
    let health = free();

    // Endpoint.
    let (state, listener) = crate::endpoint::start(EndpointConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        attestd_socket: mock.socket.clone(),
        token_file: d.join("endpoint.token"),
        controller_socket: d.join("controller.sock"),
        gateway_addr: bind,
        owner_key_timeout: Duration::from_secs(10),
        limits: crate::endpoint::EndpointLimits::default(),
    })
    .await
    .unwrap();
    let ep_addr = listener.local_addr().unwrap();
    tokio::spawn(crate::endpoint::serve(state.clone(), listener));

    // Controller; it spawns the gateway itself (mock platform).
    let gw_state = d.join("gw");
    let log_path = gw_state.join("gateway.log");
    let dump = |what: String| {
        let l = std::fs::read_to_string(&log_path).unwrap_or_default();
        let tail: Vec<&str> = l.lines().rev().take(60).collect();
        let tail: Vec<&str> = tail.into_iter().rev().collect();
        format!("{what}\n--- gateway log ---\n{}", tail.join("\n"))
    };
    let args = crate::controller::ControllerArgs {
        attestd_socket: mock.socket.clone(),
        token_file: d.join("controller.token"),
        socket: d.join("controller.sock"),
        endpoint_user: own_uid(),
        pki_dir: d.join("pki"),
        cli_home: d.join("cli"),
        work_dir: d.join("work"),
        upload_dir: d.join("upload"),
        gateway_toml: d.join("gateway.toml"),
        gateway_ready_file: d.join("gateway.ready"),
        gateway_launch: GatewayLaunch::Spawn,
        gateway_unit: "openshell-gateway.service".into(),
        gateway_bin: gw_bin.clone(),
        gateway_state_dir: gw_state.clone(),
        gateway_addr: bind,
        gateway_health_addr: health,
        openshell_bin: cli_bin,
        docker_bin: "/usr/bin/docker".into(),
        docker_socket: "/var/run/docker.sock".into(),
        systemctl_bin: "/bin/false".into(),
        supervisor_image: "openshell/supervisor:vos1".into(),
        sandbox_image: "openshell/sandbox:vos1".into(),
        sandbox_label: label.clone(),
        provider_profiles_dir: profiles_dir
            .clone()
            .unwrap_or_else(|| d.join("no-profiles")),
        endpoint_key_timeout_secs: 10,
        gateway_ready_timeout_secs: 120,
        sandbox_ready_timeout_secs: 600,
    };
    let socket = args.socket.clone();
    let config = args.into_config().unwrap();
    let endpoint_uid = config.endpoint_uid;
    let attestd = crate::attestd_client::AttestdClient::with_token_file(
        &config.args.attestd_socket,
        &config.args.token_file,
    )
    .unwrap();
    let booted = crate::controller::boot(&config, attestd, &mut BootStep::Ledger).await;
    let (mut ctx, ctl_listener) =
        booted.unwrap_or_else(|e| panic!("{}", dump(format!("boot: {e:#}"))));
    assert_eq!(mock.phase(), Phase::GatewayReady);
    let pidfile = gw_state.join("gateway.pid");
    let controller = tokio::spawn(async move {
        let r =
            crate::controller::session::serve(ctl_listener, &socket, endpoint_uid, &mut ctx).await;
        (r, ctx)
    });

    // Owner: evidence, then deploy on the same connection.
    let mut c = TestClient::connect(ep_addr).await;
    let (code, body) = c
        .call(
            "POST",
            "/v1/evidence",
            &[],
            Bytes::from(json!({"nonce_b64": Base64Bytes(vec![1; 32])}).to_string()),
        )
        .await;
    assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
    let tar = Bytes::from(std::fs::read(&tar_path).unwrap());
    let mut req = sample_request(AccessMode::Restricted);
    req.image = ImageSource::Upload {
        tar_sha256: sha256(&tar),
        tar_size: tar.len() as u64,
    };
    let s = &mut req.sandbox;
    s.name = "demo-pv".into();
    s.policy_yaml = policy;
    s.command = [
        "/usr/local/bin/python3",
        "/app/server.py",
        "--host",
        "127.0.0.1",
        "--port",
        "8080",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    s.env = std::collections::BTreeMap::from([(
        "DEMO_GREETING".to_string(),
        "hello from the e2e test".to_string(),
    )]);
    let mut secrets = DeploySecrets::default();
    if profiles_dir.is_some() {
        let mut creds = std::collections::BTreeMap::new();
        creds.insert("GITHUB_TOKEN".to_string(), SECRET.to_string());
        secrets.provider_credentials.insert("gh".into(), creds);
    } else {
        req.providers.clear();
    }
    let signed = sign(req, &owner_key());
    let started = std::time::Instant::now();
    let (code, body) = c
        .call(
            "POST",
            "/v1/deploy",
            &deploy_headers(&signed, &secrets),
            tar,
        )
        .await;
    eprintln!(
        "deploy took {:?}: {code} {}",
        started.elapsed(),
        String::from_utf8_lossy(&body)
    );
    if let Some(image) = mock.event_body(EventKind::Image) {
        let id = image["image_id"].as_str().unwrap_or_default().to_string();
        if let Some(hex) = id.strip_prefix("sha256:") {
            cleanup.tags.push(format!("vos-agent:{}", &hex[..12]));
        }
    }
    let (ctl_result, _ctx) = controller.await.unwrap();
    assert_eq!(
        code,
        200,
        "{}",
        dump(format!(
            "deploy failed: {}; controller: {ctl_result:?}",
            String::from_utf8_lossy(&body)
        ))
    );
    ctl_result.unwrap();
    assert_eq!(mock.phase(), Phase::Closed);
    let rb = mock.event_body(EventKind::Readback).unwrap();
    eprintln!("READBACK sandbox: {}", rb["sandbox"]);
    eprintln!("READBACK live: {}", rb["live"]);
    eprintln!("CLOSED: {}", mock.event_body(EventKind::Closed).unwrap());

    // Evidence after CLOSED: live equals READBACK.live.
    let (code, body) = c
        .call(
            "POST",
            "/v1/evidence",
            &[],
            Bytes::from(json!({"nonce_b64": Base64Bytes(vec![2; 32])}).to_string()),
        )
        .await;
    assert_eq!(code, 200);
    let bundle: EvidenceBundle = serde_json::from_slice(&body).unwrap();
    assert_eq!(serde_json::to_value(&bundle.live).unwrap(), rb["live"]);

    // Agent calls through the service route.
    let spki = state.identity.spki_sha256;
    let (code, _) = c.call("GET", "/agent/demo-pv/", &[], Bytes::new()).await;
    assert_eq!(code, 401);
    let (code, body) = c
        .signed_call(&owner_key(), false, "GET", "/agent/demo-pv/", b"", &spki)
        .await;
    eprintln!("agent: {code} {}", String::from_utf8_lossy(&body));
    assert_eq!(code, 200);
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["greeting"], json!("hello from the e2e test"));
    let (code, body) = c
        .signed_call(
            &owner_key(),
            false,
            "POST",
            "/agent/demo-pv/echo",
            b"payload",
            &spki,
        )
        .await;
    eprintln!("echo: {code} {}", String::from_utf8_lossy(&body));
    assert_eq!(code, 200);
    // Deploy is closed for good.
    let (code, _) = c.call("POST", "/v1/deploy", &[], Bytes::new()).await;
    assert_eq!(code, 409);
    if let Ok(pid) = std::fs::read_to_string(&pidfile) {
        let _ = std::process::Command::new("kill").arg(pid.trim()).status();
    }
    drop(cleanup);
}

/// Docker reports the signed memory limit, but the kernel shows the
/// workload container's own cgroup without it (`memory.max` `max`): the
/// read-back fails the ledger rules and the deployment FAULTs after ADMIT
/// without recording READBACK.
#[tokio::test]
async fn controller_faults_when_the_cgroup_lacks_a_limit() {
    let fx = controller_fixture(AccessMode::Restricted, &[IMG]).await;
    let mut ctx = boot_controller(&fx).await;
    std::fs::write(fx.state.join("cgroup-memory-override"), "max").unwrap();
    let tar = demo_tar();
    let (mut req, secrets) = deploy_request(AccessMode::Restricted, &tar);
    req.sandbox.resources = Some(vopenshell_protocol::SandboxResources {
        cpu_millis: None,
        memory_bytes: Some(512 << 20),
    });
    let (result, resp, _) = run_deploy(
        &mut ctx,
        controller_request(sign(req, &owner_key()), secrets),
        EndpointImage::Upload(tar),
    )
    .await;
    assert!(result.is_err());
    assert_eq!(resp.phase, Phase::Faulted);
    let error = resp.error.unwrap();
    assert!(
        error.contains(
            "the workload of demo: cgroup memory.max max is not the memory limit 536870912"
        ),
        "{error}"
    );
    assert!(
        !kinds_after_boot(&fx).contains(&EventKind::Readback),
        "{:?}",
        kinds_after_boot(&fx)
    );
}

/// A per-caller deployment creates, reads back and closes one sandbox per
/// caller, each from the same spec and image, in one READBACK and one
/// CLOSED; every caller's sandbox serves.
#[tokio::test]
async fn controller_deploys_per_caller_sandboxes() {
    let fx = controller_fixture(AccessMode::Restricted, &[IMG]).await;
    let mut ctx = boot_controller(&fx).await;
    let tar = demo_tar();
    let (mut req, secrets) = deploy_request(AccessMode::Restricted, &tar);
    let per = crate::testing::per_caller_request();
    req.callers = per.callers.clone();
    req.isolation = per.isolation;
    req.sandbox.resources = Some(vopenshell_protocol::SandboxResources {
        cpu_millis: Some(100),
        memory_bytes: Some(64 << 20),
    });
    assert_closes(
        &mut ctx,
        controller_request(sign(req.clone(), &owner_key()), secrets),
        EndpointImage::Upload(tar),
    )
    .await;
    assert_eq!(
        kinds_after_boot(&fx),
        vec![
            EventKind::Admit,
            EventKind::Image,
            EventKind::Readback,
            EventKind::Closed
        ]
    );
    let log = std::fs::read_to_string(&fx.os_log).unwrap();
    for name in ["demo-1", "demo-2", "demo-3"] {
        let create = log
            .lines()
            .find(|l| l.contains(&format!("sandbox create --name {name} ")))
            .unwrap_or_else(|| panic!("no create of {name} in {log}"));
        assert!(create.contains(&format!("--from sha256:{IMG}")), "{create}");
        assert!(create.contains("--cpu 100m --memory 67108864"), "{create}");
        assert!(create.contains("--provider gh"), "{create}");
    }
    assert!(
        !log.contains("sandbox create --name demo "),
        "no template sandbox"
    );
    let rb = fx.mock.event_body(EventKind::Readback).unwrap();
    assert_eq!(rb["sandbox"]["sandbox"], json!("demo-1"));
    let more: Vec<&str> = rb["more_sandboxes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["sandbox"].as_str().unwrap())
        .collect();
    assert_eq!(more, ["demo-2", "demo-3"]);
    assert_eq!(rb["live"]["containers"].as_array().unwrap().len(), 6);
    let closed = fx.mock.event_body(EventKind::Closed).unwrap();
    assert_eq!(closed["sandbox"]["sandbox"], json!("demo-1"));
    assert_eq!(closed["more_sandboxes"].as_array().unwrap().len(), 2);
    let t = fx.mock.tracker();
    assert_eq!(t.serving_names(), ["demo-1", "demo-2", "demo-3"]);
    assert_eq!(
        t.sandbox_of(&public(&crate::testing::other_key()))
            .as_deref(),
        Some("demo-2")
    );
    assert!(ctx.pki.client.is_none());
    assert_no_secret_anywhere(&fx);
}

/// With per-caller isolation the limits together must fit the machine:
/// refused before ADMIT, nothing recorded.
#[tokio::test]
async fn controller_refuses_per_caller_limits_above_the_machine_before_admit() {
    let fx = controller_fixture(AccessMode::Restricted, &[IMG]).await;
    let mut ctx = boot_controller(&fx).await;
    let tar = demo_tar();
    let (mut req, secrets) = deploy_request(AccessMode::Restricted, &tar);
    let per = crate::testing::per_caller_request();
    req.callers = per.callers.clone();
    req.isolation = per.isolation;
    let cpus = std::thread::available_parallelism().unwrap().get() as u32;
    // Each fits alone; three do not.
    req.sandbox.resources = Some(vopenshell_protocol::SandboxResources {
        cpu_millis: Some(cpus * 1000 / 2 + 1),
        memory_bytes: Some(64 << 20),
    });
    let (result, resp, _) = run_deploy(
        &mut ctx,
        controller_request(sign(req, &owner_key()), secrets),
        EndpointImage::Upload(demo_tar()),
    )
    .await;
    assert!(result.is_err() || !resp.ok, "{resp:?}");
    let err = resp.error.clone().unwrap_or_default();
    assert!(
        err.contains("per-caller sandboxes of demo together have a CPU limit"),
        "{err}"
    );
    assert!(kinds_after_boot(&fx).is_empty(), "nothing recorded");
}

/// A failure creating the last per-caller sandbox FAULTs the whole boot:
/// no READBACK, no CLOSED, and none of the sandboxes already created
/// serves.
#[tokio::test]
async fn controller_faults_when_one_per_caller_sandbox_fails() {
    let fx = controller_fixture(AccessMode::Restricted, &[IMG]).await;
    let script = std::fs::read_to_string(&fx.args.openshell_bin).unwrap();
    let create = "  \"sandbox create\")\n    touch \"$S/created/$4\"";
    assert!(script.contains(create));
    let failing = "  \"sandbox create\")\n    if [ \"$4\" = demo-3 ]; then echo 'no room' >&2; exit 1; fi\n    touch \"$S/created/$4\"";
    std::fs::write(&fx.args.openshell_bin, script.replace(create, failing)).unwrap();
    let mut ctx = boot_controller(&fx).await;
    let tar = demo_tar();
    let (mut req, secrets) = deploy_request(AccessMode::Restricted, &tar);
    let per = crate::testing::per_caller_request();
    req.callers = per.callers.clone();
    req.isolation = per.isolation;
    req.sandbox.resources = Some(vopenshell_protocol::SandboxResources {
        cpu_millis: Some(100),
        memory_bytes: Some(64 << 20),
    });
    let (result, resp, _) = run_deploy(
        &mut ctx,
        controller_request(sign(req, &owner_key()), secrets),
        EndpointImage::Upload(tar),
    )
    .await;
    assert!(result.is_err());
    assert_eq!((resp.ok, resp.phase), (false, Phase::Faulted));
    assert_eq!(
        fx.mock.event_body(EventKind::Fault).unwrap()["reason"],
        json!("deploy failed at step sandbox-create")
    );
    assert_eq!(
        kinds_after_boot(&fx),
        vec![EventKind::Admit, EventKind::Image, EventKind::Fault]
    );
    let t = fx.mock.tracker();
    assert!(t.serving_names().is_empty());
    assert_eq!(t.sandbox_of(&public(&crate::testing::caller_key())), None);
    cli_home_empty(&fx);
}
