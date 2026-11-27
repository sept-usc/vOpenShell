// SPDX-License-Identifier: Apache-2.0

//! `POST /v1/deploy`: the boot's one deployment, accepted while the ledger
//! is at GATEWAY_READY (`LedgerTracker::deploy_open`) and the deploy gate
//! ([`DeployGate`]) is open.
//!
//! Before the body is read (so a client that sent `Expect: 100-continue`
//! uploads nothing), the endpoint decodes `x-vos-deploy` and
//! `x-vos-secrets` and runs the shared pre-ADMIT check against the ledger
//! ([`crate::deploy_check::verify_deploy`]: `admit_check` and the policy
//! rules). Requests that fail do not claim deploy, so an unauthenticated
//! client cannot hold or close it. `Content-Length` must equal the upload:
//! the tar's `tar_size`.
//!
//! The first authorized request claims the gate (`Open -> Busy`). The
//! endpoint then connects to the controller ([`crate::ipc`]) from a
//! separate task that outlives the HTTP request. When the controller asks
//! for the image, the task streams the upload from the HTTP body through a
//! bounded channel. The task reads the controller's messages while it sends,
//! because the controller may refuse before it has the whole image: its
//! `Done` ends the session at once, the endpoint answers without reading
//! the rest of the upload and closes the HTTP connection after the answer.
//! The reply is the controller's `DeployResponse`: 200 when the deployment
//! is closed, 409 when the controller refused it before ADMIT (nothing
//! recorded; deploy reopens), 500 after a FAULT.
//!
//! The gate reopens (`Busy -> Open`) after the controller's refusal before
//! ADMIT, and when the session fails before the controller could have
//! recorded ADMIT. The controller appends ADMIT only after it has read the
//! whole request line and the whole image; a session that fails before
//! the endpoint has written all of that (the controller closed the
//! connection or did not answer in time, the upload ended early) recorded
//! nothing. Anything else closes the gate for the rest of
//! the boot (`Busy -> Closed`): the deployment closed, a FAULT, or an
//! unknown outcome (a session that fails later without `Done`, or whose
//! controller reports success before it had the whole image). The gate is
//! not a security boundary: attestd accepts ADMIT only at GATEWAY_READY.
//!
//! The decoded secrets live only in a [`SecretsGuard`] (zeroized when the
//! session task has written them, on every path), and the `x-vos-secrets`
//! header is dropped from the request as soon as it is decoded. Decoding and the pre-ADMIT
//! check make no other copy of them (`DeploySecrets::from_header` and
//! `validate_for`); the copies that remain are named in [`crate::secrets`].

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

use anyhow::{anyhow, bail};
use bytes::Bytes;
use http::StatusCode;
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper::{Request, Response};
use tokio::io::BufReader;
use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, AsyncWriteExt as _};
use tokio::net::UnixStream;
use tokio::sync::{mpsc, oneshot};
use vopenshell_protocol::endpoint_api::{DeployResponse, HDR_DEPLOY, HDR_SECRETS};
use vopenshell_protocol::{
    AdmitPlan, DeployRequest, DeploySecrets, ImageSource, Phase, SignedDeployRequest,
};

use super::EndpointState;
use super::routes::{api_error, json_response};
use crate::ipc::{ControllerMessage, read_msg, write_deploy};
use crate::secrets::SecretsGuard;

/// Time allowed for handing the request to the controller and for the
/// controller's first answer (it asks for the image after its pre-ADMIT
/// checks, or refuses the deploy).
const ACCEPT_TIMEOUT: Duration = Duration::from_secs(300);

/// Time allowed for the controller's answer after an image that did not
/// reach it completely (the controller then refuses the deploy before
/// ADMIT).
const REFUSAL_TIMEOUT: Duration = Duration::from_secs(60);

const GATE_OPEN: u8 = 0;
const GATE_BUSY: u8 = 1;
const GATE_CLOSED: u8 = 2;

/// The endpoint's deploy gate: `Open -> Busy -> Open` (a refusal before
/// ADMIT) or `Closed` (anything else, for the rest of the boot). Only the
/// deploy session's claim on it moves it.
#[derive(Debug, Default)]
pub struct DeployGate(AtomicU8);

impl DeployGate {
    /// True if a deploy session may start.
    pub fn is_open(&self) -> bool {
        self.0.load(Ordering::SeqCst) == GATE_OPEN
    }

    /// True once deploy is closed for the rest of the boot.
    pub fn is_closed(&self) -> bool {
        self.0.load(Ordering::SeqCst) == GATE_CLOSED
    }
}

/// The HTTP status for a controller's `DeployResponse`: 200 when the
/// deployment is closed, 409 when it was refused before ADMIT (the ledger
/// is still at GATEWAY_READY: nothing was recorded), 500 otherwise (a
/// FAULT, or a failure whose FAULT could not be recorded).
pub fn deploy_status(resp: &DeployResponse) -> StatusCode {
    match (resp.ok, resp.phase) {
        (true, _) => StatusCode::OK,
        (false, Phase::GatewayReady) => StatusCode::CONFLICT,
        (false, _) => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

fn deploy_response(resp: &DeployResponse) -> Response<Full<Bytes>> {
    json_response(deploy_status(resp), resp)
}

/// Checks `Content-Length` against the upload: it must equal
/// `upload_len`; an absent header is accepted only for an empty upload
/// sent without a chunked body.
pub fn check_content_length(
    content_length: Option<&str>,
    chunked: bool,
    upload_len: u64,
) -> Result<(), &'static str> {
    const WRONG: &str = "Content-Length must equal the image's tar_size";
    match content_length {
        Some(v) => match v.parse::<u64>() {
            Ok(n) if n == upload_len => Ok(()),
            _ => Err(WRONG),
        },
        None if upload_len == 0 && !chunked => Ok(()),
        None => Err(WRONG),
    }
}

/// Logs an accepted deploy: the sandbox and the image source (the
/// request is public; it carries no secret).
fn log_accepted(request: &DeployRequest) {
    match &request.image {
        ImageSource::Upload { tar_size, .. } => tracing::info!(
            sandbox = %request.sandbox.name,
            tar_size,
            "deploy accepted (upload); handing to the controller"
        ),
    }
}

/// The claim on the deploy gate ([`DeployGate`]), held by the one deploy
/// session.
///
/// Dropping the claim reopens the gate, until
/// [`DeployClaim::admit_possible`]: from then on the controller may have
/// recorded ADMIT, and dropping the claim closes the gate for the rest of
/// the boot, unless [`DeployClaim::settle`] saw the controller's refusal
/// before ADMIT.
struct DeployClaim {
    state: Arc<EndpointState>,
    reopen: bool,
}

impl DeployClaim {
    /// Claims the gate (`Open -> Busy`); `None` unless it is open.
    fn acquire(state: &Arc<EndpointState>) -> Option<Self> {
        state
            .deploy_gate
            .0
            .compare_exchange(GATE_OPEN, GATE_BUSY, Ordering::SeqCst, Ordering::SeqCst)
            .ok()?;
        Some(Self {
            state: state.clone(),
            reopen: true,
        })
    }

    /// From now on the controller may have recorded ADMIT.
    fn admit_possible(&mut self) {
        self.reopen = false;
    }

    /// True until [`Self::admit_possible`].
    fn before_admit(&self) -> bool {
        self.reopen
    }

    /// Settles the gate after the controller's `Done`: it reopens after a
    /// refusal before ADMIT (the ledger still at GATEWAY_READY), and is
    /// closed for the rest of the boot otherwise.
    fn settle(mut self, resp: &DeployResponse) {
        self.reopen = !resp.ok && resp.phase == Phase::GatewayReady;
    }
}

impl Drop for DeployClaim {
    fn drop(&mut self) {
        let next = if self.reopen { GATE_OPEN } else { GATE_CLOSED };
        self.state.deploy_gate.0.store(next, Ordering::SeqCst);
    }
}

/// Handles `POST /v1/deploy`.
///
/// Every answer other than success closes the connection: a refusal may
/// come before the upload is read (another session runs, the request is
/// refused before its tar is accepted, the controller refused early), and
/// a client still sending a large upload would otherwise block until its
/// own time limit (minutes for 86 MB on a real run, 2026-10-08) before it
/// reads the answer.
pub async fn handle(state: Arc<EndpointState>, req: Request<Incoming>) -> Response<Full<Bytes>> {
    let mut resp = handle_request(state, req).await;
    if !resp.status().is_success() {
        resp.headers_mut().insert(
            http::header::CONNECTION,
            http::HeaderValue::from_static("close"),
        );
    }
    resp
}

/// The refusal while the gate is not open.
fn gate_refusal(state: &EndpointState) -> Response<Full<Bytes>> {
    if state.deploy_gate.is_closed() {
        api_error(StatusCode::CONFLICT, "deploy is closed for this boot")
    } else {
        api_error(StatusCode::CONFLICT, "another deploy session is running")
    }
}

async fn handle_request(
    state: Arc<EndpointState>,
    req: Request<Incoming>,
) -> Response<Full<Bytes>> {
    if !state.deploy_gate.is_open() {
        return gate_refusal(&state);
    }
    let status = match state.status().await {
        Ok(s) => s,
        Err(_) => return api_error(StatusCode::SERVICE_UNAVAILABLE, "attestd unavailable"),
    };
    if !status.deploy_open {
        return api_error(
            StatusCode::CONFLICT,
            format!("deploy is not open (phase {})", status.phase),
        );
    }
    let (mut parts, mut body) = req.into_parts();
    // Both headers are read with `text_header`: a header given more than
    // once is refused like a malformed one, never read by its first value.
    let Some(signed) = super::routes::text_header(&parts.headers, HDR_DEPLOY)
        .ok()
        .flatten()
        .and_then(|h| SignedDeployRequest::from_header(h).ok())
    else {
        return api_error(StatusCode::BAD_REQUEST, "missing or malformed x-vos-deploy");
    };
    let secrets = match super::routes::text_header(&parts.headers, HDR_SECRETS) {
        Ok(Some(h)) => DeploySecrets::from_header(h).ok().map(SecretsGuard::new),
        Ok(None) | Err(_) => None,
    };
    // Drop our reference to the header text now.
    parts.headers.remove(HDR_SECRETS);
    let header = |name: &str| parts.headers.get(name).and_then(|v| v.to_str().ok());
    let Some(secrets) = secrets else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "missing or malformed x-vos-secrets",
        );
    };
    let facts = match state.fresh_facts().await {
        Ok(f) => f,
        Err(_) => return api_error(StatusCode::SERVICE_UNAVAILABLE, "attestd unavailable"),
    };
    let plan =
        match crate::deploy_check::verify_deploy(&facts, &signed, &secrets, crate::now_unix()) {
            Ok(p) => p,
            Err(e) => return api_error(StatusCode::FORBIDDEN, format!("{e:#}")),
        };
    let chunked = parts.headers.contains_key(http::header::TRANSFER_ENCODING);
    if let Err(msg) = check_content_length(
        header(http::header::CONTENT_LENGTH.as_str()),
        chunked,
        plan.upload_len,
    ) {
        return api_error(StatusCode::BAD_REQUEST, msg);
    }
    // Every return (or cancellation) before the session task starts
    // reopens the gate: nothing was handed over.
    let Some(claim) = DeployClaim::acquire(&state) else {
        return gate_refusal(&state);
    };
    let stream = match UnixStream::connect(&state.config.controller_socket).await {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(error = %e, "controller socket unavailable");
            return api_error(StatusCode::SERVICE_UNAVAILABLE, "controller unavailable");
        }
    };
    let upload_len = plan.upload_len;
    log_accepted(&signed.request);

    let request = DeployHandoff {
        signed,
        secrets,
        endpoint_spki_sha256: state.identity.spki_sha256,
        plan,
    };
    let (chunk_tx, chunk_rx) = mpsc::channel::<Bytes>(8);
    let (ready_tx, ready_rx) = oneshot::channel::<()>();
    let (done_tx, mut done_rx) = oneshot::channel::<Result<DeployResponse, String>>();
    let (r, w) = stream.into_split();
    let http = HttpSide {
        chunks: chunk_rx,
        ready: ready_tx,
        done: done_tx,
    };
    tokio::spawn(session_task(
        r,
        w,
        claim,
        request,
        http,
        SessionTimeouts::DEFAULT,
    ));

    // The body is read once the controller asks for it, and only while
    // the session lasts.
    let upload = async {
        if upload_len == 0 {
            return true;
        }
        if ready_rx.await.is_err() {
            // The session ended before it asked for the upload.
            return false;
        }
        forward_body(&mut body, chunk_tx, upload_len).await
    };
    let (early, body_read) = tokio::select! {
        biased;
        read = upload => (None, read),
        done = &mut done_rx => (Some(done), false),
    };
    let done = match early {
        Some(done) => done,
        None => done_rx.await,
    };
    let mut resp = match done {
        Ok(Ok(resp)) => deploy_response(&resp),
        Ok(Err(e)) => api_error(StatusCode::BAD_GATEWAY, e),
        Err(_) => api_error(StatusCode::BAD_GATEWAY, "the controller session ended"),
    };
    if !body_read {
        // The rest of the upload stays unread: close the connection after
        // the answer.
        resp.headers_mut().insert(
            http::header::CONNECTION,
            http::HeaderValue::from_static("close"),
        );
    }
    resp
}

/// Streams the HTTP body to the session task (at most `upload_len`
/// bytes). True if the body was read to its end.
async fn forward_body(body: &mut Incoming, chunks: mpsc::Sender<Bytes>, upload_len: u64) -> bool {
    let mut sent: u64 = 0;
    loop {
        match body.frame().await {
            None => return true,
            Some(Err(e)) => {
                tracing::warn!(error = %e, "deploy upload interrupted");
                return false;
            }
            Some(Ok(frame)) => {
                let Ok(data) = frame.into_data() else {
                    continue;
                };
                sent = sent.saturating_add(data.len() as u64);
                if sent > upload_len {
                    tracing::warn!("deploy upload larger than the image's tar_size");
                    return false;
                }
                if chunks.send(data).await.is_err() {
                    // The session no longer takes the upload.
                    return false;
                }
            }
        }
    }
}

/// What the endpoint hands to the controller.
struct DeployHandoff {
    signed: SignedDeployRequest,
    secrets: SecretsGuard,
    endpoint_spki_sha256: vopenshell_protocol::Digest32,
    plan: AdmitPlan,
}

/// The session task's link to the HTTP request.
struct HttpSide {
    /// The upload, chunk by chunk.
    chunks: mpsc::Receiver<Bytes>,
    /// Signalled when the controller asks for the upload.
    ready: oneshot::Sender<()>,
    /// The outcome of the session.
    done: oneshot::Sender<Result<DeployResponse, String>>,
}

/// The session's waits that the endpoint bounds (the deployment itself,
/// after the image, takes as long as the controller needs).
#[derive(Debug, Clone, Copy)]
struct SessionTimeouts {
    /// [`ACCEPT_TIMEOUT`].
    accept: Duration,
    /// [`REFUSAL_TIMEOUT`].
    refusal: Duration,
}

impl SessionTimeouts {
    const DEFAULT: Self = Self {
        accept: ACCEPT_TIMEOUT,
        refusal: REFUSAL_TIMEOUT,
    };
}

/// The controller session; runs independently of the HTTP request and
/// owns the claim. Sends the outcome on `http.done` after it has closed
/// the connection and settled the gate.
async fn session_task<R, W>(
    r: R,
    mut w: W,
    mut claim: DeployClaim,
    request: DeployHandoff,
    http: HttpSide,
    timeouts: SessionTimeouts,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let HttpSide {
        chunks,
        ready,
        done: done_tx,
    } = http;
    let mut r = BufReader::new(r);
    let result = run_session(&mut r, &mut w, &mut claim, request, chunks, ready, timeouts).await;
    // Close the connection first: a controller still reading the image
    // sees its end.
    drop(r);
    drop(w);
    match result {
        Ok(resp) => {
            tracing::info!(ok = resp.ok, phase = %resp.phase, "deploy session finished");
            claim.settle(&resp);
            let _ = done_tx.send(Ok(resp));
        }
        Err(e) if claim.before_admit() => {
            // The controller cannot have recorded ADMIT: deploy reopens.
            tracing::warn!(error = %format!("{e:#}"), "controller session failed before ADMIT was possible");
            drop(claim);
            let _ = done_tx.send(Err(
                "the controller session failed before the deployment could be admitted".to_string(),
            ));
        }
        Err(e) => {
            // Without `Done` the outcome is unknown: deploy stays closed.
            tracing::error!(error = %format!("{e:#}"), "controller session failed; deploy stays closed");
            drop(claim);
            let _ = done_tx.send(Err("the controller session failed".to_string()));
        }
    }
}

/// How sending the image to the controller ended.
pub(crate) enum Sent {
    /// Every byte of the image was written.
    Complete,
    /// The image ended early (the reason, redacted, for the log).
    Incomplete(String),
}

/// One session on the controller connection: hands over the request,
/// sends the image while reading the controller's messages, then waits for
/// `Done`. Marks `claim` as soon as the controller could record ADMIT.
async fn run_session<R, W>(
    r: &mut R,
    w: &mut W,
    claim: &mut DeployClaim,
    request: DeployHandoff,
    mut chunks: mpsc::Receiver<Bytes>,
    ready_tx: oneshot::Sender<()>,
    timeouts: SessionTimeouts,
) -> anyhow::Result<DeployResponse>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let upload_len = request.plan.upload_len;
    // 1. The request line and the controller's first answer. Cancelling
    // the write on timeout zeroizes the line.
    let accept = async {
        write_deploy(
            &mut *w,
            &request.signed,
            &request.secrets,
            request.endpoint_spki_sha256,
        )
        .await?;
        // Zeroizes the secrets.
        drop(request);
        read_msg::<_, ControllerMessage>(&mut *r).await
    };
    let first = match tokio::time::timeout(timeouts.accept, accept).await {
        Ok(first) => first?,
        Err(_) => bail!("the controller did not take the deploy request in time"),
    };
    if !matches!(first, ControllerMessage::SendImage {}) {
        return answer_before_image(Ok(first), claim);
    }
    // 2. The image, while reading the controller's messages: a `Done`
    // before the image is complete ends the session.
    let next = read_msg::<_, ControllerMessage>(&mut *r);
    tokio::pin!(next);
    let _ = ready_tx.send(());
    let sent = tokio::select! {
        msg = &mut next => return answer_before_image(msg, claim),
        sent = forward_upload(&mut *w, &mut chunks, upload_len) => sent,
    };
    let msg = match sent {
        Sent::Complete => {
            // The controller may record ADMIT once it has read the whole
            // image.
            claim.admit_possible();
            w.flush().await?;
            next.await
        }
        Sent::Incomplete(why) => {
            tracing::warn!(reason = %why, "deploy image incomplete");
            // End the stream so that the controller sees the short image
            // at once and refuses the deploy.
            let _ = w.shutdown().await;
            return match tokio::time::timeout(timeouts.refusal, &mut next).await {
                Ok(msg) => answer_before_image(msg, claim),
                Err(_) => Err(anyhow!("{why}; the controller did not answer in time")),
            };
        }
    };
    // 3. The deployment: `Done`.
    match msg? {
        ControllerMessage::Done { response } => Ok(response),
        ControllerMessage::SendImage {} => bail!("unexpected send_image"),
    }
}

/// The controller's answer before it had the whole image. It cannot have
/// recorded ADMIT, so the answer must be a refusal (`Done` with
/// `ok: false`).
fn answer_before_image(
    msg: anyhow::Result<ControllerMessage>,
    claim: &mut DeployClaim,
) -> anyhow::Result<DeployResponse> {
    match msg? {
        ControllerMessage::Done { response } if !response.ok => Ok(response),
        ControllerMessage::Done { .. } => {
            // Contradicts the rule that lets deploy reopen: do not rely on
            // it.
            claim.admit_possible();
            bail!("the controller reported success before it had the whole image")
        }
        ControllerMessage::SendImage {} => bail!("unexpected send_image"),
    }
}

/// Writes the upload from `chunks` to the controller: exactly `upload_len`
/// bytes, or less if the HTTP side ends early or a write fails.
async fn forward_upload<W: AsyncWrite + Unpin>(
    w: &mut W,
    chunks: &mut mpsc::Receiver<Bytes>,
    upload_len: u64,
) -> Sent {
    let mut sent = 0u64;
    while sent < upload_len {
        let Some(data) = chunks.recv().await else {
            return Sent::Incomplete("the upload ended early".into());
        };
        let len = data.len() as u64;
        if len > upload_len - sent {
            return Sent::Incomplete("the upload is larger than the image's tar_size".into());
        }
        if let Err(e) = w.write_all(&data).await {
            return Sent::Incomplete(format!("writing the upload to the controller failed: {e}"));
        }
        sent += len;
    }
    Sent::Complete
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::write_msg;
    use tokio::io::AsyncReadExt as _;

    /// The accepted deploy's log line names the sandbox and the image
    /// source, never a secret.
    #[test]
    fn the_accepted_deploy_log_names_the_image_source() {
        use std::sync::Mutex;
        use vopenshell_protocol::AccessMode;
        #[derive(Clone, Default)]
        struct Captured(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Captured {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let logged = |req: &DeployRequest| {
            let captured = Captured::default();
            let writer = captured.clone();
            let subscriber = tracing_subscriber::fmt()
                .with_writer(move || writer.clone())
                .with_ansi(false)
                .finish();
            tracing::subscriber::with_default(subscriber, || log_accepted(req));
            String::from_utf8(captured.0.lock().unwrap().clone()).unwrap()
        };
        let line = logged(&crate::testing::sample_request(AccessMode::Restricted));
        assert!(
            line.contains("deploy accepted (upload)")
                && line.contains("sandbox=demo")
                && line.contains("tar_size=16"),
            "{line}"
        );
    }

    #[test]
    fn content_length_rules() {
        check_content_length(Some("16"), false, 16).unwrap();
        check_content_length(Some("0"), false, 0).unwrap();
        check_content_length(None, false, 0).unwrap();
        for (cl, chunked, len) in [
            (Some("15"), false, 16),
            (Some("17"), false, 16),
            (Some("x"), false, 16),
            (Some("-1"), false, 0),
            (None, false, 16),
            (None, true, 0),
            (Some("1"), false, 0),
        ] {
            assert!(
                check_content_length(cl, chunked, len).is_err(),
                "{cl:?} {chunked} {len}"
            );
        }
    }

    #[test]
    fn response_status() {
        let r = |ok, phase| DeployResponse {
            ok,
            phase,
            ledger_len: 8,
            error: None,
        };
        assert_eq!(deploy_status(&r(true, Phase::Closed)), StatusCode::OK);
        assert_eq!(
            deploy_status(&r(false, Phase::Faulted)),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(
            deploy_status(&r(false, Phase::GatewayReady)),
            StatusCode::CONFLICT
        );
        // A failure after ADMIT whose FAULT could not be recorded.
        assert_eq!(
            deploy_status(&r(false, Phase::ImageLoaded)),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    // ------------------------------------------------- whole HTTP sessions

    use std::sync::Mutex;

    use hyper_util::rt::TokioIo;
    use tokio::io::DuplexStream;
    use tokio::net::UnixListener;
    use vopenshell_protocol::endpoint_api::PATH_DEPLOY;
    use vopenshell_protocol::{AccessMode, EventKind};

    use crate::ipc::ControllerRequest;
    use crate::testing::{
        ENDPOINT_TOKEN, MockAttestd, MockState, TempDir, owner_key, push_deployment,
        sample_request, sign,
    };

    /// The sample request without providers (no secrets needed): one
    /// 16-byte upload.
    fn upload_request() -> DeployRequest {
        let mut req = sample_request(AccessMode::Restricted);
        req.providers.clear();
        req
    }

    /// An endpoint state at GATEWAY_READY against a mock attestd, and the
    /// controller socket for a fake controller.
    struct HttpFixture {
        _tmp: TempDir,
        mock: MockAttestd,
        state: Arc<EndpointState>,
        ctl: UnixListener,
    }

    async fn http_fixture() -> HttpFixture {
        let tmp = TempDir::new("ep-deploy");
        let mock = MockAttestd::start(tmp.path(), &owner_key(), AccessMode::Restricted);
        std::fs::write(tmp.path().join("endpoint.token"), ENDPOINT_TOKEN).unwrap();
        let config = crate::endpoint::tests::config(&tmp, &mock, "127.0.0.1:9".parse().unwrap());
        let (state, _listener) = crate::endpoint::start(config).await.unwrap();
        mock.gateway_ready();
        let ctl = UnixListener::bind(tmp.path().join("controller.sock")).unwrap();
        HttpFixture {
            _tmp: tmp,
            mock,
            state,
            ctl,
        }
    }

    /// A raw HTTP/1.1 `POST /v1/deploy` on an in-memory connection served
    /// by [`handle`]; the test sends the body part by part.
    struct RawDeploy {
        io: DuplexStream,
    }

    impl RawDeploy {
        async fn start(
            state: &Arc<EndpointState>,
            signed: &SignedDeployRequest,
            secrets: &DeploySecrets,
            content_length: u64,
        ) -> Self {
            let head = format!(
                "POST {PATH_DEPLOY} HTTP/1.1\r\nhost: vopenshell\r\n{HDR_DEPLOY}: {}\r\n{HDR_SECRETS}: {}\r\ncontent-length: {content_length}\r\n\r\n",
                signed.to_header().unwrap(),
                secrets.to_header().unwrap()
            );
            Self::with_head(state, &head).await
        }

        /// Sends `head` (request line and headers, as given) to [`handle`].
        async fn with_head(state: &Arc<EndpointState>, head: &str) -> Self {
            let (mut io, server) = tokio::io::duplex(1 << 20);
            let state = state.clone();
            let svc = hyper::service::service_fn(move |req| {
                let state = state.clone();
                async move { Ok::<_, std::convert::Infallible>(handle(state, req).await) }
            });
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(server), svc)
                    .await;
            });
            io.write_all(head.as_bytes()).await.unwrap();
            Self { io }
        }

        /// Sends a part of the body (the endpoint may have stopped reading).
        async fn send(&mut self, part: &[u8]) -> std::io::Result<()> {
            self.io.write_all(part).await
        }

        /// Reads the response: status, lowercase headers, body.
        async fn response(&mut self) -> (u16, Vec<(String, String)>, Vec<u8>) {
            let read = async {
                let mut buf = Vec::new();
                let head_end = loop {
                    if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break i;
                    }
                    let mut chunk = [0u8; 4096];
                    let n = self.io.read(&mut chunk).await.unwrap();
                    assert!(n > 0, "connection closed before the response");
                    buf.extend_from_slice(&chunk[..n]);
                };
                let head = String::from_utf8(buf[..head_end].to_vec()).unwrap();
                let mut lines = head.split("\r\n");
                let status: u16 = lines
                    .next()
                    .unwrap()
                    .split(' ')
                    .nth(1)
                    .unwrap()
                    .parse()
                    .unwrap();
                let headers: Vec<(String, String)> = lines
                    .map(|l| {
                        let (k, v) = l.split_once(':').unwrap();
                        (k.trim().to_ascii_lowercase(), v.trim().to_string())
                    })
                    .collect();
                let len: usize = headers
                    .iter()
                    .find(|(k, _)| k == "content-length")
                    .map(|(_, v)| v.parse().unwrap())
                    .unwrap();
                let mut body = buf[head_end + 4..].to_vec();
                while body.len() < len {
                    let mut chunk = [0u8; 4096];
                    let n = self.io.read(&mut chunk).await.unwrap();
                    assert!(n > 0, "connection closed inside the response body");
                    body.extend_from_slice(&chunk[..n]);
                }
                (status, headers, body)
            };
            tokio::time::timeout(Duration::from_secs(10), read)
                .await
                .expect("no response in time")
        }
    }

    fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
        headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    /// A controller session that refuses the deploy after `read` bytes of
    /// the image, as the controller does when the image fails a check:
    /// it answers `Done{ok: false}` and ends the session without reading
    /// the rest. Returns the bytes it read.
    async fn refuse_after(
        ctl: &UnixListener,
        state: &Arc<Mutex<MockState>>,
        read: usize,
    ) -> Vec<u8> {
        let (s, _) = ctl.accept().await.unwrap();
        let (r, mut w) = s.into_split();
        let mut r = BufReader::new(r);
        let _: ControllerRequest = read_msg(&mut r).await.unwrap();
        write_msg(&mut w, &ControllerMessage::SendImage {})
            .await
            .unwrap();
        let mut seen = vec![0u8; read];
        r.read_exact(&mut seen).await.unwrap();
        let (ledger_len, phase) = {
            let st = state.lock().unwrap();
            (st.events.len() as u64, st.tracker.phase())
        };
        write_msg(
            &mut w,
            &ControllerMessage::Done {
                response: DeployResponse {
                    ok: false,
                    phase,
                    ledger_len,
                    error: Some("the uploaded tar does not match the request's tar_sha256".into()),
                },
            },
        )
        .await
        .unwrap();
        seen
    }

    /// A controller session that reads the whole upload, records the
    /// deployment in the mock ledger and reports success.
    async fn deploy_session(
        ctl: &UnixListener,
        state: &Arc<Mutex<MockState>>,
        req: &DeployRequest,
        upload_len: usize,
    ) -> Vec<u8> {
        let (s, _) = ctl.accept().await.unwrap();
        let (r, mut w) = s.into_split();
        let mut r = BufReader::new(r);
        let _: ControllerRequest = read_msg(&mut r).await.unwrap();
        write_msg(&mut w, &ControllerMessage::SendImage {})
            .await
            .unwrap();
        let mut upload = vec![0u8; upload_len];
        r.read_exact(&mut upload).await.unwrap();
        push_deployment(state, req);
        let ledger_len = state.lock().unwrap().events.len() as u64;
        write_msg(
            &mut w,
            &ControllerMessage::Done {
                response: DeployResponse {
                    ok: true,
                    phase: Phase::Closed,
                    ledger_len,
                    error: None,
                },
            },
        )
        .await
        .unwrap();
        upload
    }

    /// Regression (real-hardware run, 2026-10-08): a refusal before the
    /// upload is read (another session runs; a request signed by another
    /// key) answers at once and closes the connection, without the client
    /// sending any of its upload. Before, the connection stayed open and a
    /// client uploading 86 MB blocked for minutes before reading the 409.
    #[tokio::test]
    async fn refusals_before_the_upload_close_the_connection() {
        let fx = http_fixture().await;
        let req = upload_request();
        let secrets = DeploySecrets::default();
        let kinds_before = fx.mock.kinds();
        let cases = [
            (
                sign(req.clone(), &owner_key()),
                true,
                409,
                "another deploy session",
            ),
            (
                sign(req.clone(), &crate::testing::other_key()),
                false,
                403,
                "",
            ),
        ];
        for (signed, busy, want, needle) in cases {
            let held = busy.then(|| DeployClaim::acquire(&fx.state).unwrap());
            // A large upload is announced but never sent.
            let mut client = RawDeploy::start(&fx.state, &signed, &secrets, 64 << 20).await;
            let (status, headers, body) = client.response().await;
            let text = String::from_utf8_lossy(&body).into_owned();
            assert_eq!(status, want, "{text}");
            assert!(text.contains(needle), "{text}");
            assert_eq!(header(&headers, "connection"), Some("close"), "{text}");
            // The server ends the connection after the answer.
            let mut rest = [0u8; 64];
            let n = tokio::time::timeout(Duration::from_secs(5), client.io.read(&mut rest))
                .await
                .expect("the connection stays open")
                .unwrap_or(0);
            assert_eq!(n, 0, "unexpected bytes after the answer");
            drop(held);
        }
        assert!(fx.state.deploy_gate.is_open());
        // Nothing was recorded.
        assert_eq!(fx.mock.kinds(), kinds_before);
    }

    /// Regression: the controller refuses the deploy before it has read the
    /// whole upload and ends the session while the client is still
    /// uploading. The endpoint answers with the refusal, stops reading the
    /// upload, records nothing and reopens deploy; a retry of the same
    /// request then succeeds and closes deploy for the boot.
    #[tokio::test]
    async fn early_refusal_reopens_deploy_and_retry_succeeds() {
        let fx = http_fixture().await;
        let req = upload_request();
        let signed = sign(req.clone(), &owner_key());
        let secrets = DeploySecrets::default();
        let kinds_before = fx.mock.kinds();
        assert_eq!(kinds_before.last(), Some(&EventKind::GatewayReady));

        let mock_state = fx.mock.state.clone();
        let ctl = fx.ctl;
        let controller = tokio::spawn(async move {
            let seen = refuse_after(&ctl, &mock_state, 8).await;
            (ctl, seen)
        });
        let mut client = RawDeploy::start(&fx.state, &signed, &secrets, 16).await;
        client.send(&[0xaa; 8]).await.unwrap();
        // The controller refused the deploy and closed the session.
        let (ctl, seen) = tokio::time::timeout(Duration::from_secs(10), controller)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(seen, vec![0xaa; 8]);
        // The client goes on with the rest of the tar.
        let _ = client.send(&[0xbb; 8]).await;
        let (status, headers, body) = client.response().await;
        assert_eq!(status, 409, "{}", String::from_utf8_lossy(&body));
        let resp: DeployResponse = serde_json::from_slice(&body).unwrap();
        assert!(!resp.ok);
        assert_eq!(resp.phase, Phase::GatewayReady);
        assert!(
            resp.error
                .as_deref()
                .unwrap_or("")
                .contains("does not match"),
            "{resp:?}"
        );
        // The rest of the upload is not read: the connection closes.
        assert_eq!(header(&headers, "connection"), Some("close"));
        // Nothing was recorded and deploy reopened.
        assert_eq!(fx.mock.kinds(), kinds_before);
        assert!(fx.state.deploy_gate.is_open());
        assert!(fx.mock.tracker().deploy_open());

        // A retry of the same request is accepted and closed.
        let mock_state = fx.mock.state.clone();
        let closed_req = req.clone();
        let controller = tokio::spawn(async move {
            let seen = deploy_session(&ctl, &mock_state, &closed_req, 16).await;
            (ctl, seen)
        });
        let mut client = RawDeploy::start(&fx.state, &signed, &secrets, 16).await;
        client.send(&[0xaa; 8]).await.unwrap();
        client.send(&[0xbb; 8]).await.unwrap();
        let (status, _, body) = client.response().await;
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
        let resp: DeployResponse = serde_json::from_slice(&body).unwrap();
        assert!(resp.ok);
        assert_eq!((resp.phase, resp.ledger_len), (Phase::Closed, 8));
        let (ctl, upload) = tokio::time::timeout(Duration::from_secs(10), controller)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&upload[..8], &[0xaa; 8]);
        assert_eq!(&upload[8..], &[0xbb; 8]);
        // One deployment per boot: deploy is closed.
        assert!(fx.state.deploy_gate.is_closed());
        assert!(!fx.mock.tracker().deploy_open());
        let mut client = RawDeploy::start(&fx.state, &signed, &secrets, 16).await;
        let (status, _, body) = client.response().await;
        let text = String::from_utf8_lossy(&body);
        assert_eq!(status, 409, "{text}");
        assert!(text.contains("deploy is closed for this boot"), "{text}");
        assert!(
            tokio::time::timeout(Duration::from_millis(50), ctl.accept())
                .await
                .is_err(),
            "the controller was contacted"
        );
    }

    /// Regression: `x-vos-deploy` or `x-vos-secrets` given twice is
    /// refused with 400 before the controller is contacted, even when both
    /// copies are the same valid value (the endpoint used to read the
    /// first one and ignore the rest). A malformed or absent secrets
    /// header is refused too. The well-formed request is then accepted.
    #[tokio::test]
    async fn repeated_deploy_headers_are_refused() {
        let fx = http_fixture().await;
        let req = upload_request();
        let signed = sign(req.clone(), &owner_key());
        let secrets = DeploySecrets::default();
        let d = signed.to_header().unwrap();
        let d = d.as_str();
        let sec = secrets.to_header().unwrap();
        let sec = sec.as_str();
        let kinds_before = fx.mock.kinds();
        let head = |lines: &[(&str, &str)]| {
            let mut h = format!("POST {PATH_DEPLOY} HTTP/1.1\r\nhost: vopenshell\r\n");
            for (k, v) in lines {
                h.push_str(&format!("{k}: {v}\r\n"));
            }
            h.push_str("content-length: 16\r\n\r\n");
            h
        };
        // (case, header lines, the header the refusal names)
        type Case<'a> = (&'a str, Vec<(&'a str, &'a str)>, &'a str);
        let cases: [Case<'_>; 4] = [
            (
                "deploy twice",
                vec![(HDR_DEPLOY, d), (HDR_DEPLOY, d), (HDR_SECRETS, sec)],
                "x-vos-deploy",
            ),
            (
                "secrets twice",
                vec![(HDR_DEPLOY, d), (HDR_SECRETS, sec), (HDR_SECRETS, sec)],
                "x-vos-secrets",
            ),
            (
                "secrets malformed",
                vec![(HDR_DEPLOY, d), (HDR_SECRETS, "not base64!")],
                "x-vos-secrets",
            ),
            ("secrets absent", vec![(HDR_DEPLOY, d)], "x-vos-secrets"),
        ];
        for (what, lines, named) in cases {
            let mut client = RawDeploy::with_head(&fx.state, &head(&lines)).await;
            let (status, _, body) = client.response().await;
            let text = String::from_utf8_lossy(&body);
            assert_eq!(status, 400, "{what}: {text}");
            assert!(text.contains(named), "{what}: {text}");
            assert!(
                tokio::time::timeout(Duration::from_millis(50), fx.ctl.accept())
                    .await
                    .is_err(),
                "{what}: the controller was contacted"
            );
            assert_eq!(fx.mock.kinds(), kinds_before, "{what}");
            assert!(fx.state.deploy_gate.is_open(), "{what}");
        }

        // The same request with each header once is accepted and closed.
        let mock_state = fx.mock.state.clone();
        let ctl = fx.ctl;
        let controller =
            tokio::spawn(async move { deploy_session(&ctl, &mock_state, &req, 16).await });
        let mut client = RawDeploy::start(&fx.state, &signed, &secrets, 16).await;
        client.send(&[0xaa; 16]).await.unwrap();
        let (status, _, body) = client.response().await;
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
        tokio::time::timeout(Duration::from_secs(10), controller)
            .await
            .unwrap()
            .unwrap();
        assert!(fx.mock.tracker().is_closed());
    }

    // ------------------------------------------------ session error paths

    use tokio::io::{ReadHalf, WriteHalf};
    use vopenshell_protocol::Digest32;

    use crate::testing::LedgerBuilder;

    /// An endpoint state for the session task alone (it never calls
    /// attestd).
    fn bare_state() -> Arc<EndpointState> {
        Arc::new(EndpointState::new(
            crate::endpoint::EndpointConfig {
                listen: "127.0.0.1:0".parse().unwrap(),
                attestd_socket: "/nonexistent/attestd.sock".into(),
                token_file: "/nonexistent/endpoint.token".into(),
                controller_socket: "/nonexistent/controller.sock".into(),
                gateway_addr: "127.0.0.1:9".parse().unwrap(),
                owner_key_timeout: Duration::from_secs(1),
                limits: crate::endpoint::EndpointLimits::default(),
            },
            crate::endpoint::tls::EndpointIdentity::generate().unwrap(),
            crate::attestd_client::AttestdClient::with_token("/nonexistent/attestd.sock", "token"),
            LedgerBuilder::new(AccessMode::Restricted).facts(),
        ))
    }

    /// Short waits, for the tests of the timeout paths.
    const SHORT: SessionTimeouts = SessionTimeouts {
        accept: Duration::from_millis(200),
        refusal: Duration::from_millis(200),
    };

    /// Waits that a test never reaches.
    const LONG: SessionTimeouts = SessionTimeouts {
        accept: Duration::from_secs(30),
        refusal: Duration::from_secs(30),
    };

    /// A ledger at GATEWAY_READY.
    fn at_gateway_ready() -> LedgerBuilder {
        let mut l = LedgerBuilder::new(AccessMode::Restricted);
        l.gateway_ready();
        l
    }

    fn done(ok: bool, phase: Phase) -> ControllerMessage {
        ControllerMessage::Done {
            response: DeployResponse {
                ok,
                phase,
                ledger_len: 4,
                error: (!ok).then(|| "refused".to_string()),
            },
        }
    }

    fn refusal() -> ControllerMessage {
        done(false, Phase::GatewayReady)
    }

    /// The controller's side of a session under test.
    struct Ctl {
        r: BufReader<ReadHalf<tokio::io::DuplexStream>>,
        w: WriteHalf<tokio::io::DuplexStream>,
    }

    impl Ctl {
        async fn request(&mut self) {
            let _: ControllerRequest = read_msg(&mut self.r).await.unwrap();
        }

        async fn send(&mut self, msg: ControllerMessage) {
            write_msg(&mut self.w, &msg).await.unwrap();
        }

        async fn upload(&mut self, n: usize) -> Vec<u8> {
            let mut buf = vec![0u8; n];
            self.r.read_exact(&mut buf).await.unwrap();
            buf
        }
    }

    /// What a session ended with: its outcome, whether the upload was
    /// asked for, and whether the gate is open and closed.
    struct Outcome {
        done: Result<DeployResponse, String>,
        asked: bool,
        open: bool,
        closed: bool,
    }

    /// A session task on an in-memory connection.
    struct Running {
        state: Arc<EndpointState>,
        chunks: Option<mpsc::Sender<Bytes>>,
        ready: oneshot::Receiver<()>,
        done: oneshot::Receiver<Result<DeployResponse, String>>,
    }

    impl Running {
        /// Starts a session for `req` (signed by the owner, checked against
        /// `ledger`).
        fn start(
            ledger: &LedgerBuilder,
            req: DeployRequest,
            timeouts: SessionTimeouts,
        ) -> (Self, Ctl) {
            let state = bare_state();
            let claim = DeployClaim::acquire(&state).unwrap();
            let signed = sign(req, &owner_key());
            let secrets = SecretsGuard::default();
            let plan = crate::deploy_check::verify_deploy(
                &ledger.facts(),
                &signed,
                &secrets,
                crate::now_unix(),
            )
            .unwrap();
            let request = DeployHandoff {
                signed,
                secrets,
                endpoint_spki_sha256: Digest32([5; 32]),
                plan,
            };
            let (endpoint_io, controller_io) = tokio::io::duplex(1 << 16);
            let (er, ew) = tokio::io::split(endpoint_io);
            let (cr, cw) = tokio::io::split(controller_io);
            let (chunk_tx, chunk_rx) = mpsc::channel(8);
            let (ready_tx, ready) = oneshot::channel();
            let (done_tx, done) = oneshot::channel();
            let http = HttpSide {
                chunks: chunk_rx,
                ready: ready_tx,
                done: done_tx,
            };
            tokio::spawn(session_task(er, ew, claim, request, http, timeouts));
            (
                Self {
                    state,
                    chunks: Some(chunk_tx),
                    ready,
                    done,
                },
                Ctl {
                    r: BufReader::new(cr),
                    w: cw,
                },
            )
        }

        /// Sends a part of the upload (the session may have stopped
        /// taking it).
        async fn send(&self, part: &[u8]) {
            if let Some(tx) = &self.chunks {
                let _ = tx.send(Bytes::copy_from_slice(part)).await;
            }
        }

        /// The HTTP side ends the upload.
        fn end_upload(&mut self) {
            self.chunks = None;
        }

        async fn outcome(mut self) -> Outcome {
            let done = tokio::time::timeout(Duration::from_secs(10), self.done)
                .await
                .expect("the session did not end")
                .expect("the session sent no outcome");
            Outcome {
                done,
                asked: self.ready.try_recv().is_ok(),
                open: self.state.deploy_gate.is_open(),
                closed: self.state.deploy_gate.is_closed(),
            }
        }
    }

    #[test]
    fn gate_rules() {
        let state = bare_state();
        let gate = &state.deploy_gate;
        let resp = |ok, phase| DeployResponse {
            ok,
            phase,
            ledger_len: 4,
            error: None,
        };
        // One session at a time; dropping a claim before ADMIT is possible
        // reopens the gate (every early return of the handler).
        let a = DeployClaim::acquire(&state).unwrap();
        assert!(!gate.is_open() && !gate.is_closed());
        assert!(DeployClaim::acquire(&state).is_none());
        drop(a);
        assert!(gate.is_open());
        // A refusal before ADMIT reopens it, also after ADMIT was possible.
        let mut b = DeployClaim::acquire(&state).unwrap();
        b.admit_possible();
        b.settle(&resp(false, Phase::GatewayReady));
        assert!(gate.is_open());
        // Success, a FAULT or an unknown outcome close it for the boot.
        for (ok, phase) in [
            (true, Phase::Closed),
            (false, Phase::Faulted),
            (false, Phase::Empty),
        ] {
            let c = DeployClaim::acquire(&state).unwrap();
            c.settle(&resp(ok, phase));
            assert!(gate.is_closed(), "{ok} {phase}");
            assert!(DeployClaim::acquire(&state).is_none());
            gate.0.store(GATE_OPEN, Ordering::SeqCst);
        }
        let mut d = DeployClaim::acquire(&state).unwrap();
        d.admit_possible();
        assert!(!d.before_admit());
        drop(d);
        assert!(gate.is_closed());
    }

    /// The controller refuses before asking for the image.
    #[tokio::test]
    async fn refusal_before_the_image_reopens() {
        let (run, mut ctl) = Running::start(&at_gateway_ready(), upload_request(), LONG);
        ctl.request().await;
        ctl.send(refusal()).await;
        let o = run.outcome().await;
        assert!(!o.done.unwrap().ok);
        assert!(!o.asked && o.open);
    }

    /// The controller does not answer the request in time.
    #[tokio::test]
    async fn silent_controller_times_out_and_reopens() {
        let (run, mut ctl) = Running::start(&at_gateway_ready(), upload_request(), SHORT);
        ctl.request().await;
        let o = run.outcome().await;
        assert!(
            o.done
                .unwrap_err()
                .contains("before the deployment could be admitted")
        );
        assert!(!o.asked && o.open);
        // The endpoint closed the connection.
        assert!(crate::ipc::read_line(&mut ctl.r).await.unwrap().is_none());
    }

    /// The request line never reaches the controller.
    #[tokio::test]
    async fn undelivered_request_reopens() {
        let (run, ctl) = Running::start(&at_gateway_ready(), upload_request(), LONG);
        drop(ctl);
        let o = run.outcome().await;
        assert!(o.done.is_err());
        assert!(o.open);
    }

    /// The controller ends the session without `Done` during the upload.
    #[tokio::test]
    async fn controller_gone_during_upload_reopens() {
        let (run, mut ctl) = Running::start(&at_gateway_ready(), upload_request(), LONG);
        ctl.request().await;
        ctl.send(ControllerMessage::SendImage {}).await;
        run.send(&[1; 8]).await;
        assert_eq!(ctl.upload(8).await, vec![1; 8]);
        drop(ctl);
        run.send(&[2; 8]).await;
        let o = run.outcome().await;
        assert!(o.done.is_err());
        assert!(o.asked && o.open);
    }

    /// The HTTP side ends the upload early: the endpoint ends the stream
    /// and relays the controller's refusal.
    #[tokio::test]
    async fn short_upload_relays_the_refusal() {
        let (mut run, mut ctl) = Running::start(&at_gateway_ready(), upload_request(), LONG);
        ctl.request().await;
        ctl.send(ControllerMessage::SendImage {}).await;
        run.send(&[1; 8]).await;
        run.end_upload();
        let mut upload = Vec::new();
        ctl.r.read_to_end(&mut upload).await.unwrap();
        assert_eq!(upload, vec![1; 8]);
        ctl.send(refusal()).await;
        let o = run.outcome().await;
        assert!(!o.done.unwrap().ok);
        assert!(o.open);
    }

    /// A short upload that the controller does not answer.
    #[tokio::test]
    async fn short_upload_without_answer_reopens() {
        let (mut run, mut ctl) = Running::start(&at_gateway_ready(), upload_request(), SHORT);
        ctl.request().await;
        ctl.send(ControllerMessage::SendImage {}).await;
        run.end_upload();
        let o = run.outcome().await;
        assert!(
            o.done
                .unwrap_err()
                .contains("before the deployment could be admitted")
        );
        assert!(o.open);
        drop(ctl);
    }

    /// Success reported before the whole upload contradicts the protocol:
    /// deploy is closed for the boot.
    #[tokio::test]
    async fn early_success_closes_deploy() {
        let (run, mut ctl) = Running::start(&at_gateway_ready(), upload_request(), LONG);
        ctl.request().await;
        ctl.send(ControllerMessage::SendImage {}).await;
        run.send(&[1; 8]).await;
        ctl.upload(8).await;
        ctl.send(done(true, Phase::Closed)).await;
        let o = run.outcome().await;
        assert_eq!(o.done.unwrap_err(), "the controller session failed");
        assert!(o.closed);
    }

    /// After the whole upload the controller may have recorded ADMIT: a
    /// session that breaks without `Done` closes deploy for the boot.
    #[tokio::test]
    async fn failure_after_the_upload_closes_deploy() {
        let (run, mut ctl) = Running::start(&at_gateway_ready(), upload_request(), LONG);
        ctl.request().await;
        ctl.send(ControllerMessage::SendImage {}).await;
        run.send(&[1; 8]).await;
        run.send(&[2; 8]).await;
        ctl.upload(16).await;
        drop(ctl);
        let o = run.outcome().await;
        assert_eq!(o.done.unwrap_err(), "the controller session failed");
        assert!(o.closed);
    }

    /// A FAULT after ADMIT closes deploy; the closed deployment too.
    #[tokio::test]
    async fn fault_and_success_close_deploy() {
        for (ok, phase) in [(false, Phase::Faulted), (true, Phase::Closed)] {
            let (run, mut ctl) = Running::start(&at_gateway_ready(), upload_request(), LONG);
            ctl.request().await;
            ctl.send(ControllerMessage::SendImage {}).await;
            run.send(&[1; 16]).await;
            ctl.upload(16).await;
            ctl.send(done(ok, phase)).await;
            let o = run.outcome().await;
            assert_eq!(o.done.unwrap().ok, ok);
            assert!(o.asked && o.closed, "{phase}");
        }
    }
}
