// SPDX-License-Identifier: Apache-2.0

//! Building, signing and uploading the boot's one deployment, and the
//! whole owner flow ([`run_deploy`]):
//!
//! 1. check the plan locally: names and limits (`DeployRequest::validate`
//!    on a template), the sandbox policy with
//!    `vopenshell-policy-check` (the rules the controller applies before
//!    ADMIT and the verifier in `policy.effective`, and the Landlock path
//!    rules over the policy text), and the expectations the plan alone
//!    decides; hash the image tar;
//! 2. appraise at stage pre-deploy with the owner's own public key as the
//!    expected OWNER_KEY and only the trust settings of the local policy
//!    ([`pre_deploy_policy`]). Then re-check explicitly on the verified
//!    ledger that it records this owner key and access mode, that deploy
//!    is open and that it has no ADMIT ([`check_before_deploy`]);
//! 3. build the request (version 5) bound to the appraised boot, sign it,
//!    compare its digest with the caller's pin if any
//!    ([`check_deploy_pin`]), and run the shared pre-ADMIT check
//!    (`admit_check`) against the verified ledger, so a request the caller
//!    did not expect, or one the CVM would refuse, is not sent;
//! 4. save the local record, then upload request, secrets and the body
//!    (the image tar) over the appraised channel. The upload is given up if the connection takes none of its
//!    bytes for [`UPLOAD_STALL_TIMEOUT`], and the answer is waited for
//!    [`DEPLOY_TIMEOUT`] after the last byte, however long the upload
//!    took;
//! 5. report the endpoint's own refusal (HTTP 4xx without a deploy
//!    response, such as another session running) at once, as
//!    [`EndpointRefusal`], without claiming that nothing was recorded: an
//!    identical signed request may be admitted by another attempt. If the
//!    answer is lost or comes before the deployment settled, poll
//!    `/v1/status` until CLOSED, a FAULT, or it is clear nothing was
//!    recorded (refused before admission: deploy is open again);
//! 6. appraise again at stage deployed, requiring ADMIT to be exactly this
//!    request (digest and policy YAML; an explicit pin is kept as the
//!    caller gave it) and the deployment CLOSED. Deploy success is reported
//!    only then.
//!
//! The signed request names its boot, and a boot admits one ADMIT, so it
//! is valid for exactly the appraised boot: once any deployment is
//! admitted, the CVM refuses it before ADMIT and records nothing. Secrets
//! travel only after step 2 passed, only to the key bound in the evidence,
//! and are never logged.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};
use http_body_util::BodyExt as _;
use hyper::body::{Frame, SizeHint};
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt as _, ReadBuf};
use vopenshell_protocol::deploy::{ImageSource as RequestImage, MAX_IMAGE_BYTES};
use vopenshell_protocol::endpoint_api::{
    DeployResponse, EndpointStatus, HDR_DEPLOY, HDR_SECRETS, PATH_DEPLOY, PATH_STATUS,
};
use vopenshell_protocol::{
    AccessMode, Base64Bytes, BootId, Claim, ClaimTree, DeployRequest, DeploySecrets, Digest32,
    Phase, ProviderRef, SandboxSpec, SignedDeployRequest, admit_check, deploy_signing_message,
};
use vopenshell_verifier::{LocalPolicy, Stage};
use zeroize::{Zeroize as _, Zeroizing};

use crate::conn::{AttestedConnection, BoxError, ReqBody, empty_body};
use crate::state::{DeploymentRecord, StateDir, now_unix};
use crate::verify::{VerifiedSession, VerifyOptions, deployment_text, verify_on};

/// How long the endpoint may take to answer an upload once its last byte
/// was handed to the connection (the deployment: docker load,
/// sandbox creation, read-back and the closing step) before the client
/// falls back to polling. The upload itself is not bounded by this, only
/// by [`UPLOAD_STALL_TIMEOUT`].
pub const DEPLOY_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// How long an upload may go without the connection taking any of its
/// bytes before the client gives up on it. The endpoint reads none of the
/// tar until the controller has checked the request (it allows the
/// controller 5 minutes for that), and the controller allows 2 minutes
/// between reads, so a live upload does not stall this long.
pub const UPLOAD_STALL_TIMEOUT: Duration = Duration::from_secs(10 * 60);
/// Total time to wait for the deployment to settle (CLOSED or FAULT).
pub const SETTLE_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// Status poll interval.
pub const POLL_INTERVAL: Duration = Duration::from_secs(3);
/// Claim ID added when the final evidence is for another boot.
pub const CLAIM_DEPLOY_BOOT: &str = "client.deploy_boot";

const SMALL_RESPONSE: usize = 64 * 1024;
const READ_CHUNK: usize = 256 * 1024;

/// How often a running upload reports its progress.
const UPLOAD_PROGRESS_EVERY: Duration = Duration::from_secs(10);

/// Hashes an image tar (SHA-256 and size). Refuses empty files and files
/// over [`MAX_IMAGE_BYTES`].
pub async fn hash_tar(path: &Path) -> anyhow::Result<HashedTar> {
    let mut f = tokio::fs::File::open(path)
        .await
        .map_err(|e| anyhow::anyhow!("cannot open {}: {e}", path.display()))?;
    let len = f.metadata().await?.len();
    anyhow::ensure!(len > 0, "{} is empty", path.display());
    anyhow::ensure!(
        len <= MAX_IMAGE_BYTES,
        "{} is {len} bytes; the image limit is {MAX_IMAGE_BYTES}",
        path.display()
    );
    let mut h = Sha256::new();
    let mut buf = vec![0u8; READ_CHUNK];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        total += n as u64;
        anyhow::ensure!(
            total <= MAX_IMAGE_BYTES,
            "{} grew past the image limit",
            path.display()
        );
        h.update(&buf[..n]);
    }
    anyhow::ensure!(
        total == len,
        "{} changed size while hashing",
        path.display()
    );
    Ok(HashedTar {
        path: path.to_path_buf(),
        tar_sha256: Digest32(h.finalize().into()),
        tar_size: total,
    })
}

/// Signs a validated request with the owner key (and checks the signature
/// with `verify_strict`).
pub fn sign_request(
    request: DeployRequest,
    key: &SigningKey,
) -> anyhow::Result<SignedDeployRequest> {
    request.validate()?;
    let msg = deploy_signing_message(&request)?;
    let sig = key.sign(&msg);
    key.verifying_key()
        .verify_strict(&msg, &sig)
        .map_err(|e| anyhow::anyhow!("self-check of the deploy signature failed: {e}"))?;
    Ok(SignedDeployRequest {
        request,
        signature_b64: Base64Bytes::new(sig.to_bytes().to_vec()),
    })
}

/// Checks a deploy signature against a raw owner key (`verify_strict`,
/// canonical non-weak key).
pub fn verify_signed_request(signed: &SignedDeployRequest, owner: &[u8; 32]) -> anyhow::Result<()> {
    vopenshell_protocol::keys::verify_signature(
        "deploy signature",
        owner,
        &deploy_signing_message(&signed.request)?,
        signed.signature_b64.as_slice(),
    )
    .map_err(|_| anyhow::anyhow!("the deploy signature does not verify with OWNER_KEY"))
}

/// Where the plan's image comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImageSource {
    /// A `docker save` tar, uploaded over the attested channel.
    Tar {
        /// The tar.
        path: PathBuf,
    },
}

/// An image tar after hashing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashedTar {
    /// The tar.
    pub path: PathBuf,
    /// SHA-256 of the tar.
    pub tar_sha256: Digest32,
    /// Tar size.
    pub tar_size: u64,
}

impl HashedTar {
    /// The request's image entry for this tar.
    pub fn source(&self) -> RequestImage {
        RequestImage::Upload {
            tar_sha256: self.tar_sha256,
            tar_size: self.tar_size,
        }
    }
}

/// The `x-vos-secrets` part of the upload: provider credentials.
pub fn deploy_secrets(credentials: &BTreeMap<String, BTreeMap<String, String>>) -> DeploySecrets {
    DeploySecrets {
        provider_credentials: credentials.clone(),
    }
}

/// The checks the owner relies on before signing, re-done explicitly on
/// the verified ledger on top of the appraisal: PASS at stage pre-deploy
/// with the channel bound; OWNER_KEY equal to the local key; the access
/// mode as planned; deploy open and no ADMIT (one deployment per boot).
pub fn check_before_deploy(
    session: &VerifiedSession,
    owner: &VerifyingKey,
    plan: &DeployPlan,
) -> anyhow::Result<()> {
    session.require_usable(Stage::PreDeploy)?;
    let t = session.verified_tracker()?;
    anyhow::ensure!(
        t.owner_pubkey() == Some(owner.to_bytes()),
        "the ledger's OWNER_KEY is not this owner key"
    );
    let access = t
        .access()
        .ok_or_else(|| anyhow::anyhow!("the ledger records no access mode"))?;
    anyhow::ensure!(
        access == plan.access,
        "the ledger's access mode is {access}, the deployment's is {}",
        plan.access
    );
    anyhow::ensure!(
        t.deploy_open() && t.admit().is_none(),
        "the boot does not accept a deployment ({}); a new deployment needs a reboot",
        deployment_text(t)
    );
    Ok(())
}

/// A request body that streams the image tar from disk, stopping at its
/// declared size, and fails (aborting the request) if the tar ends early
/// or its bytes do not hash to the value that was signed.
struct TarBody {
    file: tokio::fs::File,
    remaining: u64,
    hasher: Sha256,
    expected: Digest32,
    buf: Box<[u8]>,
    /// Progress messages (every [`UPLOAD_PROGRESS_EVERY`] and at the end).
    progress: Option<UploadProgress>,
}

/// Where an upload sends its progress messages, and its byte counts.
struct UploadProgress {
    tx: tokio::sync::mpsc::UnboundedSender<String>,
    total: u64,
    last: Instant,
}

impl TarBody {
    fn new(
        file: tokio::fs::File,
        len: u64,
        expected: Digest32,
        chunk: usize,
        progress: Option<tokio::sync::mpsc::UnboundedSender<String>>,
    ) -> Self {
        Self {
            file,
            remaining: len,
            hasher: Sha256::new(),
            expected,
            buf: vec![0u8; chunk].into_boxed_slice(),
            progress: progress.map(|tx| UploadProgress {
                tx,
                total: len,
                last: Instant::now(),
            }),
        }
    }

    /// Reports the bytes sent so far, at most every
    /// [`UPLOAD_PROGRESS_EVERY`], and once when every byte is sent.
    fn report(&mut self) {
        let Some(p) = &mut self.progress else {
            return;
        };
        let sent = p.total - self.remaining;
        let mib = |b: u64| b as f64 / (1024.0 * 1024.0);
        if self.remaining == 0 {
            let _ = p.tx.send(format!(
                "uploaded {:.1} MiB; the VM checks the request and starts the deployment (this can take minutes)",
                mib(p.total)
            ));
        } else if p.last.elapsed() >= UPLOAD_PROGRESS_EVERY {
            p.last = Instant::now();
            let _ = p.tx.send(format!(
                "uploading: {:.1} of {:.1} MiB ({}%)",
                mib(sent),
                mib(p.total),
                sent * 100 / p.total.max(1)
            ));
        }
    }
}

impl hyper::body::Body for TarBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        if this.remaining == 0 {
            return Poll::Ready(None);
        }
        let want = (this.buf.len() as u64).min(this.remaining) as usize;
        let mut rb = ReadBuf::new(&mut this.buf[..want]);
        match Pin::new(&mut this.file).poll_read(cx, &mut rb) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Some(Err(Box::new(e)))),
            Poll::Ready(Ok(())) => {
                let n = rb.filled().len();
                if n == 0 {
                    return Poll::Ready(Some(Err("the image tar shrank during upload".into())));
                }
                this.hasher.update(rb.filled());
                let chunk = Bytes::copy_from_slice(rb.filled());
                this.remaining -= n as u64;
                if this.remaining == 0 {
                    let got = Digest32(std::mem::take(&mut this.hasher).finalize().into());
                    if got != this.expected {
                        return Poll::Ready(Some(Err(
                            "the image tar changed after it was hashed; upload aborted".into(),
                        )));
                    }
                }
                this.report();
                Poll::Ready(Some(Ok(Frame::data(chunk))))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.remaining == 0
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.remaining)
    }
}

/// Checks that `tar` is the request's image: the signed hash and size.
fn check_image(request: &DeployRequest, tar: Option<&HashedTar>) -> anyhow::Result<()> {
    match (&request.image, tar) {
        (
            RequestImage::Upload {
                tar_sha256,
                tar_size,
            },
            Some(t),
        ) => anyhow::ensure!(
            *tar_sha256 == t.tar_sha256 && *tar_size == t.tar_size,
            "the request's tar_sha256 or tar_size is not the tar's"
        ),
        (RequestImage::Upload { .. }, None) => {
            anyhow::bail!("the request uploads an image tar, and none was given")
        }
    }
    Ok(())
}

/// Uploads the deployment over a session whose appraisal passed at stage
/// pre-deploy and whose verified ledger accepts it. Refuses otherwise, and
/// runs the shared pre-ADMIT check (`vopenshell_protocol::admit_check`)
/// against the verified ledger before sending anything. `tar` is the
/// image tar (with the SHA-256 the request signs); `None` is refused.
pub async fn upload(
    session: &mut VerifiedSession,
    signed: &SignedDeployRequest,
    secrets: &DeploySecrets,
    tar: Option<&HashedTar>,
) -> anyhow::Result<DeployResponse> {
    upload_reporting(session, signed, secrets, tar, None).await
}

/// [`upload`], sending progress messages to `progress`: every
/// `UPLOAD_PROGRESS_EVERY` while the tar is sent, and once when it is
/// all sent and the client waits for the deployment.
pub async fn upload_reporting(
    session: &mut VerifiedSession,
    signed: &SignedDeployRequest,
    secrets: &DeploySecrets,
    tar: Option<&HashedTar>,
    progress: Option<tokio::sync::mpsc::UnboundedSender<String>>,
) -> anyhow::Result<DeployResponse> {
    let req = &signed.request;
    session.require_usable(Stage::PreDeploy)?;
    req.validate()?;
    anyhow::ensure!(
        session.evidence.boot_id == req.boot_id,
        "the request is bound to boot {}, the appraised boot is {}",
        req.boot_id,
        session.evidence.boot_id
    );
    let t = session.verified_tracker()?;
    let owner = t
        .owner_pubkey()
        .ok_or_else(|| anyhow::anyhow!("the ledger has no OWNER_KEY"))?;
    verify_signed_request(signed, &owner)?;
    let plan = admit_check(t, signed, secrets, now_unix())
        .map_err(|e| anyhow::anyhow!("the request would be refused before admission: {e}"))?;
    check_image(req, tar)?;
    let body: ReqBody = match tar {
        Some(t) => {
            let file = tokio::fs::File::open(&t.path)
                .await
                .map_err(|e| anyhow::anyhow!("cannot open {}: {e}", t.path.display()))?;
            let len = file.metadata().await?.len();
            anyhow::ensure!(
                len == plan.upload_len,
                "{} is {len} bytes, the request says {}",
                t.path.display(),
                plan.upload_len
            );
            TarBody::new(file, len, t.tar_sha256, READ_CHUNK, progress).boxed()
        }
        None => empty_body(),
    };
    // Ready (or reconnected) before the upload's clock starts.
    session.ensure_ready().await?;
    let (body, clock) = ClockedBody::new(body);
    let body: ReqBody = body.boxed();
    let secrets_header = Zeroizing::new(secrets.to_header()?);
    let mut secrets_value = http::HeaderValue::from_str(&secrets_header)?;
    secrets_value.set_sensitive(true);
    let http_req = http::Request::builder()
        .method(http::Method::POST)
        .uri(PATH_DEPLOY)
        .header(HDR_DEPLOY, signed.to_header()?)
        .header(HDR_SECRETS, secrets_value)
        .header(http::header::CONTENT_TYPE, "application/x-tar")
        .header(http::header::CONTENT_LENGTH, plan.upload_len.to_string())
        .header(http::header::ACCEPT, "application/json")
        .body(body)?;
    // Not `session.request`: its time limit would run over the whole
    // upload, which takes as long as the uplink needs.
    let authority = session.conn.authority.clone();
    let resp = within_upload_limits(
        session.conn.send(http_req, SMALL_RESPONSE),
        &clock,
        UPLOAD_LIMITS,
        &authority,
    )
    .await?;
    if let Ok(parsed) = serde_json::from_slice::<DeployResponse>(&resp.body) {
        return Ok(parsed);
    }
    if resp.status.is_client_error() {
        // The endpoint's own refusal (another session runs, deploy is not
        // open, the request is refused before its tar is accepted): it
        // answers before it hands anything to the controller, so this
        // attempt recorded nothing. Another attempt with the same signed
        // request may still be admitted, so the caller does not claim
        // that nothing was recorded.
        return Err(EndpointRefusal {
            status: resp.status.as_u16(),
            reason: resp.error_reason(),
        }
        .into());
    }
    anyhow::bail!("deploy refused: {}", resp.error_reason())
}

/// The two bounds of an upload ([`UPLOAD_LIMITS`]).
#[derive(Debug, Clone, Copy)]
struct UploadLimits {
    /// The longest time the connection may take none of the body's bytes.
    stall: Duration,
    /// The longest wait for the answer after the body's last byte.
    answer: Duration,
}

/// The bounds of a real upload.
const UPLOAD_LIMITS: UploadLimits = UploadLimits {
    stall: UPLOAD_STALL_TIMEOUT,
    answer: DEPLOY_TIMEOUT,
};

/// Where an upload is: still sending (since the connection last took
/// bytes, or since the start), or ended (every byte handed over).
#[derive(Debug, Clone, Copy)]
enum UploadMark {
    Sending(tokio::time::Instant),
    Ended(tokio::time::Instant),
}

/// An upload's progress as its body reports it ([`ClockedBody`]), for
/// [`UploadClock::expired`].
#[derive(Debug, Clone)]
struct UploadClock(std::sync::Arc<std::sync::Mutex<UploadMark>>);

impl UploadClock {
    fn new(ended: bool) -> Self {
        let now = tokio::time::Instant::now();
        Self(std::sync::Arc::new(std::sync::Mutex::new(if ended {
            UploadMark::Ended(now)
        } else {
            UploadMark::Sending(now)
        })))
    }

    fn mark(&self) -> UploadMark {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn set(&self, ended: bool) {
        let mut m = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if matches!(*m, UploadMark::Sending(_)) {
            let now = tokio::time::Instant::now();
            *m = if ended {
                UploadMark::Ended(now)
            } else {
                UploadMark::Sending(now)
            };
        }
    }

    /// Resolves, with the reason, once the upload has stalled for
    /// `limits.stall` or its answer has not come `limits.answer` after it
    /// ended. Pending while neither holds.
    async fn expired(&self, limits: UploadLimits) -> anyhow::Error {
        loop {
            // Read again after each wake: progress moves the deadline
            // later, and the end replaces it (with UPLOAD_LIMITS never by
            // an earlier one, as `answer` is not shorter than `stall`).
            // The reason comes from the same read as the deadline, so a
            // body that ends at the stall deadline is not reported as an
            // answer that never came.
            let mark = self.mark();
            let deadline = match mark {
                UploadMark::Sending(t) => t + limits.stall,
                UploadMark::Ended(t) => t + limits.answer,
            };
            if tokio::time::Instant::now() >= deadline {
                return match mark {
                    UploadMark::Sending(_) => anyhow::anyhow!(
                        "the upload stalled: the connection took none of its bytes for {} s",
                        limits.stall.as_secs_f64()
                    ),
                    UploadMark::Ended(_) => anyhow::anyhow!(
                        "the endpoint did not answer within {} s of the upload's last byte",
                        limits.answer.as_secs_f64()
                    ),
                };
            }
            tokio::time::sleep_until(deadline).await;
        }
    }
}

/// A request body that reports to an [`UploadClock`]: progress whenever
/// the connection takes a frame (hyper asks for the next frame only when
/// it has room to send it), the end once the body is at its end.
struct ClockedBody<B> {
    inner: B,
    clock: UploadClock,
}

impl<B: hyper::body::Body> ClockedBody<B> {
    /// Wraps `inner`; an empty body has ended already.
    fn new(inner: B) -> (Self, UploadClock) {
        let clock = UploadClock::new(inner.is_end_stream());
        (
            Self {
                inner,
                clock: clock.clone(),
            },
            clock,
        )
    }
}

impl<B: hyper::body::Body + Unpin> hyper::body::Body for ClockedBody<B> {
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<B::Data>, B::Error>>> {
        let this = self.get_mut();
        let r = Pin::new(&mut this.inner).poll_frame(cx);
        match &r {
            Poll::Ready(Some(Ok(_))) => this.clock.set(this.inner.is_end_stream()),
            Poll::Ready(None) => this.clock.set(true),
            Poll::Ready(Some(Err(_))) | Poll::Pending => {}
        }
        r
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Waits for `send`, the request to `authority` of an upload whose body
/// reports to `clock`, within `limits`.
async fn within_upload_limits<T>(
    send: impl std::future::Future<Output = anyhow::Result<T>>,
    clock: &UploadClock,
    limits: UploadLimits,
    authority: &str,
) -> anyhow::Result<T> {
    tokio::select! {
        biased;
        r = send => r,
        e = clock.expired(limits) => Err(e.context(format!("request to {authority} given up"))),
    }
}

/// A `POST /v1/deploy` answered by the endpoint itself with a client error
/// (HTTP 4xx without a deploy response): the endpoint refused this attempt
/// before handing it to the controller, so this attempt recorded nothing.
/// (Another attempt with the same signed request may still be admitted.)
/// The client reports it at once instead of waiting for the ledger to
/// settle (while another session runs, deploy does not reopen until it
/// ends).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointRefusal {
    /// The HTTP status.
    pub status: u16,
    /// The endpoint's reason.
    pub reason: String,
}

impl std::fmt::Display for EndpointRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "deploy refused by the endpoint (HTTP {}): {}",
            self.status, self.reason
        )
    }
}

impl std::error::Error for EndpointRefusal {}

/// `GET /v1/status` over the session.
pub async fn get_status(session: &mut VerifiedSession) -> anyhow::Result<EndpointStatus> {
    let req = http::Request::builder()
        .method(http::Method::GET)
        .uri(PATH_STATUS)
        .header(http::header::ACCEPT, "application/json")
        .body(empty_body())?;
    let resp = session
        .request(req, SMALL_RESPONSE, Duration::from_secs(30))
        .await?;
    anyhow::ensure!(
        resp.status == http::StatusCode::OK,
        "status request failed: {}",
        resp.error_reason()
    );
    serde_json::from_slice(&resp.body).map_err(|e| anyhow::anyhow!("malformed status: {e}"))
}

/// How a deployment ended, as the endpoint's status reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Settled {
    /// The deployment is CLOSED, or the ledger has a FAULT. The final
    /// appraisal decides which.
    Done(EndpointStatus),
    /// Nothing was recorded (the ledger has its length from before the
    /// upload) and deploy is open again: the deployment was refused before
    /// ADMIT.
    NotAdmitted(EndpointStatus),
}

/// Classifies a status after the upload: settled once the ledger has a
/// FAULT or the deployment is CLOSED; not admitted if the ledger still has
/// `ledger_len_before` events and accepts a deployment; `None` while the
/// deployment runs.
pub fn settle(st: &EndpointStatus, ledger_len_before: u64) -> Option<Settled> {
    if matches!(st.phase, Phase::Faulted | Phase::Closed) {
        return Some(Settled::Done(st.clone()));
    }
    if st.ledger_len == ledger_len_before && st.deploy_open {
        return Some(Settled::NotAdmitted(st.clone()));
    }
    None
}

/// True if a deploy answer says the deployment was refused before ADMIT:
/// nothing recorded (the ledger at GATEWAY_READY, with its length from
/// before the upload).
pub fn refused_before_admission(r: &DeployResponse, ledger_len_before: u64) -> bool {
    !r.ok && r.phase == Phase::GatewayReady && r.ledger_len == ledger_len_before
}

/// Why a deployment that [`settle`] found not admitted failed: the
/// endpoint's reason if its answer arrived, else the transport error (the
/// status does not carry the controller's reason).
pub fn not_admitted_reason(
    response: Option<&DeployResponse>,
    upload_error: Option<&str>,
) -> String {
    match (response.and_then(|r| r.error.as_deref()), upload_error) {
        (Some(reason), _) => reason.to_string(),
        (None, Some(e)) => format!(
            "the endpoint's answer did not arrive ({e}), so the controller's reason is not known"
        ),
        (None, None) => "no reason given".to_string(),
    }
}

/// Polls `/v1/status` until [`settle`] decides, or `timeout`. Transport
/// errors drop the connection and reconnect with the key pinned.
pub async fn wait_until_settled(
    session: &mut VerifiedSession,
    ledger_len_before: u64,
    timeout: Duration,
    progress: &mut dyn FnMut(&str),
) -> anyhow::Result<Settled> {
    let deadline = Instant::now() + timeout;
    let mut last = None;
    loop {
        match get_status(session).await {
            Ok(st) => {
                let seen = (st.phase, st.ledger_len);
                if last != Some(seen) {
                    progress(&format!(
                        "ledger phase: {} ({} events)",
                        st.phase, st.ledger_len
                    ));
                    last = Some(seen);
                }
                if let Some(s) = settle(&st, ledger_len_before) {
                    return Ok(s);
                }
            }
            Err(e) => {
                tracing::debug!("status poll failed: {e:#}");
                let _ = session.reconnect_pinned().await;
            }
        }
        anyhow::ensure!(
            Instant::now() < deadline,
            "the deployment did not reach CLOSED or a FAULT in time"
        );
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

/// Overwrites credential values (provider -> variable -> value) in place.
/// For the `Drop` of types that hold credentials, including ones outside
/// this crate (the CLI's secrets file), which then need no `zeroize`
/// dependency of their own.
pub fn zeroize_credentials(credentials: &mut BTreeMap<String, BTreeMap<String, String>>) {
    for values in credentials.values_mut() {
        for v in values.values_mut() {
            v.zeroize();
        }
    }
}

/// The upload's secrets, zeroized when dropped on every path.
struct WipedSecrets(DeploySecrets);

impl Drop for WipedSecrets {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// The boot's one deployment. `Debug` omits credential values; the
/// provider credentials are wiped on drop.
#[derive(Clone)]
pub struct DeployPlan {
    /// Access mode (must equal the ledger's OWNER_KEY access mode).
    pub access: AccessMode,
    /// Caller keys (restricted mode): everyone who may call.
    pub callers: Vec<[u8; 32]>,
    /// Per-caller isolation ([`DeployRequest::isolation`]).
    pub isolation: Option<vopenshell_protocol::Isolation>,
    /// The image.
    pub image: ImageSource,
    /// Providers, all attached to the sandbox.
    pub providers: Vec<ProviderRef>,
    /// The sandbox.
    pub sandbox: SandboxSpec,
    /// Provider credentials (provider -> variable -> value). Secret.
    pub credentials: BTreeMap<String, BTreeMap<String, String>>,
}

impl Drop for DeployPlan {
    fn drop(&mut self) {
        zeroize_credentials(&mut self.credentials);
    }
}

impl std::fmt::Debug for DeployPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: BTreeMap<&str, Vec<&str>> = self
            .credentials
            .iter()
            .map(|(p, kv)| (p.as_str(), kv.keys().map(String::as_str).collect()))
            .collect();
        f.debug_struct("DeployPlan")
            .field("access", &self.access)
            .field("callers", &self.callers.len())
            .field("image", &self.image)
            .field("providers", &self.providers)
            .field("sandbox", &self.sandbox)
            .field("credentials", &names)
            .finish()
    }
}

impl DeployPlan {
    /// The request for boot `boot_id` with the image entry `image`, in
    /// version [`vopenshell_protocol::common::DEPLOY_REQUEST_VERSION`].
    pub fn request(&self, boot_id: BootId, image: RequestImage) -> DeployRequest {
        DeployRequest {
            version: vopenshell_protocol::common::DEPLOY_REQUEST_VERSION,
            boot_id,
            access: self.access,
            callers: self
                .callers
                .iter()
                .map(|k| Base64Bytes::new(k.to_vec()))
                .collect(),
            image,
            providers: self.providers.clone(),
            sandbox: self.sandbox.clone(),
            isolation: self.isolation,
        }
    }

    /// Checks what can be checked before the boot is used: the request's
    /// own rules on a template (a placeholder hash for a tar; the real
    /// request is checked again when signing), credentials only for the
    /// plan's providers, and the sandbox policy with
    /// `vopenshell_policy_check::admitted_policy` (the controller refuses
    /// the same policies before ADMIT, and the verifier could not compare
    /// them) and with the Landlock path rules over its text
    /// (`vopenshell_policy_check::check_landlock`, design D.11.1): the
    /// image's working directory is not known here, and a sandbox with a
    /// provider counts as networked (upstream adds a network rule for each
    /// provider whose type has a profile, and the controller refuses a
    /// provider without one). The controller applies the rules that need
    /// the image before ADMIT.
    pub fn check_local(&self) -> anyhow::Result<()> {
        let image = RequestImage::Upload {
            tar_sha256: Digest32::ZERO,
            tar_size: 1,
        };
        self.request(BootId::ZERO, image)
            .validate()
            .map_err(|e| anyhow::anyhow!("invalid deployment: {e}"))?;
        for p in self.credentials.keys() {
            anyhow::ensure!(
                self.providers.iter().any(|d| &d.name == p),
                "credentials for provider {p}, which this deployment does not declare"
            );
        }
        let s = &self.sandbox;
        vopenshell_policy_check::admitted_policy(&s.policy_yaml)
            .map_err(|e| anyhow::anyhow!("sandbox {}: {e}; not deploying", s.name))?;
        vopenshell_policy_check::check_landlock(&s.policy_yaml, !self.providers.is_empty(), None)
            .map_err(|e| anyhow::anyhow!("sandbox {}: {e}; not deploying", s.name))?;
        Ok(())
    }

    /// Checks the caller's expectations (they describe the boot after the
    /// deployment) against the plan alone, before the boot is used: an
    /// expected policy must be the sandbox's, and an expected caller set
    /// exactly the plan's callers (before the deployment the boot has
    /// none). An expected request digest is checked once the request is
    /// signed ([`check_deploy_pin`]); the policy hash and the image's ID
    /// are known only after the deployment.
    pub fn check_expectations(&self, policy: &LocalPolicy) -> anyhow::Result<()> {
        if let Some(want) = &policy.expected_policy {
            anyhow::ensure!(
                want == &self.sandbox.policy_yaml,
                "the expected policy differs from the policy of sandbox {} this deployment signs",
                self.sandbox.name
            );
        }
        if let Some(expected) = &policy.expected_callers {
            let have: std::collections::BTreeSet<[u8; 32]> = self.callers.iter().copied().collect();
            let b64 = |keys: Vec<&[u8; 32]>| -> Vec<String> {
                keys.into_iter()
                    .map(|k| vopenshell_protocol::bytes::b64_encode(k))
                    .collect()
            };
            anyhow::ensure!(
                &have == expected,
                "after this deployment the callers would differ from your expected set \
                 (missing {:?}, unexpected {:?})",
                b64(expected.difference(&have).collect()),
                b64(have.difference(expected).collect())
            );
        }
        Ok(())
    }

    /// The local policy of the appraisal after the deployment: the caller's
    /// expectations, this request's digest and the sandbox's policy YAML
    /// unless the caller gave them already (an explicit pin is kept as
    /// given; run [`check_deploy_pin`] and
    /// [`DeployPlan::check_expectations`] before uploading).
    pub fn policy_after(&self, after: &LocalPolicy, request_sha256: Digest32) -> LocalPolicy {
        let mut p = after.clone();
        p.expected_deploy.get_or_insert(request_sha256);
        p.expected_policy
            .get_or_insert_with(|| self.sandbox.policy_yaml.clone());
        p
    }
}

/// The local policy of the appraisal before the deployment: only the
/// trust settings (`allow_mock`, the TCB floors, and on gcp-tdx the TDX
/// anchor, local RTMR0 host entries and expected GCE instance, which hold
/// for the boot before and after the deployment). The expectations about
/// the deployment describe the boot after it, so they apply to the final
/// appraisal ([`DeployPlan::policy_after`]).
pub fn pre_deploy_policy(after: &LocalPolicy) -> LocalPolicy {
    LocalPolicy {
        allow_mock: after.allow_mock,
        min_tcb: after.min_tcb,
        min_tdx_tcb_evaluation_data_number: after.min_tdx_tcb_evaluation_data_number,
        tdx_anchor: after.tdx_anchor,
        tdx_host_references: after.tdx_host_references.clone(),
        expected_gce_instance: after.expected_gce_instance.clone(),
        ..LocalPolicy::default()
    }
}

/// Checks the caller's request digest pin (`expected_deploy`) against the
/// signed request before anything is uploaded.
pub fn check_deploy_pin(policy: &LocalPolicy, request_sha256: Digest32) -> anyhow::Result<()> {
    if let Some(pinned) = policy.expected_deploy {
        anyhow::ensure!(
            pinned == request_sha256,
            "you expect request sha256 {pinned}, but this deployment signs request sha256 \
             {request_sha256}"
        );
    }
    Ok(())
}

/// The boot and endpoint key a deploy uploaded to, recorded with the final
/// appraisal ([`crate::verify::AppraisalRecord::deploy`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeployContext {
    /// `SHA-256(canonical(request))` of the signed request.
    pub request_sha256: Digest32,
    /// The boot the request is bound to.
    pub boot_id: BootId,
    /// The endpoint key the upload went to.
    pub endpoint_spki_sha256: Digest32,
}

/// The deploy's own check of its final appraisal (claim
/// [`CLAIM_DEPLOY_BOOT`]): a FAIL unless the final evidence is from the boot
/// the deployment was uploaded to and came over a connection to the same
/// endpoint key; `None` when both match. Pure, so a report check repeats
/// it.
pub fn deploy_boot_claim(
    ctx: &DeployContext,
    evidence_boot_id: BootId,
    tls_peer_spki_sha256: Option<Digest32>,
) -> Option<Claim> {
    if evidence_boot_id == ctx.boot_id && tls_peer_spki_sha256 == Some(ctx.endpoint_spki_sha256) {
        return None;
    }
    Some(Claim::fail(
        CLAIM_DEPLOY_BOOT,
        "The final evidence is from the boot and key the deploy went to",
        format!(
            "deployed to boot {} key {}, final evidence boot {} key {}",
            ctx.boot_id,
            ctx.endpoint_spki_sha256,
            evidence_boot_id,
            tls_peer_spki_sha256
                .map(|d| d.to_hex())
                .unwrap_or_else(|| "none".into())
        ),
    ))
}

/// A finished deploy attempt (the upload was sent).
#[derive(Debug)]
pub struct DeployCompleted {
    /// The appraisal before the deployment (stage pre-deploy).
    pub pre_tree: ClaimTree,
    /// The signed request.
    pub signed: SignedDeployRequest,
    /// The endpoint's answer to the upload, if one arrived.
    pub response: Option<DeployResponse>,
    /// The upload error, if the answer did not arrive.
    pub upload_error: Option<String>,
    /// Last status seen.
    pub status: Option<EndpointStatus>,
    /// The post-deploy appraisal (stage deployed).
    pub final_session: VerifiedSession,
    /// Local deployment record.
    pub record_path: Option<PathBuf>,
}

/// Outcome of [`run_deploy`].
#[derive(Debug)]
pub enum DeployOutcome {
    /// The appraisal before the deployment or the checks failed; nothing
    /// was uploaded.
    NotDeployed {
        /// The session (tree for display).
        session: Box<VerifiedSession>,
        /// Why.
        reason: String,
    },
    /// The upload was sent and the final appraisal ran.
    Completed(Box<DeployCompleted>),
}

/// Runs the owner flow (see the module docs). `verify` supplies the
/// endpoint, manifest, anchors and local policy (the expectations about
/// the boot after the deployment); its owner key, access mode and stage
/// are overridden from `key` and `plan`.
pub async fn run_deploy(
    plan: &DeployPlan,
    key: &SigningKey,
    verify: &VerifyOptions,
    state: &StateDir,
    progress: &mut dyn FnMut(&str),
) -> anyhow::Result<DeployOutcome> {
    plan.check_local()?;
    plan.check_expectations(&verify.policy)?;
    let (image, tar) = match &plan.image {
        ImageSource::Tar { path } => {
            progress(&format!("hashing image tar {}", path.display()));
            let t = hash_tar(path).await?;
            progress(&format!(
                "image tar sha256 {}, {} bytes",
                t.tar_sha256, t.tar_size
            ));
            (t.source(), Some(t))
        }
    };

    let owner = key.verifying_key();
    let mut pre_opts = verify.clone();
    pre_opts.owner_pubkey = owner.to_bytes();
    pre_opts.access = Some(plan.access);
    pre_opts.stage = Stage::PreDeploy;
    pre_opts.policy = pre_deploy_policy(&verify.policy);
    progress(&format!("verifying {}", verify.endpoint));
    let conn = AttestedConnection::connect(&verify.endpoint).await?;
    let mut pre = verify_on(conn, &pre_opts, state).await?;
    progress(&format!(
        "verified at stage pre-deploy: {}",
        pre.tree.verdict
    ));
    if !pre.passed() {
        let reason = format!("the verdict at stage pre-deploy is {}", pre.tree.verdict);
        return Ok(DeployOutcome::NotDeployed {
            session: Box::new(pre),
            reason,
        });
    }
    if let Err(e) = check_before_deploy(&pre, &owner, plan) {
        return Ok(DeployOutcome::NotDeployed {
            session: Box::new(pre),
            reason: format!("{e:#}"),
        });
    }
    let request = plan.request(pre.evidence.boot_id, image);
    let signed = match sign_request(request, key) {
        Ok(s) => s,
        Err(e) => {
            return Ok(DeployOutcome::NotDeployed {
                session: Box::new(pre),
                reason: format!("{e:#}"),
            });
        }
    };
    let request_sha256 = signed.request.digest()?;
    if let Err(e) = check_deploy_pin(&verify.policy, request_sha256) {
        return Ok(DeployOutcome::NotDeployed {
            session: Box::new(pre),
            reason: format!("{e:#}"),
        });
    }
    let secrets = WipedSecrets(deploy_secrets(&plan.credentials));
    if let Err(e) = admit_check(pre.verified_tracker()?, &signed, &secrets.0, now_unix()) {
        return Ok(DeployOutcome::NotDeployed {
            session: Box::new(pre),
            reason: format!("the request would be refused before admission: {e}"),
        });
    }

    let mut record = DeploymentRecord {
        endpoint: verify.endpoint.authority(),
        boot_id: signed.request.boot_id,
        endpoint_spki_sha256: pre.conn.peer_spki_sha256,
        request_sha256,
        access: plan.access,
        sandbox: plan.sandbox.name.clone(),
        callers: signed.request.callers.clone(),
        image: signed.request.image.clone(),
        created_unix: now_unix(),
        final_verdict: None,
    };
    let record_path = match state.save_deployment(&record) {
        Ok(p) => Some(p),
        Err(e) => {
            progress(&format!("warning: deployment record not saved: {e:#}"));
            None
        }
    };

    progress(&format!(
        "uploading request {request_sha256} ({}) to boot {}",
        match &tar {
            Some(t) => format!("an image tar of {} bytes", t.tar_size),
            None => "no image tar".to_string(),
        },
        signed.request.boot_id
    ));
    let ledger_len_before = pre.evidence.ledger.len() as u64;
    // The upload's progress messages, printed while it runs.
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let uploaded = {
        let fut = upload_reporting(&mut pre, &signed, &secrets.0, tar.as_ref(), Some(tx));
        tokio::pin!(fut);
        loop {
            tokio::select! {
                r = &mut fut => break r,
                Some(m) = rx.recv() => progress(&m),
            }
        }
    };
    while let Ok(m) = rx.try_recv() {
        progress(&m);
    }
    let (response, upload_error) = match uploaded {
        Ok(r) => (Some(r), None),
        Err(e) => match e.downcast::<EndpointRefusal>() {
            // This attempt never reached the controller. Another attempt
            // with the same signed request (signing is deterministic) may
            // still be admitted, so the client does not claim that nothing
            // was recorded.
            Ok(refusal) => anyhow::bail!(
                "this upload was refused by the endpoint before it reached the controller \
                 ({refusal}); another attempt with the same request may still be admitted: \
                 check with `vopenshell verify`"
            ),
            Err(e) => (None, Some(format!("{e:#}"))),
        },
    };
    drop(secrets);
    let pre_tree = pre.tree.clone();
    if let Some(r) = &response {
        progress(&format!(
            "endpoint answered: ok={} phase={} ledger events={}{}",
            r.ok,
            r.phase,
            r.ledger_len,
            r.error
                .as_deref()
                .map(|e| format!(" error={e}"))
                .unwrap_or_default()
        ));
    }
    let status = match &response {
        Some(r) if refused_before_admission(r, ledger_len_before) => anyhow::bail!(
            "the deployment was refused before admission (nothing recorded; deploy is open \
             again): {}",
            r.error.as_deref().unwrap_or("no reason given")
        ),
        Some(r) if r.phase == Phase::Faulted || (r.ok && r.phase == Phase::Closed) => None,
        _ => {
            if let Some(e) = &upload_error {
                progress(&format!(
                    "upload did not complete cleanly ({e}); checking status"
                ));
                let _ = pre.reconnect_pinned().await;
            }
            match wait_until_settled(&mut pre, ledger_len_before, SETTLE_TIMEOUT, progress).await? {
                Settled::NotAdmitted(_) => anyhow::bail!(
                    "the endpoint did not admit the deployment (nothing recorded; deploy is open \
                     again): {}",
                    not_admitted_reason(response.as_ref(), upload_error.as_deref())
                ),
                Settled::Done(st) => Some(st),
            }
        }
    };

    progress("verifying again (stage deployed)");
    let mut final_opts = verify.clone();
    final_opts.owner_pubkey = owner.to_bytes();
    final_opts.access = Some(plan.access);
    final_opts.stage = Stage::Deployed;
    final_opts.policy = plan.policy_after(&verify.policy, request_sha256);
    let conn = if pre.conn.is_open() {
        pre.conn
    } else {
        AttestedConnection::connect_pinned(&verify.endpoint, record.endpoint_spki_sha256).await?
    };
    let mut final_session = verify_on(conn, &final_opts, state).await?;
    let ctx = DeployContext {
        request_sha256,
        boot_id: signed.request.boot_id,
        endpoint_spki_sha256: record.endpoint_spki_sha256,
    };
    final_session.record.deploy = Some(ctx);
    if let Some(claim) = deploy_boot_claim(
        &ctx,
        final_session.evidence.boot_id,
        final_session.record.tls_peer_spki_sha256,
    ) {
        final_session.tree.push(claim);
        final_session.tree.finalize();
    }
    record.final_verdict = Some(final_session.tree.verdict);
    if record_path.is_some() {
        let _ = state.save_deployment(&record);
    }
    Ok(DeployOutcome::Completed(Box::new(DeployCompleted {
        pre_tree,
        signed,
        response,
        upload_error,
        status,
        final_session,
        record_path,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use vopenshell_protocol::{BootId, ServiceSpec};

    /// A policy that passes the Landlock path rules (the test images'
    /// working directory is `/sandbox`).
    const POLICY: &str = "version: 1\nfilesystem_policy:\n  include_workdir: true\n  read_write: [/sandbox]\nlandlock:\n  compatibility: hard_requirement\n";

    fn plan() -> DeployPlan {
        DeployPlan {
            access: AccessMode::Restricted,
            callers: vec![SigningKey::from_bytes(&[9; 32]).verifying_key().to_bytes()],
            image: ImageSource::Tar {
                path: PathBuf::from("agent.tar"),
            },
            providers: vec![ProviderRef {
                name: "gh".into(),
                provider_type: "github".into(),
            }],
            sandbox: SandboxSpec {
                name: "alpha".into(),
                policy_yaml: POLICY.into(),
                command: vec!["python3".into()],
                env: BTreeMap::new(),
                services: vec![ServiceSpec::default_route(8080)],
                interactive: false,
                resources: None,
            },
            credentials: [(
                "gh".to_string(),
                [("GITHUB_TOKEN".to_string(), "ghp_very_secret".to_string())].into(),
            )]
            .into(),
            isolation: None,
        }
    }

    fn upload_image() -> RequestImage {
        RequestImage::Upload {
            tar_sha256: Digest32([2; 32]),
            tar_size: 10,
        }
    }

    fn request() -> DeployRequest {
        plan().request(BootId([1; 16]), upload_image())
    }

    #[test]
    fn plan_debug_redacts_credentials() {
        let d = format!("{:?}", plan());
        assert!(d.contains("GITHUB_TOKEN"));
        assert!(!d.contains("ghp_very_secret"));
    }

    #[test]
    fn credentials_are_wiped() {
        let mut creds: BTreeMap<String, BTreeMap<String, String>> = [(
            "gh".to_string(),
            [("GITHUB_TOKEN".to_string(), "ghp_very_secret".to_string())].into(),
        )]
        .into();
        zeroize_credentials(&mut creds);
        assert_eq!(creds["gh"]["GITHUB_TOKEN"], "");
        assert!(creds["gh"].contains_key("GITHUB_TOKEN"));
        // The upload's secrets are wiped when dropped.
        let p = plan();
        let secrets = deploy_secrets(&p.credentials);
        let mut wiped = WipedSecrets(secrets);
        wiped.0.zeroize();
        assert!(wiped.0.provider_credentials.is_empty());
    }

    #[test]
    fn local_checks_refuse_before_the_boot_is_used() {
        plan().check_local().unwrap();
        // Callers in public mode; no caller in restricted mode.
        let mut p = plan();
        p.access = AccessMode::Public;
        assert!(format!("{:#}", p.check_local().unwrap_err()).contains("callers"));
        let mut p = plan();
        p.callers.clear();
        assert!(
            format!("{:#}", p.check_local().unwrap_err())
                .contains("restricted mode needs at least one caller")
        );
        // A bad sandbox name.
        let mut p = plan();
        p.sandbox.name = "Alpha".into();
        assert!(p.check_local().is_err());
        // Credentials for a provider the plan does not declare.
        let mut p = plan();
        p.credentials.insert("other".into(), BTreeMap::new());
        assert!(format!("{:#}", p.check_local().unwrap_err()).contains("other"));
        // A policy the controller and the verifier would refuse: any
        // network middleware, and a host that reaches the CVM itself.
        let mut p = plan();
        p.sandbox.policy_yaml = format!(
            "{POLICY}network_middlewares:\n  m:\n    middleware: openshell/regex\n    endpoints:\n      include: [api.example.com]\n"
        );
        let e = format!("{:#}", p.check_local().unwrap_err());
        assert!(
            e.contains("sandbox alpha") && e.contains("network_middlewares"),
            "{e}"
        );
        let mut p = plan();
        p.sandbox.policy_yaml = "version: 1
network_policies:
  local:
    endpoints:
      - host: host.openshell.internal
        port: 17670
    binaries:
      - path: /usr/bin/curl
"
        .into();
        assert!(p.check_local().is_err());
        // The Landlock path rules over the text: best_effort, a read-only
        // path beneath a read-write one, /etc/mtab (Docker's link to
        // /proc/mounts), and (the provider makes the sandbox networked) a
        // read-only path beneath upstream's /tmp.
        for (policy, why) in [
            (
                "version: 1\n".to_string(),
                "landlock.compatibility must be hard_requirement",
            ),
            (
                POLICY.replace(
                    "read_write: [/sandbox]",
                    "read_only: [/sandbox/ref]\n  read_write: [/sandbox]",
                ),
                "is beneath \"/sandbox\", listed read-write",
            ),
            (
                POLICY.replace(
                    "read_write: [/sandbox]",
                    "read_only: [/etc/mtab]\n  read_write: [/sandbox]",
                ),
                "is at or beneath /etc/mtab, which Docker replaces with a link to /proc/mounts",
            ),
            (
                POLICY.replace(
                    "read_write: [/sandbox]",
                    "read_only: [/tmp/x]\n  read_write: [/sandbox]",
                ),
                "added read-write by upstream for networked sandboxes",
            ),
        ] {
            let mut p = plan();
            p.sandbox.policy_yaml = policy;
            let e = format!("{:#}", p.check_local().unwrap_err());
            assert!(e.contains("sandbox alpha") && e.contains(why), "{why}: {e}");
        }
        // Without a provider, the /tmp rule does not apply.
        let mut p = plan();
        p.providers.clear();
        p.credentials.clear();
        p.sandbox.policy_yaml = POLICY.replace(
            "read_write: [/sandbox]",
            "read_only: [/tmp/x]\n  read_write: [/sandbox]",
        );
        p.check_local().unwrap();
    }

    #[test]
    fn requests_are_version_5() {
        let r = request();
        assert_eq!(
            r.version,
            vopenshell_protocol::common::DEPLOY_REQUEST_VERSION
        );
        assert_eq!(r.version, 5);
        r.validate().unwrap();
        assert_eq!(r.image, upload_image());
        assert_eq!(r.sandbox, plan().sandbox);
    }

    #[test]
    fn expectations_before_and_after_the_deployment() {
        let p = plan();
        let key = |n: u8| SigningKey::from_bytes(&[n; 32]).verifying_key().to_bytes();
        let after = LocalPolicy {
            allow_mock: true,
            expected_policy: Some(POLICY.to_string()),
            expected_policy_hash: Some("aa".into()),
            expected_deploy: Some(Digest32([1; 32])),
            expected_image: Some(Digest32([2; 32])),
            expected_callers: Some([key(9)].into()),
            min_tdx_tcb_evaluation_data_number: Some(20),
            tdx_anchor: Some(vopenshell_verifier::TdxAnchor::Td),
            tdx_host_references: vec![vopenshell_protocol::TdxHostReference {
                label: "local".into(),
                td_hob: vopenshell_protocol::Digest48([1; 48]),
                acpi: vec![[vopenshell_protocol::Digest48([2; 48]); 3]],
                boot_variables: vec![vopenshell_protocol::Digest48([3; 48])],
                td_attributes: 0x1000_0000.into(),
                xfam: 0x6_02e7.into(),
            }],
            expected_gce_instance: Some("1/us-central1-a/2".parse().unwrap()),
            ..LocalPolicy::default()
        };
        p.check_expectations(&after).unwrap();
        // Before the deployment: the trust settings only, the gcp-tdx RTMR
        // settings among them (they hold before and after it).
        let pre = pre_deploy_policy(&after);
        assert!(pre.allow_mock);
        assert_eq!(pre.min_tdx_tcb_evaluation_data_number, Some(20));
        assert_eq!(pre.tdx_anchor, after.tdx_anchor);
        assert_eq!(pre.tdx_host_references, after.tdx_host_references);
        assert_eq!(pre.expected_gce_instance, after.expected_gce_instance);
        assert!(pre.expected_policy.is_none() && pre.expected_policy_hash.is_none());
        assert!(pre.expected_deploy.is_none() && pre.expected_image.is_none());
        assert!(pre.expected_callers.is_none());
        // After: an explicit pin is kept as the caller gave it, not
        // replaced by the digest of the request that was actually sent.
        let post = p.policy_after(&after, Digest32([7; 32]));
        assert_eq!(post.expected_deploy, Some(Digest32([1; 32])));
        // Without one, this request's digest and policy are expected.
        let post = p.policy_after(&LocalPolicy::default(), Digest32([7; 32]));
        assert_eq!(post.expected_deploy, Some(Digest32([7; 32])));
        assert_eq!(post.expected_policy.as_deref(), Some(POLICY));

        // Contradictions the plan alone shows are refused before the boot
        // is used.
        let refused = |p: &DeployPlan, policy: LocalPolicy, why: &str| {
            let e = format!("{:#}", p.check_expectations(&policy).unwrap_err());
            assert!(e.contains(why), "{why}: {e}");
        };
        refused(
            &p,
            LocalPolicy {
                expected_policy: Some("version: 1\n".into()),
                ..LocalPolicy::default()
            },
            "differs from the policy of sandbox alpha",
        );
        let b64 = |n: u8| vopenshell_protocol::bytes::b64_encode(&key(n));
        refused(
            &p,
            LocalPolicy {
                expected_callers: Some(BTreeSet::new()),
                ..LocalPolicy::default()
            },
            &format!("unexpected [\"{}\"]", b64(9)),
        );
        refused(
            &p,
            LocalPolicy {
                expected_callers: Some([key(9), key(10)].into()),
                ..LocalPolicy::default()
            },
            &format!("missing [\"{}\"]", b64(10)),
        );
        // An upload's image ID is known only after the deployment.
        let image = |d: Digest32| LocalPolicy {
            expected_image: Some(d),
            ..LocalPolicy::default()
        };
        p.check_expectations(&image(Digest32([2; 32]))).unwrap();
    }

    #[test]
    fn deploy_pin_is_checked_before_upload() {
        let digest = Digest32([7; 32]);
        let mut policy = LocalPolicy::default();
        check_deploy_pin(&policy, digest).unwrap();
        policy.expected_deploy = Some(digest);
        check_deploy_pin(&policy, digest).unwrap();
        policy.expected_deploy = Some(Digest32::ZERO);
        let e = check_deploy_pin(&policy, digest).unwrap_err().to_string();
        assert!(e.contains(&digest.to_string()), "{e}");
    }

    fn status(phase: Phase, len: u64) -> EndpointStatus {
        EndpointStatus {
            platform: vopenshell_protocol::Platform::Mock,
            boot_id: BootId([1; 16]),
            phase,
            ledger_len: len,
            access: Some(AccessMode::Restricted),
            deploy_open: false,
            serving_sandbox: None,
        }
    }

    #[test]
    fn settling_and_refusals() {
        // Uploaded to a ledger of 4 events (GATEWAY_READY last).
        let mut st = status(Phase::GatewayReady, 4);
        st.deploy_open = true;
        assert!(matches!(settle(&st, 4), Some(Settled::NotAdmitted(_))));
        // The session still runs (deploy not open), or the deployment is
        // in progress.
        st.deploy_open = false;
        assert_eq!(settle(&st, 4), None);
        for (phase, len) in [
            (Phase::Admitted, 5),
            (Phase::ImageLoaded, 6),
            (Phase::ReadBack, 7),
        ] {
            assert_eq!(settle(&status(phase, len), 4), None, "{phase}");
        }
        let mut closed = status(Phase::Closed, 8);
        closed.serving_sandbox = Some("alpha".into());
        assert!(matches!(settle(&closed, 4), Some(Settled::Done(_))));
        let fault = status(Phase::Faulted, 6);
        assert!(matches!(settle(&fault, 4), Some(Settled::Done(_))));

        let r = DeployResponse {
            ok: false,
            phase: Phase::GatewayReady,
            ledger_len: 4,
            error: Some("refused".into()),
        };
        assert!(refused_before_admission(&r, 4));
        // Anything recorded, a FAULT or a success is not a refusal.
        for other in [
            DeployResponse {
                ledger_len: 5,
                phase: Phase::Admitted,
                ..r.clone()
            },
            DeployResponse {
                phase: Phase::Faulted,
                ledger_len: 5,
                ..r.clone()
            },
            DeployResponse {
                ok: true,
                ..r.clone()
            },
        ] {
            assert!(!refused_before_admission(&other, 4), "{other:?}");
        }
        assert!(!refused_before_admission(&r, 3));

        // The endpoint's reason when its answer arrived; else the transport
        // error, saying the controller's reason is not known.
        assert_eq!(not_admitted_reason(Some(&r), None), "refused");
        let lost = not_admitted_reason(None, Some("connection reset"));
        assert!(
            lost.contains("connection reset") && lost.contains("not known"),
            "{lost}"
        );
        assert_eq!(not_admitted_reason(None, None), "no reason given");
    }

    /// The deploy's own claim on its final appraisal: none when the final
    /// evidence is from the boot and key the deployment went to, a FAIL
    /// naming both otherwise (another boot, another key, or no TLS key at
    /// all).
    #[test]
    fn deploy_boot_claim_refuses_another_boot_or_key() {
        let ctx = DeployContext {
            request_sha256: Digest32([1; 32]),
            boot_id: BootId([2; 16]),
            endpoint_spki_sha256: Digest32([3; 32]),
        };
        assert!(deploy_boot_claim(&ctx, BootId([2; 16]), Some(Digest32([3; 32]))).is_none());
        for (boot, key) in [
            (BootId([9; 16]), Some(Digest32([3; 32]))),
            (BootId([2; 16]), Some(Digest32([9; 32]))),
            (BootId([2; 16]), None),
        ] {
            let c = deploy_boot_claim(&ctx, boot, key).expect("a FAIL");
            assert_eq!(c.id, CLAIM_DEPLOY_BOOT);
            assert_eq!(c.status, vopenshell_protocol::ClaimStatus::Fail);
            assert!(c.detail.contains(&ctx.boot_id.to_string()), "{}", c.detail);
        }
        // The context round-trips strictly (a report records it).
        let json = serde_json::to_string(&ctx).unwrap();
        assert_eq!(serde_json::from_str::<DeployContext>(&json).unwrap(), ctx);
        assert!(serde_json::from_str::<DeployContext>(&json.replace('}', ",\"x\":1}")).is_err());
    }

    #[test]
    fn sign_and_verify() {
        let key = SigningKey::from_bytes(&[5u8; 32]);
        let signed = sign_request(request(), &key).unwrap();
        assert_eq!(signed.signature_b64.len(), 64);
        verify_signed_request(&signed, &key.verifying_key().to_bytes()).unwrap();
        let other = SigningKey::from_bytes(&[6u8; 32]);
        assert!(verify_signed_request(&signed, &other.verifying_key().to_bytes()).is_err());
        let mut tampered = signed.clone();
        tampered.request.sandbox.services[0].port = 9090;
        assert!(verify_signed_request(&tampered, &key.verifying_key().to_bytes()).is_err());
        let mut replayed = signed.clone();
        replayed.request.boot_id = BootId([2; 16]);
        assert!(verify_signed_request(&replayed, &key.verifying_key().to_bytes()).is_err());
        // The header form round-trips through the protocol crate's strict parser.
        let h = signed.to_header().unwrap();
        assert_eq!(SignedDeployRequest::from_header(&h).unwrap(), signed);
        // Invalid requests are not signed.
        let mut bad = request();
        bad.sandbox.name = "Bad".into();
        assert!(sign_request(bad, &key).is_err());
    }

    #[test]
    fn the_image_matches_the_request() {
        let tar = HashedTar {
            path: "a.tar".into(),
            tar_sha256: Digest32([2; 32]),
            tar_size: 10,
        };
        assert_eq!(tar.source(), upload_image());
        let req = request();
        check_image(&req, Some(&tar)).unwrap();
        let mut other = tar.clone();
        other.tar_size = 11;
        assert!(check_image(&req, Some(&other)).is_err());
        assert!(check_image(&req, None).is_err());
    }

    #[tokio::test]
    async fn tar_hashing_and_body() {
        let mut r = [0u8; 8];
        crate::evidence::os_random(&mut r).unwrap();
        let dir = std::env::temp_dir().join(format!("vos-deploy-{}", hex::encode(r)));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("agent.tar");
        let data: Vec<u8> = (0..700_000u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&path, &data).unwrap();
        let t = hash_tar(&path).await.unwrap();
        assert_eq!(t.tar_size, data.len() as u64);
        assert_eq!(t.tar_sha256, vopenshell_protocol::sha256(&data));
        assert_eq!(t.path, path);

        let body = |len: u64, expected: Digest32| {
            let path = path.clone();
            async move {
                tokio::fs::File::open(&path)
                    .await
                    .map(|f| (f, len, expected))
            }
        };
        // The streaming body yields exactly the tar, and reports once, at
        // the end, when the upload is quick.
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let (f, len, exp) = body(t.tar_size, t.tar_sha256).await.unwrap();
        let b = TarBody::new(f, len, exp, 4096, Some(tx));
        assert_eq!(hyper::body::Body::size_hint(&b).exact(), Some(t.tar_size));
        let collected = b.collect().await.unwrap().to_bytes();
        assert_eq!(&collected[..], &data[..]);
        let m = rx.try_recv().unwrap();
        assert!(m.starts_with("uploaded 0.7 MiB; "), "{m}");
        assert!(rx.try_recv().is_err());
        // A slow upload also reports while it runs.
        if let Some(earlier) = Instant::now().checked_sub(UPLOAD_PROGRESS_EVERY) {
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
            let (f, len, exp) = body(t.tar_size, t.tar_sha256).await.unwrap();
            let mut b = TarBody::new(f, len, exp, 4096, Some(tx));
            b.remaining -= 4096;
            b.progress.as_mut().unwrap().last = earlier;
            b.report();
            let m = rx.try_recv().unwrap();
            assert!(m.starts_with("uploading: 0.0 of 0.7 MiB (0%)"), "{m}");
        }

        // A wrong hash aborts the body.
        let (f, len, _) = body(t.tar_size, t.tar_sha256).await.unwrap();
        let e = TarBody::new(f, len, Digest32::ZERO, 4096, None)
            .collect()
            .await
            .unwrap_err();
        assert!(e.to_string().contains("changed after it was hashed"), "{e}");
        // A tar shorter than declared aborts the body.
        let (f, _, exp) = body(t.tar_size, t.tar_sha256).await.unwrap();
        let e = TarBody::new(f, t.tar_size + 1, exp, 4096, None)
            .collect()
            .await
            .unwrap_err();
        assert!(e.to_string().contains("shrank"), "{e}");

        let empty = dir.join("empty.tar");
        std::fs::write(&empty, b"").unwrap();
        assert!(hash_tar(&empty).await.is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A body of `left` frames of `size` bytes each.
    struct Frames {
        left: usize,
        size: usize,
    }

    impl hyper::body::Body for Frames {
        type Data = Bytes;
        type Error = BoxError;

        fn poll_frame(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
            let this = self.get_mut();
            if this.left == 0 {
                return Poll::Ready(None);
            }
            this.left -= 1;
            Poll::Ready(Some(Ok(Frame::data(Bytes::from(vec![0x5a; this.size])))))
        }

        fn is_end_stream(&self) -> bool {
            self.left == 0
        }

        fn size_hint(&self) -> SizeHint {
            SizeHint::with_exact((self.left * self.size) as u64)
        }
    }

    /// How [`upload_against`]'s endpoint behaves.
    #[derive(Clone, Copy)]
    struct SlowEndpoint {
        /// Pause after each body frame it reads.
        read_gap: Duration,
        /// Stop reading (and never answer) after this many frames.
        stop_after: Option<usize>,
        /// Pause between the body's end and the answer.
        answer_after: Duration,
    }

    /// Uploads `frames` frames of 16 KiB to an endpoint that behaves as
    /// `ep`, over an in-memory connection with small buffers on both sides
    /// (so the endpoint's reads pace the upload), within `limits`.
    async fn upload_against(
        ep: SlowEndpoint,
        frames: usize,
        limits: UploadLimits,
    ) -> anyhow::Result<http::StatusCode> {
        let (client_io, server_io) = tokio::io::duplex(8 * 1024);
        let service = hyper::service::service_fn(
            move |req: http::Request<hyper::body::Incoming>| async move {
                let mut body = req.into_body();
                let mut read = 0usize;
                while let Some(frame) = body.frame().await {
                    frame?;
                    read += 1;
                    if ep.stop_after.is_some_and(|n| read >= n) {
                        std::future::pending::<()>().await;
                    }
                    tokio::time::sleep(ep.read_gap).await;
                }
                tokio::time::sleep(ep.answer_after).await;
                Ok::<_, hyper::Error>(http::Response::new(http_body_util::Full::new(
                    Bytes::from_static(b"{}"),
                )))
            },
        );
        tokio::spawn(async move {
            let _ = hyper::server::conn::http1::Builder::new()
                .max_buf_size(8 * 1024)
                .serve_connection(hyper_util::rt::TokioIo::new(server_io), service)
                .await;
        });
        let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
            .max_buf_size(8 * 1024)
            .handshake::<_, ReqBody>(hyper_util::rt::TokioIo::new(client_io))
            .await?;
        tokio::spawn(conn);
        let (body, clock) = ClockedBody::new(Frames {
            left: frames,
            size: 16 * 1024,
        });
        let req = http::Request::post(PATH_DEPLOY).body(body.boxed())?;
        let send = async move { Ok::<_, anyhow::Error>(sender.send_request(req).await?.status()) };
        within_upload_limits(send, &clock, limits, "test").await
    }

    /// Regression (audit A14): the upload is bounded by its progress, not
    /// by the time it takes in total, and the wait for the answer starts
    /// at its end.
    #[tokio::test]
    async fn uploads_are_bounded_by_progress_then_by_the_answer() {
        let limits = UploadLimits {
            stall: Duration::from_millis(1000),
            answer: Duration::from_millis(1000),
        };
        let started = Instant::now();
        let within = |f| tokio::time::timeout(Duration::from_secs(30), f);
        // A slow but steady upload taking longer in total than the
        // answer's limit (and the stall limit): the answer arrives.
        let steady = SlowEndpoint {
            read_gap: Duration::from_millis(25),
            stop_after: None,
            answer_after: Duration::from_millis(50),
        };
        let status = within(upload_against(steady, 40, limits))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(status, http::StatusCode::OK);
        assert!(
            started.elapsed() > limits.answer + Duration::from_millis(500),
            "the upload was too fast to show anything: {:?}",
            started.elapsed()
        );
        // An endpoint that stops reading: given up as a stall.
        let stuck = SlowEndpoint {
            stop_after: Some(2),
            ..steady
        };
        let e = within(upload_against(stuck, 30, limits))
            .await
            .unwrap()
            .unwrap_err();
        let e = format!("{e:#}");
        assert!(
            e.contains("request to test given up") && e.contains("the upload stalled"),
            "{e}"
        );
        // An endpoint that reads everything but does not answer in time.
        let silent = SlowEndpoint {
            read_gap: Duration::ZERO,
            stop_after: None,
            answer_after: Duration::from_secs(20),
        };
        let e = within(upload_against(silent, 30, limits))
            .await
            .unwrap()
            .unwrap_err();
        let e = format!("{e:#}");
        assert!(
            e.contains("did not answer within 1 s of the upload's last byte"),
            "{e}"
        );
    }

    #[tokio::test]
    async fn the_upload_clock_follows_the_body() {
        // An empty body has ended before it is sent.
        let (_, clock) = ClockedBody::new(Frames { left: 0, size: 1 });
        assert!(matches!(clock.mark(), UploadMark::Ended(_)));
        // Each frame is progress; the last one ends the upload, and
        // nothing moves the end afterwards.
        let (mut body, clock) = ClockedBody::new(Frames { left: 2, size: 1 });
        let UploadMark::Sending(start) = clock.mark() else {
            panic!("ended before any frame");
        };
        tokio::time::sleep(Duration::from_millis(5)).await;
        body.frame().await.unwrap().unwrap();
        let UploadMark::Sending(first) = clock.mark() else {
            panic!("ended after the first of two frames");
        };
        assert!(first > start);
        body.frame().await.unwrap().unwrap();
        let UploadMark::Ended(end) = clock.mark() else {
            panic!("not ended after the last frame");
        };
        clock.set(false);
        assert!(matches!(clock.mark(), UploadMark::Ended(t) if t == end));
        // A stall is reported as such, the missing answer as such.
        let limits = UploadLimits {
            stall: Duration::from_millis(20),
            answer: Duration::from_millis(30),
        };
        let e = UploadClock::new(false).expired(limits).await.to_string();
        assert!(e.contains("stalled"), "{e}");
        let e = clock.expired(limits).await.to_string();
        assert!(e.contains("did not answer"), "{e}");
    }
}
