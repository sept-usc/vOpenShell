// SPDX-License-Identifier: Apache-2.0

//! The controller socket: the endpoint connects once per deploy session.
//! The socket belongs to the endpoint's user and only its uid is accepted.
//! Sessions run one after another ([`serve`]) until one deployment is
//! closed (CLOSED: the socket is removed and the controller exits 0) or a
//! FAULT (the controller exits non-zero).
//!
//! A session that fails before ADMIT records nothing ([`SessionEnd::Refused`]):
//! the owner gets `Done{ok: false}` with the reason, and the controller
//! keeps listening, so `/v1/deploy` reopens. A failure after ADMIT appends
//! FAULT with a fixed reason that names only the step (`deploy failed at
//! step <step>`): the ledger is public, and error text from child processes
//! may echo credentials in forms the redactor does not recognize. The
//! detailed, redacted text goes only to the owner in the `DeployResponse`,
//! and to the log once the request line parsed.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context as _, anyhow, bail};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{UnixListener, UnixStream};
use vopenshell_protocol::endpoint_api::DeployResponse;
use vopenshell_protocol::{AppendResponse, EventBody, FaultBody, Phase, Writer};

use super::deploy::{self, Channel, DeployContext, Step};
use crate::attestd_client::AttestdClient;
use crate::ipc::{ControllerMessage, ControllerRequest, read_msg};
use crate::redact::Redactor;
use crate::secrets::SecretsGuard;

/// Time allowed for the endpoint's first line.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// Binds the controller socket (stale file removed, mode 0600, owned by
/// `endpoint_uid` so that the unprivileged endpoint can connect).
pub fn bind_socket(path: &Path, endpoint_uid: u32) -> anyhow::Result<UnixListener> {
    use std::os::unix::fs::PermissionsExt as _;
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(anyhow!("remove stale {}: {e}", path.display())),
    }
    let listener = UnixListener::bind(path).with_context(|| format!("bind {}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    if nix::unistd::geteuid().as_raw() != endpoint_uid {
        std::os::unix::fs::chown(path, Some(endpoint_uid), None)
            .with_context(|| format!("give {} to uid {endpoint_uid}", path.display()))?;
    }
    Ok(listener)
}

/// Accepts the next connection whose peer is the endpoint's uid.
pub async fn accept_one(listener: &UnixListener, endpoint_uid: u32) -> anyhow::Result<UnixStream> {
    loop {
        let (stream, _) = listener.accept().await?;
        match stream.peer_cred() {
            Ok(cred) if cred.uid() == endpoint_uid => return Ok(stream),
            Ok(cred) => tracing::warn!(uid = cred.uid(), "refused controller connection"),
            Err(e) => tracing::warn!(error = %e, "refused controller connection"),
        }
    }
}

/// The FAULT reason of a deployment that failed at `step`.
pub fn fault_reason(step: Step) -> String {
    format!("deploy failed at step {}", step.as_str())
}

/// Appends FAULT (best effort; logs on failure).
pub async fn append_fault(attestd: &AttestdClient, reason: &str) -> Option<AppendResponse> {
    let body = EventBody::Fault(FaultBody {
        writer: Writer::Controller,
        reason: reason.to_string(),
    });
    match attestd.append_body(&body).await {
        Ok(r) => Some(r),
        Err(e) => {
            tracing::error!(error = %e, "could not append FAULT");
            None
        }
    }
}

/// How a session ended without a FAULT.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEnd {
    /// Refused before ADMIT; nothing was recorded and deploy stays open.
    Refused(DeployResponse),
    /// CLOSED is recorded; the controller exits.
    Closed(DeployResponse),
}

impl SessionEnd {
    /// The response sent to the endpoint.
    pub fn response(&self) -> &DeployResponse {
        match self {
            SessionEnd::Refused(r) | SessionEnd::Closed(r) => r,
        }
    }
}

/// Logs a failure. Without a parsed request line the detail may quote the
/// secrets, so it goes only to the owner.
fn log_failure(step: Step, detail: &str, parsed: bool, what: &str) {
    if parsed {
        tracing::error!(step = step.as_str(), %detail, "{what}");
    } else {
        tracing::error!(
            step = step.as_str(),
            "{what} (details only in the owner's response)"
        );
    }
}

async fn report<R, W>(ch: &mut Channel<R, W>, response: DeployResponse)
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    if let Err(e) = ch.send(&ControllerMessage::Done { response }).await {
        tracing::warn!(error = %e, "could not report the result to the endpoint");
    }
}

/// A refusal before ADMIT: nothing is recorded; the owner gets the reason.
async fn refuse<R, W>(
    ctx: &DeployContext,
    ch: &mut Channel<R, W>,
    redactor: &Redactor,
    e: anyhow::Error,
    step: Step,
    parsed: bool,
) -> SessionEnd
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let detail = redactor.redact(&format!("{e:#}"));
    log_failure(step, &detail, parsed, "deploy refused before ADMIT");
    let (phase, ledger_len) = match ctx.attestd.status().await {
        Ok(s) => (s.phase, s.ledger_len),
        Err(_) => (Phase::Empty, 0),
    };
    let response = DeployResponse {
        ok: false,
        phase,
        ledger_len,
        error: Some(detail),
    };
    report(ch, response.clone()).await;
    SessionEnd::Refused(response)
}

/// A failure after ADMIT: appends FAULT with a fixed reason.
async fn fail<R, W>(
    ctx: &DeployContext,
    ch: &mut Channel<R, W>,
    redactor: &Redactor,
    e: anyhow::Error,
    step: Step,
) -> anyhow::Error
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let detail = redactor.redact(&format!("{e:#}"));
    let reason = fault_reason(step);
    log_failure(step, &detail, true, "deploy failed");
    // The boot is over (systemd powers off after the FAULT): leave no
    // on-disk copy of the provisioning identity behind meanwhile.
    if let Err(e) = super::close::shred_disk_credentials(&ctx.cli, &ctx.pki) {
        tracing::error!(error = %e, "could not shred the provisioning credential files");
    }
    let (phase, ledger_len) = match append_fault(&ctx.attestd, &reason).await {
        Some(r) => (Phase::Faulted, r.seq + 1),
        None => match ctx.attestd.status().await {
            Ok(s) => (s.phase, s.ledger_len),
            Err(_) => (Phase::Faulted, 0),
        },
    };
    report(
        ch,
        DeployResponse {
            ok: false,
            phase,
            ledger_len,
            error: Some(detail),
        },
    )
    .await;
    anyhow!("{reason}")
}

/// Runs one deploy session on `ch`. `Err` means FAULT was appended (or
/// attempted): the controller must stop.
pub async fn run_session<R, W>(
    ctx: &mut DeployContext,
    ch: &mut Channel<R, W>,
) -> anyhow::Result<SessionEnd>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let first: anyhow::Result<ControllerRequest> =
        match tokio::time::timeout(REQUEST_TIMEOUT, read_msg(&mut ch.r)).await {
            Ok(r) => r,
            Err(_) => Err(anyhow!("no deploy request within 60 s")),
        };
    let (signed, secrets, spki) = match first {
        Ok(ControllerRequest::Deploy {
            signed,
            secrets,
            endpoint_spki_sha256,
        }) => (signed, SecretsGuard::new(secrets), endpoint_spki_sha256),
        Err(e) => {
            return Ok(refuse(ctx, ch, &Redactor::new(), e, Step::Request, false).await);
        }
    };
    let redactor = Redactor::from_secrets(&secrets);
    let mut step = Step::Request;
    match deploy::run(ctx, ch, *signed, secrets, spki, &mut step).await {
        Ok(response) => {
            report(ch, response.clone()).await;
            Ok(SessionEnd::Closed(response))
        }
        Err(e) if step.is_before_admit() => Ok(refuse(ctx, ch, &redactor, e, step, true).await),
        Err(e) => Err(fail(ctx, ch, &redactor, e, step).await),
    }
}

/// Serves deploy sessions until CLOSED (Ok, after removing the socket) or
/// a FAULT (Err). A session refused before ADMIT keeps the controller
/// listening.
pub async fn serve(
    listener: UnixListener,
    socket: &Path,
    endpoint_uid: u32,
    ctx: &mut DeployContext,
) -> anyhow::Result<DeployResponse> {
    loop {
        let stream = accept_one(&listener, endpoint_uid).await?;
        let (r, w) = stream.into_split();
        let mut ch = Channel::new(r, w);
        match run_session(ctx, &mut ch).await? {
            SessionEnd::Refused(_) => {
                tracing::info!("deploy refused; listening for the next request");
            }
            SessionEnd::Closed(resp) => {
                drop(listener);
                let _ = std::fs::remove_file(socket);
                if !resp.ok {
                    bail!("deploy failed");
                }
                return Ok(resp);
            }
        }
    }
}
