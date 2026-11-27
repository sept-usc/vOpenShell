// SPDX-License-Identifier: Apache-2.0

//! Unix-socket JSON-lines server.
//!
//! The socket is created mode 0660 (group: the endpoint's, on gce) after
//! removing a stale socket file, in a directory that only its owner can
//! write. Each connection: the peer uid is read at accept (`SO_PEERCRED`)
//! and the connection takes one of [`MAX_CONNECTIONS`] slots, of which
//! [`ROOT_RESERVED_CONNECTIONS`] only uid 0 (the controller and the fault
//! unit) may use, so the network-facing endpoint can never take them all;
//! without a slot the connection is dropped. Then: read lines up to
//! `MAX_LINE_BYTES`, check the peer uid, decode `AttestdRequest`,
//! authorize the writer (token and uid, [`crate::auth`]), dispatch, write
//! one reply line per request. Ledger and platform work runs in
//! `spawn_blocking` under the ledger lock, which serializes every PCR 8
//! extend and every evidence assembly. `live` is read before the lock is
//! taken; if an append changed the ledger's part of the mask meanwhile
//! (IMAGE does), it is read again.
//!
//! The controller-only `live` op returns the record READBACK embeds, and
//! refuses it while any container is unknown to the ledger
//! (`LiveState::ensure_classified`), so a READBACK never records an
//! unaccounted container. Evidence shows such a container with the image
//! `unknown` instead, and the verifier fails it.
//!
//! A fatal error (the ledger is poisoned) stops the server with an error,
//! so the process exits non-zero and the unit's `OnFailure=` fires.

use std::future::Future;
use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use serde::Serialize;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Notify, Semaphore};
use vopenshell_protocol::attestd_api::{MAX_LINE_BYTES, decode_request};
use vopenshell_protocol::{
    AttestdRequest, Base64Bytes, BootId, Digest32, ErrorResponse, EvidenceBundle, EvidenceResponse,
    LedgerResponse, LiveMask, LiveResponse, LiveState, Platform, StatusResponse, Writer,
};

use crate::auth::{TokenTable, check_peer, ensure_private_dir};
use crate::error::AttestdError;
use crate::ledger::Ledger;
use crate::live::LiveCollector;
use crate::platform::AttestationPlatform;

/// Maximum concurrent connections.
pub const MAX_CONNECTIONS: usize = 32;
/// Of [`MAX_CONNECTIONS`], the slots only root peers may take.
pub const ROOT_RESERVED_CONNECTIONS: usize = 8;

/// The connection slots: the shared ones for any peer, and a reserve only
/// uid 0 may use once the shared ones are taken.
#[derive(Debug, Clone)]
pub struct ConnectionSlots {
    shared: Arc<Semaphore>,
    root: Arc<Semaphore>,
}

impl ConnectionSlots {
    /// `total` slots, of which `root_reserved` are for uid 0 only.
    pub fn new(total: usize, root_reserved: usize) -> Self {
        Self {
            shared: Arc::new(Semaphore::new(total.saturating_sub(root_reserved))),
            root: Arc::new(Semaphore::new(root_reserved)),
        }
    }

    /// A slot for a peer with `uid`: a shared one, or for root a reserved
    /// one when no shared one is free; `None` when there is none.
    pub fn try_acquire(&self, uid: u32) -> Option<tokio::sync::OwnedSemaphorePermit> {
        if let Ok(p) = Arc::clone(&self.shared).try_acquire_owned() {
            return Some(p);
        }
        if uid == 0 {
            return Arc::clone(&self.root).try_acquire_owned().ok();
        }
        None
    }
}
/// A connection that sends no complete line for this long is closed.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Shared daemon state.
pub struct AppState {
    /// The ledger; its lock also serializes evidence assembly.
    pub ledger: Mutex<Ledger>,
    /// Platform backend.
    pub platform: Arc<dyn AttestationPlatform>,
    /// Writer tokens.
    pub tokens: TokenTable,
    /// Boot ID.
    pub boot_id: BootId,
    /// Platform kind.
    pub platform_kind: Platform,
    /// Peer uids allowed on the socket.
    pub allowed_uids: Vec<u32>,
    /// Reads `live`.
    pub live: LiveCollector,
    fatal: Mutex<Option<String>>,
    fatal_notify: Notify,
}

impl std::fmt::Debug for AppState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppState")
            .field("boot_id", &self.boot_id)
            .field("platform_kind", &self.platform_kind)
            .field("allowed_uids", &self.allowed_uids)
            .finish_non_exhaustive()
    }
}

impl AppState {
    /// Builds the state around a ledger that already holds GENESIS and
    /// OWNER_KEY.
    pub fn new(
        ledger: Ledger,
        platform: Arc<dyn AttestationPlatform>,
        tokens: TokenTable,
        boot_id: BootId,
        allowed_uids: Vec<u32>,
        live: LiveCollector,
    ) -> Self {
        let platform_kind = platform.kind();
        Self {
            ledger: Mutex::new(ledger),
            platform,
            tokens,
            boot_id,
            platform_kind,
            allowed_uids,
            live,
            fatal: Mutex::new(None),
            fatal_notify: Notify::new(),
        }
    }

    fn lock_ledger(&self) -> Result<MutexGuard<'_, Ledger>, AttestdError> {
        self.ledger
            .lock()
            .map_err(|_| AttestdError::fatal("ledger lock poisoned by a panic"))
    }

    /// Records a fatal error and wakes the server so it exits.
    pub fn trigger_fatal(&self, reason: &str) {
        if let Ok(mut f) = self.fatal.lock()
            && f.is_none()
        {
            *f = Some(reason.to_string());
        }
        self.fatal_notify.notify_one();
    }

    /// The fatal reason, if any.
    pub fn fatal_reason(&self) -> Option<String> {
        self.fatal.lock().ok().and_then(|f| f.clone())
    }
}

/// Removes a stale socket file and binds a new listener with mode 0660,
/// owned by `group` if given (the endpoint's group on gce). The parent
/// directory must pass [`ensure_private_dir`] (created with the same group
/// if missing). Anything other than a socket at `path` is refused.
pub fn bind(path: &Path, group: Option<u32>) -> anyhow::Result<UnixListener> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| anyhow::anyhow!("socket path {} has no parent", path.display()))?;
    ensure_private_dir(parent, group)?;
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() => std::fs::remove_file(path)
            .map_err(|e| anyhow::anyhow!("removing stale {}: {e}", path.display()))?,
        Ok(_) => anyhow::bail!("{} exists and is not a socket", path.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => anyhow::bail!("inspecting {}: {e}", path.display()),
    }
    let listener =
        UnixListener::bind(path).map_err(|e| anyhow::anyhow!("binding {}: {e}", path.display()))?;
    if let Some(gid) = group {
        std::os::unix::fs::chown(path, None, Some(gid))
            .map_err(|e| anyhow::anyhow!("setting the group of {}: {e}", path.display()))?;
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))
        .map_err(|e| anyhow::anyhow!("setting the mode of {}: {e}", path.display()))?;
    Ok(listener)
}

/// Removes the socket file when dropped.
struct SocketGuard(PathBuf);

impl Drop for SocketGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Serves `listener` until `shutdown` completes (returns `Ok`) or a fatal
/// error occurs (returns `Err`). Removes `socket_path` on return.
pub async fn serve(
    state: Arc<AppState>,
    listener: UnixListener,
    socket_path: &Path,
    shutdown: impl Future<Output = ()>,
) -> anyhow::Result<()> {
    let _guard = SocketGuard(socket_path.to_path_buf());
    let slots = ConnectionSlots::new(MAX_CONNECTIONS, ROOT_RESERVED_CONNECTIONS);
    tokio::pin!(shutdown);
    loop {
        if let Some(reason) = state.fatal_reason() {
            anyhow::bail!("fatal: {reason}");
        }
        tokio::select! {
            () = &mut shutdown => {
                tracing::info!("shutting down");
                return Ok(());
            }
            () = state.fatal_notify.notified() => {
                let reason = state.fatal_reason().unwrap_or_else(|| "unknown".into());
                anyhow::bail!("fatal: {reason}");
            }
            accepted = listener.accept() => {
                let (stream, _) = match accepted {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::warn!(error = %e, "accept failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let peer_uid = match stream.peer_cred() {
                    Ok(c) => c.uid(),
                    Err(e) => {
                        tracing::warn!(error = %e, "cannot read peer credentials; closing");
                        continue;
                    }
                };
                let Some(permit) = slots.try_acquire(peer_uid) else {
                    tracing::warn!(peer_uid, "too many connections; dropping one");
                    continue;
                };
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    handle_connection(state, stream, peer_uid).await;
                    drop(permit);
                });
            }
        }
    }
}

async fn write_reply(w: &mut tokio::net::unix::OwnedWriteHalf, reply: &[u8]) -> bool {
    w.write_all(reply).await.is_ok() && w.write_all(b"\n").await.is_ok() && w.flush().await.is_ok()
}

async fn handle_connection(state: Arc<AppState>, stream: UnixStream, peer_uid: u32) {
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);
    loop {
        let mut buf = Vec::new();
        let read = tokio::time::timeout(
            IDLE_TIMEOUT,
            (&mut reader)
                .take(MAX_LINE_BYTES as u64 + 1)
                .read_until(b'\n', &mut buf),
        )
        .await;
        match read {
            Err(_) => return,
            Ok(Err(e)) => {
                tracing::debug!(error = %e, "read failed");
                return;
            }
            Ok(Ok(0)) => return,
            Ok(Ok(_)) => {}
        }
        let complete = buf.last() == Some(&b'\n');
        if complete {
            buf.pop();
        }
        if buf.len() > MAX_LINE_BYTES {
            let _ = write_reply(&mut w, &error_line("request line too long")).await;
            return;
        }
        if buf.iter().all(u8::is_ascii_whitespace) {
            if complete {
                continue;
            }
            return;
        }
        let reply = handle_line(&state, peer_uid, &buf).await;
        if !write_reply(&mut w, &reply).await || !complete {
            return;
        }
    }
}

fn error_line(msg: &str) -> Vec<u8> {
    serde_json::to_vec(&ErrorResponse::new(msg))
        .unwrap_or_else(|_| br#"{"ok":false,"error":"internal error"}"#.to_vec())
}

fn encode<T: Serialize>(msg: &T) -> Vec<u8> {
    match serde_json::to_vec(msg) {
        Ok(v) if v.len() <= MAX_LINE_BYTES => v,
        Ok(_) => error_line("reply too large"),
        Err(_) => error_line("internal error: cannot encode reply"),
    }
}

/// Handles one request line from a peer with `peer_uid`; returns the reply
/// line (without the trailing newline). Never panics on bad input.
pub async fn handle_line(state: &Arc<AppState>, peer_uid: u32, line: &[u8]) -> Vec<u8> {
    if let Err(e) = check_peer(peer_uid, &state.allowed_uids) {
        tracing::warn!(peer_uid, "refused peer");
        return error_line(&e.to_string());
    }
    let request: AttestdRequest = match decode_request(line) {
        Ok(r) => r,
        Err(e) => return error_line(&format!("malformed request: {e}")),
    };
    match dispatch(state, peer_uid, request).await {
        Ok(reply) => reply,
        Err(e) => {
            if let AttestdError::Fatal(reason) = &e {
                state.trigger_fatal(reason);
            }
            error_line(&e.to_string())
        }
    }
}

async fn blocking<T, F>(state: &Arc<AppState>, f: F) -> Result<T, AttestdError>
where
    T: Send + 'static,
    F: FnOnce(&AppState) -> Result<T, AttestdError> + Send + 'static,
{
    let state = Arc::clone(state);
    tokio::task::spawn_blocking(move || f(&state))
        .await
        .map_err(|e| AttestdError::fatal(format!("worker task failed: {e}")))?
}

/// Identifies the writer and requires it to be one of `allowed`.
fn require_writer(
    state: &AppState,
    token: Option<&str>,
    peer_uid: u32,
    allowed: &[Writer],
    op: &str,
) -> Result<Writer, AttestdError> {
    let writer = state
        .tokens
        .identify(token, peer_uid)
        .map_err(AttestdError::rejected)?;
    if !allowed.contains(&writer) {
        return Err(AttestdError::rejected(format!(
            "{writer} may not use the {op} op"
        )));
    }
    Ok(writer)
}

/// The ledger's part of the `live` mask (fails if the ledger is unusable).
fn live_mask(state: &AppState) -> Result<LiveMask, AttestdError> {
    let ledger = state.lock_ledger()?;
    ledger.ensure_usable()?;
    Ok(ledger.live_mask())
}

async fn read_live(state: &AppState, mask: &LiveMask) -> Result<LiveState, AttestdError> {
    state
        .live
        .collect(mask)
        .await
        .map_err(|e| AttestdError::platform(format!("reading live: {e:#}")))
}

/// Reads `live`, then assembles evidence under the ledger lock. If an
/// append changed the ledger's part of the mask in between, `live` is read
/// again.
async fn evidence_with_live(
    state: &Arc<AppState>,
    nonce: Base64Bytes,
    endpoint_spki_sha256: Digest32,
) -> Result<EvidenceBundle, AttestdError> {
    for _ in 0..3 {
        let mask = live_mask(state)?;
        let live = read_live(state, &mask).await?;
        let nonce = nonce.clone();
        let bundle = blocking(state, move |s| {
            let mut ledger = s.lock_ledger()?;
            if ledger.live_mask() != mask {
                return Ok(None);
            }
            match crate::evidence::assemble(
                &ledger,
                &*s.platform,
                &nonce,
                &endpoint_spki_sha256,
                live,
            ) {
                Err(AttestdError::Fatal(reason)) => Err(ledger.poison(reason)),
                other => other.map(Some),
            }
        })
        .await?;
        if let Some(b) = bundle {
            return Ok(b);
        }
    }
    Err(AttestdError::rejected(
        "the ledger kept changing while live was read; retry",
    ))
}

async fn dispatch(
    state: &Arc<AppState>,
    peer_uid: u32,
    request: AttestdRequest,
) -> Result<Vec<u8>, AttestdError> {
    match request {
        AttestdRequest::Append { kind, body, token } => {
            let writer = state
                .tokens
                .identify(token.as_deref(), peer_uid)
                .map_err(AttestdError::rejected)?;
            // The append runs to completion even if the client has gone
            // (it may wait for the ledger lock behind an evidence request),
            // so a client that got no reply cannot tell whether it was
            // recorded. An error reply means it was refused (or, for a
            // fatal error, that the ledger is poisoned and serves nothing).
            let resp = blocking(state, move |s| {
                let mut ledger = s.lock_ledger()?;
                ledger.append(&*s.platform, writer, kind, body)
            })
            .await?;
            Ok(encode(&resp))
        }
        AttestdRequest::Evidence {
            nonce_b64,
            endpoint_spki_sha256,
            token,
        } => {
            require_writer(
                state,
                token.as_deref(),
                peer_uid,
                &[Writer::Endpoint],
                "evidence",
            )?;
            let bundle = evidence_with_live(state, nonce_b64, endpoint_spki_sha256).await?;
            Ok(encode(&EvidenceResponse { ok: true, bundle }))
        }
        AttestdRequest::Ledger { token } => {
            require_writer(
                state,
                token.as_deref(),
                peer_uid,
                &[Writer::Endpoint, Writer::Controller],
                "ledger",
            )?;
            let events = blocking(state, |s| {
                let ledger = s.lock_ledger()?;
                ledger.ensure_usable()?;
                Ok(ledger.events().to_vec())
            })
            .await?;
            Ok(encode(&LedgerResponse { ok: true, events }))
        }
        AttestdRequest::Live { token } => {
            require_writer(
                state,
                token.as_deref(),
                peer_uid,
                &[Writer::Controller],
                "live",
            )?;
            let live = read_live(state, &live_mask(state)?).await?;
            live.ensure_classified()
                .map_err(|e| AttestdError::rejected(format!("live refused: {e}")))?;
            Ok(encode(&LiveResponse { ok: true, live }))
        }
        AttestdRequest::Status {} => {
            let resp = blocking(state, |s| {
                let ledger = s.lock_ledger()?;
                ledger.ensure_usable()?;
                let t = ledger.tracker();
                Ok(StatusResponse {
                    ok: true,
                    platform: s.platform_kind,
                    boot_id: s.boot_id,
                    phase: t.phase(),
                    ledger_len: ledger.len(),
                    head: ledger.head(),
                    access: t.access(),
                    deploy_open: t.deploy_open(),
                    serving_sandbox: t.serving_sandbox().map(|s| s.name.clone()),
                })
            })
            .await?;
            Ok(encode(&resp))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::live::tests::{fake_docker_with, inspect, openshell_labels};
    use crate::platform::mock::MockPlatform;
    use crate::testutil::{
        self, ScriptedPlatform, TestDir, admit_for, closed_body, container_id, image_body,
        image_id_for, readback_body, request, sample_request, supervisor_container,
        supervisor_image, upload, workload_container,
    };
    use serde_json::{Value, json};
    use vopenshell_protocol::attestd_api::{decode_response, encode_line};
    use vopenshell_protocol::live::UNKNOWN_IMAGE_ID;
    use vopenshell_protocol::{
        AccessMode, AppendResponse, Base64Bytes, ContainerRole, EventKind, EvidenceBundle,
        LiveContainer, Phase,
    };

    const EP: &str = "e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0";
    const CT: &str = "c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0";

    /// A `live` source with fixed units and no containers (`true` lists
    /// nothing).
    fn no_containers() -> LiveCollector {
        LiveCollector {
            docker: "true".into(),
            units: crate::live::UnitsSource::parse_static(&format!("{UNIT},{UNIT},{UNIT}"))
                .unwrap(),
            scope: vopenshell_protocol::LiveScope::All,
            supervisor_image_id: Some(supervisor_image()),
        }
    }

    const UNIT: &str = "0123456789abcdef0123456789abcdef";

    fn state_for(
        ledger: Ledger,
        platform: Arc<dyn AttestationPlatform>,
        allowed: Vec<u32>,
        live: LiveCollector,
    ) -> Arc<AppState> {
        let uids = crate::auth::WriterUids {
            endpoint: allowed.clone(),
            controller: allowed.clone(),
            endpoint_owner: None,
        };
        Arc::new(AppState::new(
            ledger,
            platform,
            TokenTable::from_values(EP.into(), CT.into()).with_uids(uids),
            testutil::BOOT_ID,
            allowed,
            live,
        ))
    }

    fn state_with(platform: Arc<dyn AttestationPlatform>, allowed: Vec<u32>) -> Arc<AppState> {
        let owner = testutil::owner_key();
        let ledger = testutil::started_ledger(&*platform, &owner, AccessMode::Restricted);
        state_for(ledger, platform, allowed, no_containers())
    }

    fn state() -> Arc<AppState> {
        state_with(Arc::new(MockPlatform::new(None).unwrap()), vec![0])
    }

    fn append_line(kind: EventKind, body: Value, token: Option<&str>) -> Vec<u8> {
        serde_json::to_vec(&AttestdRequest::Append {
            kind,
            body,
            token: token.map(str::to_string),
        })
        .unwrap()
    }

    fn evidence_line_with(nonce: &[u8], token: Option<&str>) -> Vec<u8> {
        serde_json::to_vec(&AttestdRequest::Evidence {
            nonce_b64: Base64Bytes::new(nonce.to_vec()),
            endpoint_spki_sha256: testutil::spki_hash(),
            token: token.map(str::to_string),
        })
        .unwrap()
    }

    fn evidence_line(nonce: &[u8]) -> Vec<u8> {
        evidence_line_with(nonce, Some(EP))
    }

    fn live_line(token: &str) -> Vec<u8> {
        serde_json::to_vec(&AttestdRequest::Live {
            token: Some(token.into()),
        })
        .unwrap()
    }

    fn remote_err<T: std::fmt::Debug>(r: vopenshell_protocol::Result<T>) -> String {
        match r {
            Err(vopenshell_protocol::ProtocolError::Remote(e)) => e,
            other => panic!("expected an attestd error, got {other:?}"),
        }
    }

    async fn status(s: &Arc<AppState>) -> StatusResponse {
        decode_response(&handle_line(s, 0, br#"{"op":"status"}"#).await).unwrap()
    }

    /// Appends through the socket API as the controller.
    async fn controller_append(s: &Arc<AppState>, kind: EventKind, body: Value) {
        let reply = handle_line(s, 0, &append_line(kind, body, Some(CT))).await;
        if let Err(e) = decode_response::<AppendResponse>(&reply) {
            panic!("{kind} refused: {e}");
        }
    }

    #[tokio::test]
    async fn status_and_peer_check() {
        let s = state();
        let st = status(&s).await;
        assert_eq!(st.phase, Phase::OwnerKey);
        assert_eq!(st.ledger_len, 2);
        assert_eq!(st.access, Some(AccessMode::Restricted));
        assert_eq!(st.boot_id, testutil::BOOT_ID);
        assert_eq!(st.platform, Platform::Mock);
        assert!(!st.deploy_open);
        assert_eq!(st.serving_sandbox, None);
        // Non-root peers are refused before anything is parsed.
        let reply = handle_line(&s, 1000, br#"{"op":"status"}"#).await;
        assert!(remote_err(decode_response::<StatusResponse>(&reply)).contains("not allowed"));
        // Malformed and unknown requests.
        for bad in [
            &b"not json"[..],
            br#"{"op":"reset"}"#,
            br#"{"op":"status","x":1}"#,
        ] {
            let reply = handle_line(&s, 0, bad).await;
            assert!(decode_response::<StatusResponse>(&reply).is_err());
        }
        // A request as an array (serde reads `["ledger", token]` as
        // `{"op":"ledger","token":...}`) or with an explicit null token is a
        // second encoding: refused before dispatch.
        let ledger = format!(r#"["ledger","{CT}"]"#);
        for second in [
            ledger.as_bytes(),
            br#"["status"]"#,
            br#"{"op":"ledger","token":null}"#,
        ] {
            let reply = handle_line(&s, 0, second).await;
            let e = remote_err(decode_response::<LedgerResponse>(&reply));
            assert!(
                e.contains("malformed request") && e.contains("AttestdRequest"),
                "{e}"
            );
        }
        // The encoded form is accepted.
        let reply = handle_line(
            &s,
            0,
            format!(r#"{{"op":"ledger","token":"{CT}"}}"#).as_bytes(),
        )
        .await;
        decode_response::<LedgerResponse>(&reply).unwrap();
    }

    /// Appends through the socket API as the controller and expects a
    /// refusal that contains `want`.
    async fn controller_refused(s: &Arc<AppState>, kind: EventKind, body: Value, want: &str) {
        let reply = handle_line(s, 0, &append_line(kind, body, Some(CT))).await;
        let e = remote_err(decode_response::<AppendResponse>(&reply));
        assert!(e.contains(want), "{kind}: want {want:?} in {e:?}");
    }

    #[tokio::test]
    async fn status_follows_the_deployment() {
        let platform: Arc<dyn AttestationPlatform> = Arc::new(MockPlatform::new(None).unwrap());
        let owner = testutil::owner_key();
        let ledger = testutil::gateway_ready_ledger(&*platform, &owner, AccessMode::Restricted);
        let s = state_for(ledger, Arc::clone(&platform), vec![0], no_containers());
        let st = status(&s).await;
        assert_eq!(st.phase, Phase::GatewayReady);
        assert!(st.deploy_open);
        assert_eq!(st.serving_sandbox, None);

        // ADMIT closes deploy for the boot; the sandbox serves only once
        // CLOSED is recorded.
        let req = sample_request(AccessMode::Restricted);
        let admit = admit_for(&owner, req.clone());
        controller_append(&s, EventKind::Admit, admit.clone()).await;
        for (kind, body) in [
            (EventKind::Image, image_body(&req)),
            (EventKind::Readback, readback_body(&req)),
        ] {
            let st = status(&s).await;
            assert!(!st.deploy_open);
            assert_eq!(st.serving_sandbox, None);
            controller_append(&s, kind, body).await;
        }
        // A second ADMIT is refused over the socket too.
        let mut other = request(AccessMode::Restricted, upload());
        other.sandbox.name = "other".into();
        for again in [admit.clone(), admit_for(&owner, other)] {
            controller_refused(
                &s,
                EventKind::Admit,
                again,
                "ADMIT is not allowed in phase read_back",
            )
            .await;
        }
        controller_append(&s, EventKind::Closed, closed_body(&req)).await;
        let st = status(&s).await;
        assert_eq!(st.phase, Phase::Closed);
        assert_eq!(st.ledger_len, 8);
        assert!(!st.deploy_open);
        assert_eq!(st.serving_sandbox.as_deref(), Some("demo"));
        // After CLOSED only FAULT.
        controller_refused(
            &s,
            EventKind::Admit,
            admit,
            "ADMIT is not allowed in phase closed",
        )
        .await;
        controller_refused(
            &s,
            EventKind::Closed,
            closed_body(&req),
            "CLOSED is not allowed in phase closed",
        )
        .await;
        // After a FAULT nothing serves.
        controller_append(&s, EventKind::Fault, testutil::fault(Writer::Controller)).await;
        let st = status(&s).await;
        assert_eq!(st.phase, Phase::Faulted);
        assert!(!st.deploy_open);
        assert_eq!(st.serving_sandbox, None);
    }

    #[tokio::test]
    async fn append_with_tokens() {
        let s = state();
        let ek = json!({"spki_sha256": testutil::spki_hash()});
        // No token, wrong token, controller token for an endpoint event.
        for token in [None, Some("x"), Some(CT)] {
            let reply = handle_line(
                &s,
                0,
                &append_line(EventKind::EndpointKey, ek.clone(), token),
            )
            .await;
            assert!(
                decode_response::<AppendResponse>(&reply).is_err(),
                "{token:?}"
            );
        }
        let reply = handle_line(&s, 0, &append_line(EventKind::EndpointKey, ek, Some(EP))).await;
        let r: AppendResponse = decode_response(&reply).unwrap();
        assert_eq!(r.seq, 2);
        assert_eq!(r.head, s.ledger.lock().unwrap().head());
        // A peer can never append GENESIS.
        let reply = handle_line(
            &s,
            0,
            &append_line(EventKind::Genesis, testutil::genesis_body(), Some(CT)),
        )
        .await;
        assert!(remote_err(decode_response::<AppendResponse>(&reply)).contains("may not append"));
        // The endpoint can never append a deployment event.
        let reply = handle_line(
            &s,
            0,
            &append_line(EventKind::GatewayReady, testutil::gateway_ready(), Some(EP)),
        )
        .await;
        assert!(remote_err(decode_response::<AppendResponse>(&reply)).contains("may not append"));
    }

    #[tokio::test]
    async fn evidence_op() {
        let s = state();
        // Before ENDPOINT_KEY: refused.
        let reply = handle_line(&s, 0, &evidence_line(&[1; 32])).await;
        assert!(decode_response::<EvidenceResponse>(&reply).is_err());
        let ek = json!({"spki_sha256": testutil::spki_hash()});
        handle_line(&s, 0, &append_line(EventKind::EndpointKey, ek, Some(EP))).await;
        let reply = handle_line(&s, 0, &evidence_line(&[1; 32])).await;
        let r: EvidenceResponse = decode_response(&reply).unwrap();
        let b: EvidenceBundle = r.bundle;
        b.check_shape().unwrap();
        assert_eq!(b.ledger.len(), 3);
        assert_eq!(b.mock.unwrap().pcrs[&8], s.ledger.lock().unwrap().head());
        // Short nonce refused.
        let reply = handle_line(&s, 0, &evidence_line(&[1; 8])).await;
        assert!(decode_response::<EvidenceResponse>(&reply).is_err());
        assert!(s.fatal_reason().is_none());
    }

    #[tokio::test]
    async fn evidence_ledger_and_live_need_the_right_writer() {
        let s = state();
        let ek = json!({"spki_sha256": testutil::spki_hash()});
        handle_line(&s, 0, &append_line(EventKind::EndpointKey, ek, Some(EP))).await;
        // Evidence: endpoint only.
        for token in [None, Some(CT), Some("x")] {
            let reply = handle_line(&s, 0, &evidence_line_with(&[1; 32], token)).await;
            assert!(
                decode_response::<EvidenceResponse>(&reply).is_err(),
                "{token:?}"
            );
        }
        let r: EvidenceResponse =
            decode_response(&handle_line(&s, 0, &evidence_line(&[1; 32])).await).unwrap();
        // attestd read `live` itself.
        assert_eq!(r.bundle.live.units.dockerd, UNIT);
        assert!(r.bundle.live.containers.is_empty());
        // Ledger: endpoint and controller.
        for token in [EP, CT] {
            let line = serde_json::to_vec(&AttestdRequest::Ledger {
                token: Some(token.into()),
            })
            .unwrap();
            let l: LedgerResponse = decode_response(&handle_line(&s, 0, &line).await).unwrap();
            assert_eq!(l.events.len(), 3);
        }
        let line = serde_json::to_vec(&AttestdRequest::Ledger { token: None }).unwrap();
        assert!(decode_response::<LedgerResponse>(&handle_line(&s, 0, &line).await).is_err());
        // Live: controller only.
        let l: LiveResponse = decode_response(&handle_line(&s, 0, &live_line(CT)).await).unwrap();
        assert_eq!(l.live, r.bundle.live);
        let err = remote_err(decode_response::<LiveResponse>(
            &handle_line(&s, 0, &live_line(EP)).await,
        ));
        assert!(err.contains("may not use the live op"), "{err}");
    }

    #[tokio::test]
    async fn tokens_are_bound_to_uids() {
        let platform: Arc<dyn AttestationPlatform> = Arc::new(MockPlatform::new(None).unwrap());
        let owner = testutil::owner_key();
        let ledger = testutil::started_ledger(&*platform, &owner, AccessMode::Restricted);
        let uids = crate::auth::WriterUids {
            endpoint: vec![990],
            controller: vec![0],
            endpoint_owner: None,
        };
        let s = Arc::new(AppState::new(
            ledger,
            platform,
            TokenTable::from_values(EP.into(), CT.into()).with_uids(uids.clone()),
            testutil::BOOT_ID,
            uids.allowed(),
            no_containers(),
        ));
        let ek = json!({"spki_sha256": testutil::spki_hash()});
        // Root with the endpoint token: refused; the endpoint uid: accepted.
        let reply = handle_line(
            &s,
            0,
            &append_line(EventKind::EndpointKey, ek.clone(), Some(EP)),
        )
        .await;
        assert!(remote_err(decode_response::<AppendResponse>(&reply)).contains("not accepted"));
        let reply = handle_line(&s, 990, &append_line(EventKind::EndpointKey, ek, Some(EP))).await;
        decode_response::<AppendResponse>(&reply).unwrap();
        // The endpoint uid with the controller token: refused.
        let reply = handle_line(
            &s,
            990,
            &append_line(EventKind::GatewayReady, testutil::gateway_ready(), Some(CT)),
        )
        .await;
        assert!(remote_err(decode_response::<AppendResponse>(&reply)).contains("not accepted"));
        // Evidence only from the endpoint's uid.
        assert!(
            decode_response::<EvidenceResponse>(
                &handle_line(&s, 0, &evidence_line(&[1; 32])).await
            )
            .is_err()
        );
        decode_response::<EvidenceResponse>(&handle_line(&s, 990, &evidence_line(&[1; 32])).await)
            .unwrap();
        // Other uids are refused outright.
        let reply = handle_line(&s, 1000, br#"{"op":"status"}"#).await;
        assert!(remote_err(decode_response::<StatusResponse>(&reply)).contains("not allowed"));
    }

    fn shown<'a>(live: &'a LiveState, id: &str) -> &'a LiveContainer {
        live.container(id)
            .unwrap_or_else(|| panic!("container {id} is not in live"))
    }

    fn assert_shown(live: &LiveState, id: &str, role: ContainerRole, owner: &str, image: &str) {
        let c = shown(live, id);
        assert_eq!(
            (c.role, c.owner.as_str(), c.image_id.as_str()),
            (role, owner, image),
            "{id}"
        );
    }

    #[tokio::test]
    async fn evidence_masks_live_and_live_refuses_unknown_containers() {
        let tmp = TestDir::new("mask");
        let platform: Arc<dyn AttestationPlatform> = Arc::new(MockPlatform::new(None).unwrap());
        let owner = testutil::owner_key();
        let mut ledger = testutil::gateway_ready_ledger(&*platform, &owner, AccessMode::Restricted);
        // Only ADMIT so far.
        let req = request(AccessMode::Restricted, upload());
        ledger
            .append(
                &*platform,
                Writer::Controller,
                EventKind::Admit,
                admit_for(&owner, req.clone()),
            )
            .unwrap();
        let agent_id = image_id_for(&req);
        // An image the ledger never recorded.
        let foreign = format!("sha256:{}", "9".repeat(64));
        let (w, sup) = (workload_container(), supervisor_container());
        let (stray, swapped, other) = (
            container_id(0x900),
            container_id(0x901),
            container_id(0x902),
        );
        let accounted = vec![
            inspect(&w, &openshell_labels("sandbox", "demo"), &agent_id),
            inspect(
                &sup,
                &openshell_labels("supervisor", "demo"),
                &supervisor_image(),
            ),
        ];
        let unaccounted = vec![
            // An OpenShell container in another role.
            inspect(&stray, &openshell_labels("staging", "demo"), &agent_id),
            // A second workload of the sandbox, running an image the ledger
            // did not record.
            inspect(&swapped, &openshell_labels("sandbox", "demo"), &foreign),
            // A workload of a sandbox that was never admitted.
            inspect(&other, &openshell_labels("sandbox", "other"), &agent_id),
        ];
        let all: Vec<Value> = accounted.iter().chain(&unaccounted).cloned().collect();
        let live_with = |dir: &str, containers: &[Value]| {
            let sub = tmp.path().join(dir);
            std::fs::create_dir(&sub).unwrap();
            LiveCollector {
                docker: fake_docker_with(&sub, containers),
                ..no_containers()
            }
        };
        let s = state_for(
            ledger.clone(),
            Arc::clone(&platform),
            vec![0],
            live_with("all", &all),
        );

        // Before IMAGE, nothing is accounted for.
        let reply = handle_line(&s, 0, &evidence_line(&[1; 32])).await;
        let before: EvidenceResponse = decode_response(&reply).unwrap();
        let live = &before.bundle.live;
        assert_eq!(live.containers.len(), 5);
        for id in [&w, &sup, &stray, &swapped, &other] {
            assert_shown(live, id, ContainerRole::Unknown, "", UNKNOWN_IMAGE_ID);
        }
        // An image the ledger never recorded does not appear in evidence.
        let text = String::from_utf8(reply).unwrap();
        assert!(
            !text.contains(&"9".repeat(64)),
            "an unaccounted image ID leaked"
        );
        // The READBACK-time live op refuses unknown containers.
        let err = remote_err(decode_response::<LiveResponse>(
            &handle_line(&s, 0, &live_line(CT)).await,
        ));
        assert!(err.contains("not accounted for"), "{err}");

        // Once IMAGE records the image ID, the workload shows it and
        // the supervisor is classified.
        controller_append(&s, EventKind::Image, image_body(&req)).await;
        let reply = handle_line(&s, 0, &evidence_line(&[2; 32])).await;
        let after: EvidenceResponse = decode_response(&reply).unwrap();
        let live = &after.bundle.live;
        assert_shown(live, &w, ContainerRole::Workload, "demo", &agent_id);
        assert_shown(
            live,
            &sup,
            ContainerRole::Supervisor,
            "demo",
            &supervisor_image(),
        );
        assert!(!String::from_utf8(reply).unwrap().contains(&"9".repeat(64)));
        for id in [&stray, &swapped, &other] {
            assert_shown(live, id, ContainerRole::Unknown, "", UNKNOWN_IMAGE_ID);
        }
        assert!(
            decode_response::<LiveResponse>(&handle_line(&s, 0, &live_line(CT)).await).is_err()
        );

        // Without the unaccounted containers the live op answers, with the
        // same record evidence carries.
        let clean = state_for(
            s.ledger.lock().unwrap().clone(),
            Arc::clone(&platform),
            vec![0],
            live_with("clean", &accounted),
        );
        let l: LiveResponse =
            decode_response(&handle_line(&clean, 0, &live_line(CT)).await).unwrap();
        l.live.ensure_classified().unwrap();
        assert_eq!(l.live.containers.len(), 2);
        let e: EvidenceResponse =
            decode_response(&handle_line(&clean, 0, &evidence_line(&[3; 32])).await).unwrap();
        assert_eq!(e.bundle.live, l.live);
        // Without a supervisor pin, the supervisor is unknown again.
        let unpinned = state_for(
            s.ledger.lock().unwrap().clone(),
            Arc::clone(&platform),
            vec![0],
            LiveCollector {
                supervisor_image_id: None,
                ..live_with("unpinned", &accounted)
            },
        );
        assert!(
            decode_response::<LiveResponse>(&handle_line(&unpinned, 0, &live_line(CT)).await)
                .is_err()
        );
    }

    #[tokio::test]
    async fn fatal_evidence_poisons_and_stops() {
        let p = Arc::new(ScriptedPlatform::new());
        let s = state_with(p.clone(), vec![0]);
        let ek = json!({"spki_sha256": testutil::spki_hash()});
        handle_line(&s, 0, &append_line(EventKind::EndpointKey, ek, Some(EP))).await;
        p.diverge_evidence_pcr8();
        let reply = handle_line(&s, 0, &evidence_line(&[1; 32])).await;
        assert!(remote_err(decode_response::<EvidenceResponse>(&reply)).contains("fatal"));
        assert!(s.fatal_reason().is_some());
        assert!(s.ledger.lock().unwrap().poisoned().is_some());
        // Status now fails too.
        let reply = handle_line(&s, 0, br#"{"op":"status"}"#).await;
        assert!(decode_response::<StatusResponse>(&reply).is_err());
    }

    async fn roundtrip(stream: &mut BufReader<UnixStream>, line: &[u8]) -> Vec<u8> {
        stream.get_mut().write_all(line).await.unwrap();
        let mut out = Vec::new();
        stream.read_until(b'\n', &mut out).await.unwrap();
        assert_eq!(out.pop(), Some(b'\n'));
        out
    }

    #[tokio::test]
    async fn over_a_real_socket() {
        let dir = TestDir::new("sock");
        let path = dir.path().join("attestd.sock");
        // A stale socket file is replaced; a regular file is refused.
        std::fs::write(&path, b"x").unwrap();
        assert!(bind(&path, None).is_err());
        std::fs::remove_file(&path).unwrap();
        drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
        let listener = bind(&path, None).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o660);

        let uid = nix::unistd::getuid().as_raw();
        let s = state_with(Arc::new(MockPlatform::new(None).unwrap()), vec![0, uid]);
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn({
            let s = Arc::clone(&s);
            let path = path.clone();
            async move {
                serve(s, listener, &path, async {
                    let _ = rx.await;
                })
                .await
            }
        });

        let mut c = BufReader::new(UnixStream::connect(&path).await.unwrap());
        // Several requests on one connection, blank lines ignored.
        let st: StatusResponse =
            decode_response(&roundtrip(&mut c, b"\n{\"op\":\"status\"}\n").await).unwrap();
        assert_eq!(st.ledger_len, 2);
        let line = encode_line(&AttestdRequest::Append {
            kind: EventKind::EndpointKey,
            body: json!({"spki_sha256": testutil::spki_hash()}),
            token: Some(EP.into()),
        })
        .unwrap();
        let r: AppendResponse = decode_response(&roundtrip(&mut c, &line).await).unwrap();
        assert_eq!(r.seq, 2);
        let mut ev = evidence_line(&[3; 32]);
        ev.push(b'\n');
        let e: EvidenceResponse = decode_response(&roundtrip(&mut c, &ev).await).unwrap();
        assert_eq!(e.bundle.ledger.len(), 3);

        // An over-long line gets an error and the connection is closed.
        let mut c2 = BufReader::new(UnixStream::connect(&path).await.unwrap());
        let big = vec![b' '; MAX_LINE_BYTES + 10];
        let writer = tokio::spawn(async move {
            let _ = c2.get_mut().write_all(&big).await;
            let mut out = Vec::new();
            let _ = c2.read_until(b'\n', &mut out).await;
            out
        });
        let out = writer.await.unwrap();
        assert!(String::from_utf8_lossy(&out).contains("too long"));

        tx.send(()).unwrap();
        server.await.unwrap().unwrap();
        assert!(!path.exists(), "socket removed on shutdown");
    }

    #[test]
    fn root_keeps_reserved_connections() {
        let slots = ConnectionSlots::new(MAX_CONNECTIONS, ROOT_RESERVED_CONNECTIONS);
        let endpoint_uid = 990;
        // Other peers take every shared slot...
        let mut held: Vec<_> = (0..MAX_CONNECTIONS - ROOT_RESERVED_CONNECTIONS)
            .map(|_| slots.try_acquire(endpoint_uid).unwrap())
            .collect();
        assert!(slots.try_acquire(endpoint_uid).is_none());
        // ...and root still gets the reserved ones, and only those.
        let root: Vec<_> = (0..ROOT_RESERVED_CONNECTIONS)
            .map(|_| slots.try_acquire(0).unwrap())
            .collect();
        assert!(slots.try_acquire(0).is_none());
        assert!(slots.try_acquire(endpoint_uid).is_none());
        // A freed shared slot serves anyone; root uses shared slots first.
        held.pop();
        let again = slots.try_acquire(endpoint_uid).unwrap();
        drop(root);
        drop(again);
        let r = slots.try_acquire(0).unwrap();
        assert!(slots.try_acquire(endpoint_uid).is_none());
        drop(r);
    }

    /// Through the socket: a peer that is not root gets at most the shared
    /// slots; further connections are dropped unanswered.
    #[tokio::test]
    async fn non_root_peers_cannot_take_the_reserve() {
        let dir = TestDir::new("sock-slots");
        let path = dir.path().join("a.sock");
        let listener = bind(&path, None).unwrap();
        let uid = nix::unistd::getuid().as_raw();
        if uid == 0 {
            // Root may use the reserve; nothing to show.
            return;
        }
        let s = state_with(Arc::new(MockPlatform::new(None).unwrap()), vec![uid]);
        let server = tokio::spawn({
            let s = Arc::clone(&s);
            let path = path.clone();
            async move { serve(s, listener, &path, std::future::pending()).await }
        });
        let mut held = Vec::new();
        for _ in 0..MAX_CONNECTIONS - ROOT_RESERVED_CONNECTIONS {
            let mut c = BufReader::new(UnixStream::connect(&path).await.unwrap());
            let st: StatusResponse =
                decode_response(&roundtrip(&mut c, b"{\"op\":\"status\"}\n").await).unwrap();
            assert!(st.ok);
            held.push(c);
        }
        let mut extra = BufReader::new(UnixStream::connect(&path).await.unwrap());
        let _ = extra.get_mut().write_all(b"{\"op\":\"status\"}\n").await;
        let mut out = Vec::new();
        let n = tokio::time::timeout(Duration::from_secs(5), extra.read_until(b'\n', &mut out))
            .await
            .unwrap()
            .unwrap_or(0);
        assert_eq!(n, 0, "{}", String::from_utf8_lossy(&out));
        // A freed slot is taken again.
        drop(held.pop());
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut c = BufReader::new(UnixStream::connect(&path).await.unwrap());
        let st: StatusResponse =
            decode_response(&roundtrip(&mut c, b"{\"op\":\"status\"}\n").await).unwrap();
        assert!(st.ok);
        server.abort();
    }

    #[tokio::test]
    async fn serve_exits_on_fatal() {
        let dir = TestDir::new("sock-fatal");
        let path = dir.path().join("a.sock");
        let listener = bind(&path, None).unwrap();
        let s = state();
        let server = tokio::spawn({
            let s = Arc::clone(&s);
            let path = path.clone();
            async move { serve(s, listener, &path, std::future::pending()).await }
        });
        s.trigger_fatal("test");
        let res = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap();
        assert!(res.unwrap_err().to_string().contains("test"));
    }
}
