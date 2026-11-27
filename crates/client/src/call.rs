// SPDX-License-Identifier: Apache-2.0

//! Agent calls over a verified session (stage deployed), to one route of
//! the serving sandbox: `/agent/<sandbox>[--<service>]/<path>`.
//!
//! The access mode is the one recorded in the appraised ledger:
//! - `restricted`: the call is signed with a caller key the verified
//!   ledger makes effective (the callers of the closed deployment, the
//!   owner key only if listed); a key other than the owner's is named in
//!   `x-vos-key`;
//! - `public`: the call is not signed, whatever key is given: the
//!   endpoint reads no signature in public mode.
//!
//! A signed call carries call signature v2
//! (`vopenshell_protocol::call::call_v2_signing_message`): `x-vos-ts`,
//! `x-vos-sig`, `x-vos-body-len`, `x-vos-body-sha256` and a fresh random
//! `x-vos-nonce`, with `Content-Length` equal to the declared length; the
//! endpoint verifies it before it reads the body. The signature is bound
//! to the session's endpoint SPKI hash and to the path as sent, so to one
//! route. It is made when the call is sent, on the connection it is sent
//! on; once the endpoint's answer on that connection named the signing
//! key in `x-vos-conn-key`, later calls by that key on it carry no
//! signature headers (design D.5.1; [`PreparedCall::send`]).
//!
//! Before sending, the client checks that the key is one the endpoint
//! accepts, that the path names the boot's serving sandbox with its
//! workload claims (W1, W2) passed, that the route is one the verified
//! ledger declares for it, and that the body fits the route's
//! `max_request_bytes`. A body from a file ([`CallBody::file`]) is hashed
//! first and streamed; it is hashed again while it is sent and the call
//! fails if the file changed. The response streams ([`CallResponse`]): its
//! body arrives as the agent sends it, its SHA-256 is computed on the way,
//! and a body that ends without its final chunk (the endpoint or the agent
//! cut it) is an error, never a short complete answer. The endpoint
//! accepts each signature once per key (replay protection).

use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use ed25519_dalek::{Signer as _, SigningKey};
use http_body_util::BodyExt as _;
use hyper::body::{Frame, Incoming, SizeHint};
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncRead, ReadBuf};
use vopenshell_protocol::call::{
    CALL_NONCE_LEN, CallKind, CallV2, call_v2_signing_message, format_body_sha256, format_nonce,
};
use vopenshell_protocol::deploy::ServiceSpec;
use vopenshell_protocol::endpoint_api::{
    AGENT_PREFIX, AgentTarget, HDR_BODY_LEN, HDR_BODY_SHA256, HDR_KEY, HDR_NONCE, HDR_SIG, HDR_TS,
    VOS_HEADER_PREFIX, format_key_header, parse_agent_target,
};
use vopenshell_protocol::{AccessMode, ClaimStatus, Digest32, LedgerTracker};
use vopenshell_verifier::Stage;
use vopenshell_verifier::claim_ids::{W1, W2};

use crate::conn::{BoxError, BufferedResponse, ReqBody, full_body};
use crate::state::now_unix;
use crate::verify::VerifiedSession;

/// Maximum agent response a buffered call reads ([`call_agent`],
/// [`CallResponse::collect`]).
pub const MAX_AGENT_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
/// How long a call may take by default, from sending it to the end of the
/// response.
pub const DEFAULT_CALL_TIMEOUT: Duration = Duration::from_secs(300);
/// The longest call a caller may ask for: the endpoint's limit for one
/// call (`MAX_CALL_SECS` in `crates/guest/src/endpoint/mod.rs`), after
/// which the endpoint itself ends it. Waiting longer gains nothing.
pub const MAX_CALL_TIMEOUT: Duration = Duration::from_secs(3600);

/// How long a call may take, counted from the moment it is sent (a
/// reconnect included; the verification before it has its own limits) to
/// the end of the response: 1 second to [`MAX_CALL_TIMEOUT`],
/// [`DEFAULT_CALL_TIMEOUT`] by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallTimeout(Duration);

impl CallTimeout {
    /// A timeout of `secs` seconds; refuses 0 and more than
    /// [`MAX_CALL_TIMEOUT`].
    pub fn from_secs(secs: u64) -> anyhow::Result<Self> {
        let max = MAX_CALL_TIMEOUT.as_secs();
        anyhow::ensure!(
            secs >= 1,
            "the call timeout must be at least 1 second (got {secs})"
        );
        anyhow::ensure!(
            secs <= max,
            "the call timeout must be at most {max} seconds, the endpoint's limit for one call (got {secs})"
        );
        Ok(Self(Duration::from_secs(secs)))
    }

    /// The timeout.
    pub fn duration(self) -> Duration {
        self.0
    }
}

impl Default for CallTimeout {
    fn default() -> Self {
        Self(DEFAULT_CALL_TIMEOUT)
    }
}

impl std::str::FromStr for CallTimeout {
    type Err = anyhow::Error;

    /// Whole seconds, as [`CallTimeout::from_secs`] takes them.
    fn from_str(s: &str) -> anyhow::Result<Self> {
        let secs: u64 = s
            .parse()
            .map_err(|_| anyhow::anyhow!("the call timeout must be whole seconds (got {s:?})"))?;
        Self::from_secs(secs)
    }
}

impl std::fmt::Display for CallTimeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} s", self.0.as_secs())
    }
}

/// A request body from a file: its length and SHA-256 from a first pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileBody {
    /// The file.
    pub path: PathBuf,
    /// Its length when it was hashed.
    pub len: u64,
    /// Its SHA-256 when it was hashed.
    pub sha256: Digest32,
}

/// A call's request body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallBody {
    /// Bytes in memory.
    Bytes(Bytes),
    /// A file, streamed and hashed again while it is sent.
    File(FileBody),
}

impl CallBody {
    /// Hashes the file at `path` and returns it as a streamed body.
    pub fn file(path: &Path) -> anyhow::Result<Self> {
        use std::io::Read as _;
        let mut f = std::fs::File::open(path)
            .map_err(|e| anyhow::anyhow!("open {}: {e}", path.display()))?;
        let mut h = Sha256::new();
        let mut len = 0u64;
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            let n = f
                .read(&mut buf)
                .map_err(|e| anyhow::anyhow!("read {}: {e}", path.display()))?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
            len += n as u64;
        }
        Ok(Self::File(FileBody {
            path: path.to_path_buf(),
            len,
            sha256: Digest32(h.finalize().into()),
        }))
    }

    /// The body's length.
    pub fn len(&self) -> u64 {
        match self {
            Self::Bytes(b) => b.len() as u64,
            Self::File(f) => f.len,
        }
    }

    /// True for an empty body.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The body's SHA-256.
    pub fn sha256(&self) -> Digest32 {
        match self {
            Self::Bytes(b) => vopenshell_protocol::sha256(b),
            Self::File(f) => f.sha256,
        }
    }

    /// The body to send.
    async fn request_body(&self) -> anyhow::Result<ReqBody> {
        Ok(match self {
            Self::Bytes(b) => full_body(b.clone()),
            Self::File(f) => {
                let file = tokio::fs::File::open(&f.path)
                    .await
                    .map_err(|e| anyhow::anyhow!("open {}: {e}", f.path.display()))?;
                FileReqBody {
                    file,
                    path: f.path.clone(),
                    remaining: f.len,
                    expected: f.sha256,
                    hasher: Sha256::new(),
                    buf: vec![0u8; 64 * 1024],
                }
                .boxed()
            }
        })
    }
}

impl From<Bytes> for CallBody {
    fn from(b: Bytes) -> Self {
        Self::Bytes(b)
    }
}

impl From<Vec<u8>> for CallBody {
    fn from(b: Vec<u8>) -> Self {
        Self::Bytes(Bytes::from(b))
    }
}

impl From<&'static [u8]> for CallBody {
    fn from(b: &'static [u8]) -> Self {
        Self::Bytes(Bytes::from_static(b))
    }
}

/// A file sent as a request body, hashed again on the way; the last chunk
/// goes out only if the file still hashes to what was signed.
struct FileReqBody {
    file: tokio::fs::File,
    path: PathBuf,
    remaining: u64,
    expected: Digest32,
    hasher: Sha256,
    buf: Vec<u8>,
}

impl hyper::body::Body for FileReqBody {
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
                    return Poll::Ready(Some(Err(format!(
                        "{} shrank while it was sent",
                        this.path.display()
                    )
                    .into())));
                }
                this.hasher.update(rb.filled());
                let chunk = Bytes::copy_from_slice(rb.filled());
                this.remaining -= n as u64;
                if this.remaining == 0 {
                    let got = Digest32(std::mem::take(&mut this.hasher).finalize().into());
                    if got != this.expected {
                        return Poll::Ready(Some(Err(format!(
                            "{} changed after it was hashed; the call was aborted",
                            this.path.display()
                        )
                        .into())));
                    }
                }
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

/// An agent call.
#[derive(Debug, Clone)]
pub struct AgentCall {
    /// HTTP method (uppercase).
    pub method: String,
    /// Request target `/agent/<sandbox>[--<service>][/<path>][?query]`
    /// (origin form).
    pub path: String,
    /// Body.
    pub body: CallBody,
    /// Extra headers (never `x-vos-*`, `host`, or framing headers).
    pub headers: Vec<(String, String)>,
}

const RESERVED_HEADERS: [&str; 5] = [
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "upgrade",
];

/// How a call is authenticated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallAuth {
    /// Signed with the owner key, which the deployment lists (restricted
    /// mode); no `x-vos-key`, which selects it.
    Owner,
    /// Signed with another listed caller key, named in `x-vos-key`
    /// (restricted mode).
    Caller([u8; 32]),
    /// Not signed (public mode).
    Unsigned,
}

impl CallAuth {
    /// True if the request carries a signature.
    pub fn signs(&self) -> bool {
        !matches!(self, CallAuth::Unsigned)
    }
}

impl std::fmt::Display for CallAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CallAuth::Owner => f.write_str("signed with the owner key"),
            CallAuth::Caller(k) => write!(f, "signed with caller key {}", format_key_header(k)),
            CallAuth::Unsigned => f.write_str("unsigned (public access)"),
        }
    }
}

/// Checks method, path and headers. The path must be
/// `/agent/<sandbox>[--<service>][/<path>][?query]` with valid names,
/// exactly as the endpoint routes it (no percent-decoding), in canonical
/// origin form.
pub fn validate_call(call: &AgentCall) -> anyhow::Result<()> {
    anyhow::ensure!(
        !call.method.is_empty() && call.method.bytes().all(|b| b.is_ascii_uppercase()),
        "method must be an uppercase HTTP method (got {:?})",
        call.method
    );
    validate_agent_path(&call.path)?;
    for (name, _) in &call.headers {
        let lower = name.to_ascii_lowercase();
        anyhow::ensure!(
            !lower.starts_with(VOS_HEADER_PREFIX) && !RESERVED_HEADERS.contains(&lower.as_str()),
            "header {name} may not be set by the caller"
        );
    }
    Ok(())
}

/// Checks an agent path: canonical origin form, and a route the endpoint
/// parses ([`agent_target`]).
pub fn validate_agent_path(path: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        path.starts_with(AGENT_PREFIX),
        "path must start with {AGENT_PREFIX}<sandbox>/ (got {path:?})"
    );
    let pq: http::uri::PathAndQuery = path
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid path {path:?}: {e}"))?;
    anyhow::ensure!(
        pq.as_str() == path,
        "path {path:?} is not in canonical origin form"
    );
    agent_target(path).map(|_| ())
}

/// The route an agent path names: `/agent/<sandbox>[--<service>]/...`.
pub fn agent_target(path: &str) -> anyhow::Result<AgentTarget<'_>> {
    parse_agent_target(path).ok_or_else(|| {
        anyhow::anyhow!(
            "path must be {AGENT_PREFIX}<sandbox>[--<service>][/<path>] with names of lowercase letters, digits and single '-' (got {path:?})"
        )
    })
}

/// The sandbox a call goes to: the `<sandbox>` of
/// `/agent/<sandbox>[--<service>]/...`.
pub fn call_sandbox(call: &AgentCall) -> anyhow::Result<&str> {
    agent_target(&call.path).map(|t| t.sandbox)
}

/// Decides how a call is authenticated in the verified ledger's access
/// mode, refusing a key the endpoint would not accept: restricted needs a
/// caller key of the closed deployment (the owner key only if listed; it is
/// then sent without `x-vos-key`, which selects it); public takes no
/// signature, so no key is used.
pub fn call_auth(tracker: &LedgerTracker, signer: Option<&SigningKey>) -> anyhow::Result<CallAuth> {
    let access = tracker
        .access()
        .ok_or_else(|| anyhow::anyhow!("the ledger has no OWNER_KEY access mode"))?;
    let owner = tracker
        .owner_pubkey()
        .ok_or_else(|| anyhow::anyhow!("the ledger has no OWNER_KEY"))?;
    let key = signer.map(|k| k.verifying_key().to_bytes());
    match (access, key) {
        (AccessMode::Public, _) => Ok(CallAuth::Unsigned),
        (AccessMode::Restricted, None) => anyhow::bail!(
            "restricted access: agent calls must be signed with a caller key the deployment lists"
        ),
        (AccessMode::Restricted, Some(k)) => {
            anyhow::ensure!(
                tracker.call_key_allowed(&k),
                "restricted access: key {} is not a caller of the deployment{}",
                format_key_header(&k),
                if k == owner {
                    " (the owner key may call only if the deployment lists it)"
                } else {
                    ""
                }
            );
            if k == owner {
                Ok(CallAuth::Owner)
            } else {
                Ok(CallAuth::Caller(k))
            }
        }
    }
}

/// The `x-vos-key` header for a caller key, which must be the signing key.
fn key_header(key: &SigningKey, auth: &CallAuth) -> anyhow::Result<Option<(&'static str, String)>> {
    match auth {
        CallAuth::Caller(k) => {
            anyhow::ensure!(
                *k == key.verifying_key().to_bytes(),
                "the caller key does not match the signing key"
            );
            Ok(Some((HDR_KEY, format_key_header(k))))
        }
        CallAuth::Owner => Ok(None),
        CallAuth::Unsigned => anyhow::bail!("an unsigned call carries no signature"),
    }
}

/// Builds the call signature v2 headers of `call` (`x-vos-ts`,
/// `x-vos-sig`, `x-vos-body-len`, `x-vos-body-sha256`, `x-vos-nonce`, and
/// `x-vos-key` for a caller key).
pub fn sign_call_v2(
    call: &CallV2<'_>,
    key: &SigningKey,
    auth: &CallAuth,
    endpoint_spki_sha256: &Digest32,
) -> anyhow::Result<Vec<(&'static str, String)>> {
    let msg = call_v2_signing_message(call, endpoint_spki_sha256)?;
    let sig = key.sign(&msg);
    let mut out = vec![
        (HDR_TS, call.ts.to_string()),
        (
            HDR_SIG,
            vopenshell_protocol::bytes::b64_encode(&sig.to_bytes()),
        ),
        (HDR_BODY_LEN, call.body_len.to_string()),
        (HDR_BODY_SHA256, format_body_sha256(&call.body_sha256)),
        (HDR_NONCE, format_nonce(&call.nonce)),
    ];
    out.extend(key_header(key, auth)?);
    Ok(out)
}

/// A fresh random nonce for call signature v2.
pub fn fresh_call_nonce() -> anyhow::Result<[u8; CALL_NONCE_LEN]> {
    let mut nonce = [0u8; CALL_NONCE_LEN];
    crate::evidence::os_random(&mut nonce)?;
    Ok(nonce)
}

/// What the verified ledger says about a call's route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallTarget {
    /// The sandbox.
    pub sandbox: String,
    /// The route, as admitted.
    pub route: ServiceSpec,
    /// The owner's interactive declaration for the sandbox.
    pub interactive: bool,
}

/// Checks that the path's sandbox is the one the verified boot serves,
/// with its workload claims (W1 and W2) passed, and that the route is one
/// the ledger declares for it.
pub fn check_route(session: &VerifiedSession, path: &str) -> anyhow::Result<CallTarget> {
    let target = agent_target(path)?;
    let sandbox = target.sandbox;
    let t = session.verified_tracker()?;
    let spec = t
        .serving_sandbox()
        .ok_or_else(|| anyhow::anyhow!("no sandbox is serving on this boot"))?;
    if t.is_per_caller() {
        // Each caller key has its own sandbox: the path must name the
        // caller's (the endpoint refuses any other with 403).
        let own = session
            .record
            .policy
            .caller_pubkey
            .as_ref()
            .and_then(|k| t.sandbox_of(k));
        match own {
            Some(own) if sandbox == spec.name => anyhow::bail!(
                "{sandbox} is the deployment's sandbox name, which no sandbox has with per-caller isolation: your key's sandbox on this boot is {own} (resolve_agent_path rewrites the path to /agent/{own}/...)"
            ),
            Some(own) => anyhow::ensure!(
                own == sandbox,
                "sandbox {sandbox} belongs to another caller: your key's sandbox on this boot is {own} (use /agent/{own}/... or /agent/{}/...)",
                spec.name
            ),
            None => anyhow::bail!(
                "this boot gives each caller key its own sandbox, and your key has none: it is not one of the callers"
            ),
        }
    } else {
        anyhow::ensure!(
            spec.name == sandbox,
            "sandbox {sandbox} is not serving: this boot serves only {}",
            spec.name
        );
    }
    let route = spec.route(target.route_name()).ok_or_else(|| {
        let names: Vec<String> = spec
            .services
            .iter()
            .map(|r| {
                if r.is_default() {
                    format!("{AGENT_PREFIX}{sandbox}/")
                } else {
                    format!("{AGENT_PREFIX}{sandbox}--{}/", r.name)
                }
            })
            .collect();
        anyhow::anyhow!(
            "sandbox {sandbox} has no route {:?} in the verified ledger (routes: {})",
            target.route_name(),
            names.join(", ")
        )
    })?;
    for id in [W1, W2] {
        let status = session.tree.find(id).map(|c| c.worst());
        anyhow::ensure!(
            status == Some(ClaimStatus::Pass),
            "the claim {id} did not pass ({})",
            status.map_or("missing".to_string(), |s| s.to_string())
        );
    }
    Ok(CallTarget {
        sandbox: sandbox.to_string(),
        route: route.clone(),
        interactive: spec.interactive,
    })
}

/// With per-caller isolation, the path a caller sends for `path`: a path
/// that names the deployment's sandbox name (the template, e.g.
/// `/agent/demo/...` or `/agent/demo--term/...`) is rewritten to name the
/// caller key's own sandbox (`/agent/demo-2/...`), so that callers need
/// not know which sandbox the deployment gave their key. The mapping is
/// the verified ledger's ([`LedgerTracker::sandbox_of`] of the session's
/// caller key), the same one the endpoint routes by, and the rewrite
/// happens before the call is signed: the signature covers the path that
/// is sent. Any other path, a path without per-caller isolation and a key
/// that is not a caller are left as they are ([`check_route`] then
/// decides). Returns the path to send and whether it was rewritten.
pub fn resolve_agent_path(session: &VerifiedSession, path: &str) -> anyhow::Result<(String, bool)> {
    let t = session.verified_tracker()?;
    let own = session
        .record
        .policy
        .caller_pubkey
        .as_ref()
        .and_then(|k| t.sandbox_of(k));
    let template = t.serving_sandbox().map(|s| s.name.as_str());
    match (t.is_per_caller(), template, own) {
        (true, Some(template), Some(own)) => {
            Ok(match rewrite_template_path(path, template, &own) {
                Some(p) => (p, true),
                None => (path.to_string(), false),
            })
        }
        _ => Ok((path.to_string(), false)),
    }
}

/// `path` with its sandbox segment `template` replaced by `own`, keeping
/// any `--<service>` and the rest; `None` if `path` does not name
/// `template` (or is not an agent path).
fn rewrite_template_path(path: &str, template: &str, own: &str) -> Option<String> {
    let target = parse_agent_target(path)?;
    if target.sandbox != template {
        return None;
    }
    let rest = &path[AGENT_PREFIX.len() + template.len()..];
    Some(format!("{AGENT_PREFIX}{own}{rest}"))
}

/// [`check_route`] for a call.
pub fn check_target(session: &VerifiedSession, call: &AgentCall) -> anyhow::Result<CallTarget> {
    check_route(session, &call.path)
}

/// A call whose response head arrived; its body arrives as it is read.
pub struct CallResponse {
    /// Status code.
    pub status: http::StatusCode,
    /// Headers.
    pub headers: http::HeaderMap,
    body: Incoming,
    deadline: tokio::time::Instant,
    timeout_text: String,
    received: u64,
    done: bool,
}

impl std::fmt::Debug for CallResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CallResponse")
            .field("status", &self.status)
            .field("received", &self.received)
            .finish_non_exhaustive()
    }
}

impl CallResponse {
    /// The next part of the body as it arrived, or `None` at its end.
    /// Fails, and the body stays incomplete, if the body is cut
    /// ("response body truncated after N bytes") or the call's timeout
    /// passes.
    pub async fn next_chunk(&mut self) -> anyhow::Result<Option<Bytes>> {
        loop {
            if self.done {
                // Complete, or failed before.
                return Ok(None);
            }
            let frame = match tokio::time::timeout_at(self.deadline, self.body.frame()).await {
                Err(_) => {
                    self.done = true;
                    anyhow::bail!("{}", self.timeout_text);
                }
                Ok(None) => {
                    self.done = true;
                    return Ok(None);
                }
                Ok(Some(Err(e))) => {
                    tracing::debug!("response body failed: {e}");
                    self.done = true;
                    anyhow::bail!("response body truncated after {} bytes", self.received);
                }
                Ok(Some(Ok(f))) => f,
            };
            let Ok(data) = frame.into_data() else {
                continue;
            };
            if data.is_empty() {
                continue;
            }
            self.received += data.len() as u64;
            return Ok(Some(data));
        }
    }

    /// Body bytes received so far.
    pub fn received(&self) -> u64 {
        self.received
    }

    /// Reads the rest of the body, at most `max` bytes in all.
    pub async fn collect(mut self, max: usize) -> anyhow::Result<BufferedResponse> {
        let mut body = Vec::new();
        while let Some(chunk) = self.next_chunk().await? {
            anyhow::ensure!(
                body.len() + chunk.len() <= max,
                "the response body is larger than {max} bytes"
            );
            body.extend_from_slice(&chunk);
        }
        Ok(BufferedResponse {
            status: self.status,
            headers: self.headers,
            body: Bytes::from(body),
        })
    }
}

/// Sends a call and waits [`DEFAULT_CALL_TIMEOUT`] for the whole answer
/// ([`call_agent_with_timeout`]).
pub async fn call_agent(
    session: &mut VerifiedSession,
    call: &AgentCall,
    signer: Option<&SigningKey>,
) -> anyhow::Result<BufferedResponse> {
    call_agent_with_timeout(session, call, signer, CallTimeout::default()).await
}

/// Sends a call and reads the whole answer (at most
/// [`MAX_AGENT_RESPONSE_BYTES`]) within `timeout` ([`start_call`]).
pub async fn call_agent_with_timeout(
    session: &mut VerifiedSession,
    call: &AgentCall,
    signer: Option<&SigningKey>,
    timeout: CallTimeout,
) -> anyhow::Result<BufferedResponse> {
    start_call(session, call, signer, timeout)
        .await?
        .collect(MAX_AGENT_RESPONSE_BYTES)
        .await
}

/// What a call is signed over, kept until it is sent: the signature is
/// made then, or left out on a connection the endpoint bound to the
/// signer's key (design D.5.1).
struct SignPlan {
    key: SigningKey,
    method: String,
    path: String,
    body_len: u64,
    body_sha256: Digest32,
}

/// A call that passed every local check and is built, not sent yet
/// ([`prepare_call`]). In restricted mode it is signed when it is sent
/// ([`PreparedCall::send`]).
pub struct PreparedCall {
    req: http::Request<ReqBody>,
    auth: CallAuth,
    sign: Option<SignPlan>,
    spki: Digest32,
    wait: Duration,
    timeout_text: String,
}

impl std::fmt::Debug for PreparedCall {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedCall")
            .field("method", self.req.method())
            .field("auth", &self.auth)
            .finish_non_exhaustive()
    }
}

impl PreparedCall {
    /// How the call is authenticated.
    pub fn auth(&self) -> &CallAuth {
        &self.auth
    }

    /// Sends the call on `session` (the one it was prepared for) and
    /// returns once the response head arrived. The call's timeout runs
    /// from now.
    ///
    /// In restricted mode the call is signed now, on the connection it is
    /// sent on (reconnecting with the key pinned if the connection
    /// closed), unless the endpoint bound that connection to the signing
    /// key (design D.5.1): such a call carries no signature header and
    /// counts for the bound key. A connection bound to another key is
    /// replaced by a pinned reconnect first.
    pub async fn send(self, session: &mut VerifiedSession) -> anyhow::Result<CallResponse> {
        let PreparedCall {
            mut req,
            auth,
            sign,
            spki,
            wait,
            timeout_text,
        } = self;
        anyhow::ensure!(
            session.conn.peer_spki_sha256 == spki,
            "the call was prepared for another endpoint"
        );
        let deadline = tokio::time::Instant::now() + wait;
        let sent = async {
            session.ensure_ready().await?;
            let signer = sign.as_ref().map(|p| p.key.verifying_key().to_bytes());
            if let Some(plan) = &sign {
                let me = plan.key.verifying_key().to_bytes();
                match session.conn.bound_key() {
                    Some(k) if k == me => {}
                    bound => {
                        if bound.is_some() {
                            session.reconnect_pinned().await?;
                        }
                        let signed = CallV2 {
                            kind: CallKind::Request,
                            method: &plan.method,
                            path: &plan.path,
                            body_len: plan.body_len,
                            body_sha256: plan.body_sha256,
                            nonce: fresh_call_nonce()?,
                            ts: now_unix(),
                        };
                        for (k, v) in sign_call_v2(&signed, &plan.key, &auth, &spki)? {
                            req.headers_mut().insert(
                                http::HeaderName::from_static(k),
                                http::HeaderValue::from_str(&v)?,
                            );
                        }
                        // The connection proof, over this connection's own
                        // exporter value: lets the endpoint bind it.
                        if let Some(exporter) = session.conn.exporter() {
                            let msg = vopenshell_protocol::call::conn_bind_signing_message(
                                &spki, &exporter,
                            );
                            let sig = vopenshell_protocol::bytes::b64_encode(
                                &ed25519_dalek::Signer::sign(&plan.key, &msg).to_bytes(),
                            );
                            req.headers_mut().insert(
                                http::HeaderName::from_static(
                                    vopenshell_protocol::endpoint_api::HDR_CONN_SIG,
                                ),
                                http::HeaderValue::from_str(&sig)?,
                            );
                        }
                    }
                }
            }
            let resp = session.conn.send_streaming(req).await?;
            if let Some(me) = signer {
                session.conn.note_binding(resp.headers(), &me);
            }
            anyhow::Ok(resp)
        };
        let resp = match tokio::time::timeout_at(deadline, sent).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) if tokio::time::Instant::now() < deadline => return Err(e),
            Ok(Err(e)) => {
                tracing::debug!("call failed at its deadline: {e:#}");
                anyhow::bail!("{timeout_text}");
            }
            Err(_) => anyhow::bail!("{timeout_text}"),
        };
        let (parts, body) = resp.into_parts();
        Ok(CallResponse {
            status: parts.status,
            headers: parts.headers,
            body,
            deadline,
            timeout_text,
            received: 0,
            done: false,
        })
    }
}

/// Checks a call and builds it, ready to send ([`PreparedCall::send`]).
/// The verified ledger's access mode decides the authentication
/// ([`call_auth`]); `signer` is the owner key or a caller key. Refuses,
/// before anything is sent, unless the session passed at stage deployed,
/// the channel is bound, the route is declared for the serving sandbox
/// whose claims passed, the body fits the route and a body file can be
/// read. The whole call, the body included, must end within `timeout` of
/// sending.
pub async fn prepare_call(
    session: &VerifiedSession,
    call: &AgentCall,
    signer: Option<&SigningKey>,
    timeout: CallTimeout,
) -> anyhow::Result<PreparedCall> {
    session.require_usable(Stage::Deployed)?;
    validate_call(call)?;
    let target = check_target(session, call)?;
    let len = call.body.len();
    let limit = target.route.max_request_bytes;
    anyhow::ensure!(
        len <= limit,
        "the request body ({len} bytes) is larger than the route's limit ({limit} bytes)"
    );
    let wait = timeout.duration();
    let auth = call_auth(session.verified_tracker()?, signer)?;
    let mut builder = http::Request::builder()
        .method(
            http::Method::from_bytes(call.method.as_bytes())
                .map_err(|e| anyhow::anyhow!("invalid method: {e}"))?,
        )
        .uri(call.path.as_str());
    for (k, v) in &call.headers {
        builder = builder.header(k.as_str(), v.as_str());
    }
    let spki = session.conn.peer_spki_sha256;
    let sign = match signer.filter(|_| auth.signs()) {
        Some(key) => {
            // A signed call declares its framing (and so does one sent
            // without signature on a bound connection).
            builder = builder.header(http::header::CONTENT_LENGTH, len.to_string());
            Some(SignPlan {
                key: key.clone(),
                method: call.method.clone(),
                path: call.path.clone(),
                body_len: len,
                body_sha256: call.body.sha256(),
            })
        }
        None => None,
    };
    let req = builder.body(call.body.request_body().await?)?;
    let timeout_text = format!(
        "sandbox {} did not answer within the call timeout ({}; at most {} s)",
        target.sandbox,
        CallTimeout(wait),
        MAX_CALL_TIMEOUT.as_secs()
    );
    Ok(PreparedCall {
        req,
        auth,
        sign,
        spki,
        wait,
        timeout_text,
    })
}

/// Sends a call and returns once the response head arrived:
/// [`prepare_call`], then [`PreparedCall::send`].
pub async fn start_call(
    session: &mut VerifiedSession,
    call: &AgentCall,
    signer: Option<&SigningKey>,
    timeout: CallTimeout,
) -> anyhow::Result<CallResponse> {
    prepare_call(session, call, signer, timeout)
        .await?
        .send(session)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Verifier as _;

    fn call(path: &str) -> AgentCall {
        AgentCall {
            method: "POST".into(),
            path: path.into(),
            body: Bytes::from_static(b"{\"q\":1}").into(),
            headers: vec![("content-type".into(), "application/json".into())],
        }
    }

    #[test]
    fn template_paths_name_the_callers_sandbox() {
        let r = |p| rewrite_template_path(p, "demo", "demo-2");
        assert_eq!(r("/agent/demo").as_deref(), Some("/agent/demo-2"));
        assert_eq!(r("/agent/demo/").as_deref(), Some("/agent/demo-2/"));
        assert_eq!(r("/agent/demo?x=1").as_deref(), Some("/agent/demo-2?x=1"));
        assert_eq!(
            r("/agent/demo/run/a?x=demo").as_deref(),
            Some("/agent/demo-2/run/a?x=demo")
        );
        assert_eq!(
            r("/agent/demo--term/ws/term").as_deref(),
            Some("/agent/demo-2--term/ws/term")
        );
        // Another sandbox, the caller's own or another caller's, is left as
        // it is (check_route refuses another caller's).
        for kept in [
            "/agent/demo-2/",
            "/agent/demo-3/x",
            "/agent/demox/",
            "/agent/dem/",
            "/v1/status",
            "/agent/Demo/",
        ] {
            assert_eq!(r(kept), None, "{kept}");
        }
        for p in ["/agent/demo/x", "/agent/demo--term/ws"] {
            validate_agent_path(&r(p).unwrap()).unwrap();
        }
    }

    #[test]
    fn validation() {
        assert!(validate_call(&call("/agent/demo/run?x=1")).is_ok());
        assert!(validate_call(&call("/agent/demo")).is_ok());
        assert!(validate_call(&call("/agent/demo?x=1")).is_ok());
        assert!(validate_call(&call("/agent/demo--term/ws")).is_ok());
        assert_eq!(call_sandbox(&call("/agent/demo-2/a/b")).unwrap(), "demo-2");
        assert_eq!(call_sandbox(&call("/agent/a--b/x")).unwrap(), "a");
        // Not an agent path, no sandbox, or a bad sandbox or route segment.
        for bad in [
            "/v1/deploy",
            "/agent",
            "/agent/",
            "/agent//x",
            "/agent/Demo/x",
            "/agent/a---b/x",
            "/agent/a--/x",
            "/agent/%64emo/x",
            "/agent/demo#frag",
            "/agent/a b",
            "/agent/abcdefghijklmnopqrst/x",
        ] {
            assert!(validate_call(&call(bad)).is_err(), "{bad}");
        }
        let mut c = call("/agent/demo/");
        c.method = "post".into();
        assert!(validate_call(&c).is_err());
        for h in ["X-Vos-Sig", "x-vos-key", "X-VOS-CALLER", "Host", "Upgrade"] {
            let mut c = call("/agent/demo/");
            c.headers.push((h.into(), "x".into()));
            assert!(validate_call(&c).is_err(), "{h}");
        }
    }

    #[test]
    fn call_timeouts() {
        assert_eq!(CallTimeout::default().duration(), Duration::from_secs(300));
        assert_eq!(DEFAULT_CALL_TIMEOUT, Duration::from_secs(300));
        for secs in [1, 120, 300, 3599, 3600] {
            assert_eq!(
                CallTimeout::from_secs(secs).unwrap().duration(),
                Duration::from_secs(secs)
            );
            let parsed: CallTimeout = secs.to_string().parse().unwrap();
            assert_eq!(parsed.duration(), Duration::from_secs(secs));
        }
        // Zero, and more than the endpoint's limit for one call, are refused.
        let e = CallTimeout::from_secs(0).unwrap_err();
        assert!(format!("{e}").contains("at least 1 second"), "{e}");
        for secs in [3601, 7200, u64::MAX] {
            let e = CallTimeout::from_secs(secs).unwrap_err();
            assert!(format!("{e}").contains("at most 3600 seconds"), "{e}");
        }
        for bad in ["", "0", "3601", "-1", "1.5", "120s", " 120", "0x78"] {
            assert!(bad.parse::<CallTimeout>().is_err(), "{bad:?}");
        }
        assert_eq!(CallTimeout::from_secs(300).unwrap().to_string(), "300 s");
    }

    #[test]
    fn signatures_match_protocol_messages() {
        let key = SigningKey::from_bytes(&[8u8; 32]);
        let spki = Digest32([0x5a; 32]);
        let body = b"{\"q\":1}";
        let v2 = CallV2 {
            kind: CallKind::Request,
            method: "POST",
            path: "/agent/demo--api/run",
            body_len: body.len() as u64,
            body_sha256: vopenshell_protocol::sha256(body),
            nonce: [7; 16],
            ts: 1_760_000_000,
        };
        let headers = sign_call_v2(&v2, &key, &CallAuth::Owner, &spki).unwrap();
        let names: Vec<&str> = headers.iter().map(|(k, _)| *k).collect();
        assert_eq!(
            names,
            [HDR_TS, HDR_SIG, HDR_BODY_LEN, HDR_BODY_SHA256, HDR_NONCE]
        );
        assert_eq!(headers[2].1, "7");
        assert_eq!(headers[4].1, "07".repeat(16));
        let sig = vopenshell_protocol::bytes::b64_decode(&headers[1].1).unwrap();
        let sig = ed25519_dalek::Signature::from_slice(&sig).unwrap();
        let msg = call_v2_signing_message(&v2, &spki).unwrap();
        key.verifying_key().verify(&msg, &sig).unwrap();
        // Bound to the endpoint key.
        let other = call_v2_signing_message(&v2, &Digest32::ZERO).unwrap();
        assert!(key.verifying_key().verify(&other, &sig).is_err());
        let ws = CallV2 {
            kind: CallKind::Websocket,
            method: "GET",
            body_len: 0,
            body_sha256: vopenshell_protocol::sha256(b""),
            ..v2.clone()
        };
        assert!(
            key.verifying_key()
                .verify(&call_v2_signing_message(&ws, &spki).unwrap(), &sig)
                .is_err()
        );

        // A caller key is named in x-vos-key; it must be the signing key.
        let pk = key.verifying_key().to_bytes();
        let headers = sign_call_v2(&v2, &key, &CallAuth::Caller(pk), &spki).unwrap();
        assert_eq!(headers[5], ("x-vos-key", format_key_header(&pk)));
        assert!(sign_call_v2(&v2, &key, &CallAuth::Caller([9; 32]), &spki).is_err());
        assert!(sign_call_v2(&v2, &key, &CallAuth::Unsigned, &spki).is_err());
        assert_ne!(fresh_call_nonce().unwrap(), fresh_call_nonce().unwrap());
    }

    #[tokio::test]
    async fn file_bodies_are_hashed_twice() {
        let dir = std::env::temp_dir().join(format!(
            "vos-call-file-{}-{}",
            std::process::id(),
            hex::encode(fresh_call_nonce().unwrap())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("body");
        let data: Vec<u8> = (0..200_000u32).map(|i| i as u8).collect();
        std::fs::write(&path, &data).unwrap();
        let body = CallBody::file(&path).unwrap();
        assert_eq!(body.len(), data.len() as u64);
        assert_eq!(body.sha256(), vopenshell_protocol::sha256(&data));
        let sent = body
            .request_body()
            .await
            .unwrap()
            .collect()
            .await
            .unwrap()
            .to_bytes();
        assert_eq!(&sent[..], &data[..]);
        // Changed after hashing: the last chunk is refused.
        let mut changed = data.clone();
        *changed.last_mut().unwrap() ^= 1;
        std::fs::write(&path, &changed).unwrap();
        let e = body
            .request_body()
            .await
            .unwrap()
            .collect()
            .await
            .unwrap_err();
        assert!(e.to_string().contains("changed after it was hashed"), "{e}");
        // Shrunk.
        std::fs::write(&path, &data[..10]).unwrap();
        let e = body
            .request_body()
            .await
            .unwrap()
            .collect()
            .await
            .unwrap_err();
        assert!(e.to_string().contains("shrank"), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
