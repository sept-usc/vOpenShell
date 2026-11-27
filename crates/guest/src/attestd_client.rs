// SPDX-License-Identifier: Apache-2.0

//! Client for attestd's JSON-lines socket (`vopenshell_protocol::attestd_api`).
//! One connection per request; replies decoded with `decode_response`.
//!
//! A failed call says whether attestd answered ([`CallError`]): attestd
//! finishes a request even after its client has gone (an append runs to
//! completion under the ledger lock before the reply is written), so a
//! timeout or a lost reply says nothing about whether an append was
//! recorded. Only an explicit `{"ok":false}` reply means attestd finished
//! the request and refused it.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, anyhow, bail};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::UnixStream;
use vopenshell_protocol::ProtocolError;
use vopenshell_protocol::attestd_api::{MAX_LINE_BYTES, decode_response, encode_line};
use vopenshell_protocol::{
    AppendResponse, AttestdRequest, Base64Bytes, Digest32, EventBody, EventKind, EvidenceBundle,
    EvidenceResponse, LedgerEvent, LedgerResponse, LiveResponse, LiveState, Phase, StatusResponse,
};

use crate::facts::LedgerFacts;

/// Timeout for `append` and `status`.
const SHORT_TIMEOUT: Duration = Duration::from_secs(15);
/// Timeout for `evidence` (TPM quote and SNP report).
const EVIDENCE_TIMEOUT: Duration = Duration::from_secs(90);

/// A failed attestd call.
#[derive(Debug, thiserror::Error)]
pub enum CallError {
    /// The request never reached attestd: it could not be encoded, failed
    /// the local body check, or the connection was refused.
    #[error(transparent)]
    NotSent(anyhow::Error),
    /// attestd answered `{"ok":false}`: it finished the request and refused
    /// it.
    #[error(transparent)]
    Rejected(anyhow::Error),
    /// The request may have reached attestd, but no reply was decoded (an
    /// I/O error, a timeout, a lost or malformed reply). attestd may still
    /// complete the request.
    #[error(transparent)]
    Unanswered(anyhow::Error),
}

impl CallError {
    /// True if attestd cannot have carried the request out: it was never
    /// sent, or attestd answered and refused it. False when the outcome is
    /// unknown ([`CallError::Unanswered`]).
    pub fn not_carried_out(&self) -> bool {
        matches!(self, CallError::NotSent(_) | CallError::Rejected(_))
    }

    /// Adds `context` to the message and keeps the kind.
    fn context(self, context: String) -> Self {
        match self {
            CallError::NotSent(e) => CallError::NotSent(e.context(context)),
            CallError::Rejected(e) => CallError::Rejected(e.context(context)),
            CallError::Unanswered(e) => CallError::Unanswered(e.context(context)),
        }
    }
}

/// attestd client.
#[derive(Clone)]
pub struct AttestdClient {
    socket: PathBuf,
    token: Option<String>,
    /// Timeout of `append`, `status` and `ledger` ([`SHORT_TIMEOUT`]).
    short_timeout: Duration,
}

impl std::fmt::Debug for AttestdClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttestdClient")
            .field("socket", &self.socket)
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl AttestdClient {
    /// A client without a writer token (evidence and status only).
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
            token: None,
            short_timeout: SHORT_TIMEOUT,
        }
    }

    /// A writer client with a known token.
    pub fn with_token(socket: impl Into<PathBuf>, token: impl Into<String>) -> Self {
        Self {
            socket: socket.into(),
            token: Some(token.into()),
            short_timeout: SHORT_TIMEOUT,
        }
    }

    /// The same client with another timeout for `append`, `status` and
    /// `ledger` (tests of slow or silent attestd replies).
    #[cfg(test)]
    pub fn with_short_timeout(mut self, timeout: Duration) -> Self {
        self.short_timeout = timeout;
        self
    }

    /// A writer client; reads the token file (trimmed, non-empty).
    pub fn with_token_file(socket: impl Into<PathBuf>, token_file: &Path) -> anyhow::Result<Self> {
        let raw = std::fs::read_to_string(token_file)
            .with_context(|| format!("read token file {}", token_file.display()))?;
        let token = raw.trim();
        if token.is_empty() || token.len() > 256 || token.chars().any(char::is_whitespace) {
            bail!("token file {} is malformed", token_file.display());
        }
        Ok(Self::with_token(socket, token))
    }

    async fn request<T: DeserializeOwned + Serialize>(
        &self,
        req: &AttestdRequest,
        timeout: Duration,
    ) -> Result<T, CallError> {
        let line = encode_line(req).map_err(|e| CallError::NotSent(e.into()))?;
        let fut = async {
            let mut stream = UnixStream::connect(&self.socket).await.map_err(|e| {
                CallError::NotSent(
                    anyhow::Error::new(e)
                        .context(format!("connect to attestd at {}", self.socket.display())),
                )
            })?;
            let unanswered = |e: std::io::Error| CallError::Unanswered(e.into());
            stream.write_all(&line).await.map_err(unanswered)?;
            stream.flush().await.map_err(unanswered)?;
            let mut reader = BufReader::new(stream).take(MAX_LINE_BYTES as u64 + 1);
            let mut reply = Vec::new();
            reader
                .read_until(b'\n', &mut reply)
                .await
                .map_err(unanswered)?;
            if reply.last() != Some(&b'\n') {
                return Err(CallError::Unanswered(anyhow!(
                    "attestd reply is truncated or too long"
                )));
            }
            reply.pop();
            decode_response::<T>(&reply).map_err(|e| match e {
                ProtocolError::Remote(_) => CallError::Rejected(anyhow!("attestd: {e}")),
                e => CallError::Unanswered(anyhow!("attestd: {e}")),
            })
        };
        tokio::time::timeout(timeout, fut).await.map_err(|_| {
            let within = if timeout.subsec_millis() == 0 {
                format!("{} s", timeout.as_secs())
            } else {
                format!("{} ms", timeout.as_millis())
            };
            CallError::Unanswered(anyhow!("attestd did not answer within {within}"))
        })?
    }

    /// Appends an event. The error says whether attestd answered
    /// ([`CallError`]).
    pub async fn append(&self, kind: EventKind, body: Value) -> Result<AppendResponse, CallError> {
        let req = AttestdRequest::Append {
            kind,
            body,
            token: self.token.clone(),
        };
        let resp: AppendResponse = self
            .request(&req, self.short_timeout)
            .await
            .map_err(|e| e.context(format!("append {kind}")))?;
        if !resp.ok {
            // `decode_response` returns a typed reply only for `ok: true`.
            return Err(CallError::Unanswered(anyhow!(
                "attestd's reply to append {kind} is inconsistent"
            )));
        }
        Ok(resp)
    }

    /// Appends a typed body (checked locally against the protocol rules
    /// first; a body that fails the check is not sent).
    pub async fn append_body(&self, body: &EventBody) -> Result<AppendResponse, CallError> {
        let kind = body.kind();
        let value = body
            .to_value()
            .and_then(|value| EventBody::from_event(kind, &value).map(|_| value))
            .map_err(|e| CallError::NotSent(anyhow!("{kind} body is invalid: {e}")))?;
        self.append(kind, value).await
    }

    /// Requests an evidence bundle (endpoint token) and checks that it
    /// echoes the request. attestd reads `live` itself.
    pub async fn evidence(
        &self,
        nonce: Base64Bytes,
        endpoint_spki_sha256: Digest32,
    ) -> anyhow::Result<EvidenceBundle> {
        let req = AttestdRequest::Evidence {
            nonce_b64: nonce.clone(),
            endpoint_spki_sha256,
            token: self.token.clone(),
        };
        let resp: EvidenceResponse = self
            .request(&req, EVIDENCE_TIMEOUT)
            .await
            .context("evidence")?;
        let bundle = resp.bundle;
        bundle.check_shape()?;
        if bundle.nonce_b64 != nonce || bundle.endpoint_spki_sha256 != endpoint_spki_sha256 {
            bail!("attestd evidence does not echo the request");
        }
        Ok(bundle)
    }

    /// The ledger events (no quote).
    pub async fn ledger(&self) -> anyhow::Result<Vec<LedgerEvent>> {
        let resp: LedgerResponse = self
            .request(
                &AttestdRequest::Ledger {
                    token: self.token.clone(),
                },
                self.short_timeout,
            )
            .await
            .context("ledger")?;
        Ok(resp.events)
    }

    /// The `live` record as attestd reads it now (controller token).
    pub async fn live(&self) -> anyhow::Result<LiveState> {
        let resp: LiveResponse = self
            .request(
                &AttestdRequest::Live {
                    token: self.token.clone(),
                },
                EVIDENCE_TIMEOUT,
            )
            .await
            .context("live")?;
        Ok(resp.live)
    }

    /// Requests the status.
    pub async fn status(&self) -> anyhow::Result<StatusResponse> {
        self.request(&AttestdRequest::Status {}, self.short_timeout)
            .await
            .context("status")
    }

    /// Reads and parses the ledger. ENDPOINT_KEY must be recorded and equal
    /// `endpoint_spki_sha256`.
    pub async fn ledger_facts(
        &self,
        endpoint_spki_sha256: Digest32,
    ) -> anyhow::Result<LedgerFacts> {
        let facts = LedgerFacts::from_events(&self.ledger().await?)?;
        if facts.endpoint_spki_sha256 != Some(endpoint_spki_sha256) {
            bail!("ENDPOINT_KEY in the ledger differs from the endpoint key");
        }
        Ok(facts)
    }

    /// Polls `status` until `done(phase)` is true. Fails when `fatal(phase)`
    /// is true, on FAULT, or after `timeout`.
    pub async fn wait_for_phase(
        &self,
        done: impl Fn(Phase) -> bool,
        fatal: impl Fn(Phase) -> bool,
        timeout: Duration,
        what: &str,
    ) -> anyhow::Result<StatusResponse> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            match self.status().await {
                Ok(s) if done(s.phase) => return Ok(s),
                Ok(s) if s.phase == Phase::Faulted || fatal(s.phase) => {
                    bail!("waiting for {what}: ledger is in phase {}", s.phase)
                }
                Ok(_) => {}
                Err(e) => tracing::debug!(error = %e, "attestd status not available yet"),
            }
            if tokio::time::Instant::now() >= deadline {
                bail!("timed out waiting for {what}");
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{CONTROLLER_TOKEN, ENDPOINT_TOKEN, MockAttestd, TempDir, owner_key};
    use serde_json::json;
    use vopenshell_protocol::AccessMode;

    #[tokio::test]
    async fn append_status_evidence_roundtrip() {
        let tmp = TempDir::new("attestd");
        let mock = MockAttestd::start(tmp.path(), &owner_key(), AccessMode::Public);
        let ep = AttestdClient::with_token(&mock.socket, ENDPOINT_TOKEN);
        let st = ep.status().await.unwrap();
        assert_eq!(st.phase, Phase::OwnerKey);
        assert_eq!(st.access, Some(AccessMode::Public));
        assert!(!st.deploy_open);
        // Before ENDPOINT_KEY, `ledger_facts` fails: there is no recorded
        // key to match (the check is in this client, not in attestd).
        assert!(ep.ledger_facts(Digest32([5; 32])).await.is_err());
        let r = ep
            .append(
                EventKind::EndpointKey,
                json!({"spki_sha256": Digest32([5; 32]).to_hex()}),
            )
            .await
            .unwrap();
        assert_eq!(r.seq, 2);
        let facts = ep.ledger_facts(Digest32([5; 32])).await.unwrap();
        assert_eq!(facts.access, AccessMode::Public);
        assert_eq!(facts.len, 3);
        assert_eq!(facts.head, r.head);
        // Wrong SPKI is refused.
        assert!(ep.ledger_facts(Digest32([6; 32])).await.is_err());
        // A controller may not write ENDPOINT_KEY; phase violations fail.
        let ct = AttestdClient::with_token(&mock.socket, CONTROLLER_TOKEN);
        assert!(
            ct.append(
                EventKind::EndpointKey,
                json!({"spki_sha256": "00".repeat(32)})
            )
            .await
            .is_err()
        );
        // No token: refused.
        let anon = AttestdClient::new(&mock.socket);
        assert!(
            anon.append(
                EventKind::Fault,
                json!({"writer": "endpoint", "reason": "x"})
            )
            .await
            .is_err()
        );
        // A typed body is checked locally first.
        let bad = EventBody::Fault(vopenshell_protocol::FaultBody {
            writer: vopenshell_protocol::Writer::Endpoint,
            reason: " ".into(),
        });
        assert!(ep.append_body(&bad).await.is_err());
        assert_eq!(mock.kinds().len(), 3);
    }

    /// A server that answers every request on `socket` with `reply`, or
    /// keeps the connection open without an answer (`None`).
    fn scripted_server(socket: &Path, reply: Option<&'static [u8]>) {
        let listener = tokio::net::UnixListener::bind(socket).unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let (r, mut w) = stream.into_split();
                    let mut line = Vec::new();
                    let _ = BufReader::new(r).read_until(b'\n', &mut line).await;
                    match reply {
                        Some(reply) => {
                            let _ = w.write_all(reply).await;
                        }
                        None => {
                            let _keep = w;
                            std::future::pending::<()>().await;
                        }
                    }
                });
            }
        });
    }

    fn fault_body() -> Value {
        json!({"writer": "controller", "reason": "x"})
    }

    /// Only an explicit `{"ok":false}`, or a request that was never sent,
    /// says attestd did not carry the append out.
    #[tokio::test]
    async fn call_errors_tell_a_refusal_from_no_answer() {
        let tmp = TempDir::new("attestd-errors");
        // No socket: never sent.
        let c = AttestdClient::with_token(tmp.path().join("absent.sock"), CONTROLLER_TOKEN);
        let e = c.append(EventKind::Fault, fault_body()).await.unwrap_err();
        assert!(matches!(e, CallError::NotSent(_)), "{e:?}");
        assert!(e.not_carried_out());
        assert!(format!("{e:#}").contains("connect to attestd at"), "{e:#}");
        // A body that fails the local check is not sent either.
        let bad = EventBody::Fault(vopenshell_protocol::FaultBody {
            writer: vopenshell_protocol::Writer::Controller,
            reason: " ".into(),
        });
        let e = c.append_body(&bad).await.unwrap_err();
        assert!(matches!(e, CallError::NotSent(_)), "{e:?}");

        // attestd refused the append.
        let mock = MockAttestd::start(tmp.path(), &owner_key(), AccessMode::Public);
        let ct = AttestdClient::with_token(&mock.socket, CONTROLLER_TOKEN);
        let e = ct
            .append(
                EventKind::EndpointKey,
                json!({"spki_sha256": "00".repeat(32)}),
            )
            .await
            .unwrap_err();
        assert!(matches!(e, CallError::Rejected(_)), "{e:?}");
        assert!(e.not_carried_out());
        assert!(
            format!("{e:#}").starts_with("append ENDPOINT_KEY: "),
            "{e:#}"
        );

        // A canonical `{"ok":false}` line is a refusal; anything else
        // leaves the outcome unknown.
        let cases: [(&'static [u8], bool); 6] = [
            (b"{\"ok\":false,\"error\":\"refused\"}\n", true),
            // No newline: truncated.
            (b"{\"ok\":false,\"error\":\"refused\"}", false),
            (b"{\"ok\":false,\"error\":\"refused\",\"x\":1}\n", false),
            (b"{\"ok\":true}\n", false),
            (b"not json\n", false),
            (b"", false),
        ];
        for (i, (reply, refused)) in cases.into_iter().enumerate() {
            let socket = tmp.path().join(format!("s{i}.sock"));
            scripted_server(&socket, Some(reply));
            let c = AttestdClient::with_token(&socket, CONTROLLER_TOKEN);
            let e = c.append(EventKind::Fault, fault_body()).await.unwrap_err();
            assert_eq!(e.not_carried_out(), refused, "{i}: {e:?}");
            assert_eq!(matches!(e, CallError::Rejected(_)), refused, "{i}: {e:?}");
            assert!(!matches!(e, CallError::NotSent(_)), "{i}: {e:?}");
            // `status` reports the same failure as an ordinary error.
            assert!(c.status().await.is_err());
        }

        // No answer within the timeout.
        let socket = tmp.path().join("silent.sock");
        scripted_server(&socket, None);
        let c = AttestdClient::with_token(&socket, CONTROLLER_TOKEN)
            .with_short_timeout(Duration::from_millis(200));
        let e = c.append(EventKind::Fault, fault_body()).await.unwrap_err();
        assert!(matches!(e, CallError::Unanswered(_)), "{e:?}");
        assert!(!e.not_carried_out());
        assert!(
            format!("{e:#}").contains("attestd did not answer within 200 ms"),
            "{e:#}"
        );
    }

    #[tokio::test]
    async fn token_file_and_wait() {
        let tmp = TempDir::new("attestd-tok");
        let tok = tmp.path().join("t");
        std::fs::write(&tok, format!("{ENDPOINT_TOKEN}\n")).unwrap();
        let c = AttestdClient::with_token_file(tmp.path().join("s"), &tok).unwrap();
        assert!(format!("{c:?}").contains("<redacted>"));
        std::fs::write(&tok, "  \n").unwrap();
        assert!(AttestdClient::with_token_file(tmp.path().join("s"), &tok).is_err());

        let mock = MockAttestd::start(tmp.path(), &owner_key(), AccessMode::Restricted);
        let c = AttestdClient::new(&mock.socket);
        let s = c
            .wait_for_phase(
                |p| p == Phase::OwnerKey,
                |_| false,
                Duration::from_secs(2),
                "owner key",
            )
            .await
            .unwrap();
        assert_eq!(s.phase, Phase::OwnerKey);
        let e = c
            .wait_for_phase(
                |p| p == Phase::Closed,
                |p| p == Phase::Faulted,
                Duration::from_millis(600),
                "CLOSED",
            )
            .await
            .unwrap_err();
        assert!(e.to_string().contains("timed out"));
        // A fatal phase ends the wait at once.
        let e = c
            .wait_for_phase(
                |p| p == Phase::Closed,
                |p| p == Phase::OwnerKey,
                Duration::from_secs(5),
                "CLOSED",
            )
            .await
            .unwrap_err();
        assert!(e.to_string().contains("phase owner_key"), "{e}");
    }
}
