// SPDX-License-Identifier: Apache-2.0

//! GCE metadata server client (plain HTTP to the link-local metadata
//! address with `Host: metadata.google.internal`, hyper).
//!
//! The owner key and access mode are unauthenticated instance metadata.
//! That is acceptable because attestd only records them in the ledger
//! (OWNER_KEY) and verifiers compare them with their own expected values;
//! they never trust metadata. Missing or malformed values are fatal: attestd refuses
//! to start before writing GENESIS, so a corrected VM can simply be
//! restarted.

use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::{BodyExt as _, Empty, Limited};
use hyper_util::rt::TokioIo;
use vopenshell_protocol::AccessMode;
use vopenshell_protocol::keys::parse_public_key;

use crate::ledger::ensure_canonical_key;
use crate::platform::OwnerConfig;

/// Metadata key holding the owner's Ed25519 public key (base64, 32 bytes).
pub const OWNER_KEY_ATTR: &str = "vopenshell-owner-key";
/// Metadata key holding the access mode (`restricted` or `public`).
pub const ACCESS_ATTR: &str = "vopenshell-access";
/// Metadata server address.
pub const METADATA_ADDR: &str = "169.254.169.254:80";
/// Host name sent in requests.
pub const METADATA_HOST: &str = "metadata.google.internal";
/// Attribute path prefix.
pub const ATTRIBUTES_PATH: &str = "/computeMetadata/v1/instance/attributes/";
/// Maximum attribute size accepted.
pub const MAX_ATTRIBUTE_BYTES: usize = 4096;

const PER_TRY_TIMEOUT: Duration = Duration::from_secs(5);

/// A metadata fetch failure.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FetchError {
    /// Worth retrying (network not up yet, server error).
    #[error("{0}")]
    Retryable(String),
    /// Not worth retrying (missing attribute, wrong server, bad body).
    #[error("{0}")]
    Fatal(String),
}

/// Fetches one instance attribute once. Errors on non-200, a missing
/// `Metadata-Flavor: Google` response header, or a body over
/// [`MAX_ATTRIBUTE_BYTES`].
pub async fn fetch_attribute(addr: &str, name: &str) -> Result<String, FetchError> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(FetchError::Fatal(format!("bad attribute name {name:?}")));
    }
    let retry =
        |what: &str, e: &dyn std::fmt::Display| FetchError::Retryable(format!("{what}: {e}"));
    let stream = tokio::time::timeout(PER_TRY_TIMEOUT, tokio::net::TcpStream::connect(addr))
        .await
        .map_err(|e| retry("connecting to the metadata server", &e))?
        .map_err(|e| retry("connecting to the metadata server", &e))?;
    let _ = stream.set_nodelay(true);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|e| retry("metadata HTTP handshake", &e))?;
    let conn_task = tokio::spawn(conn);
    let request = http::Request::get(format!("{ATTRIBUTES_PATH}{name}"))
        .header(http::header::HOST, METADATA_HOST)
        .header("Metadata-Flavor", "Google")
        .body(Empty::<Bytes>::new())
        .map_err(|e| FetchError::Fatal(format!("building the metadata request: {e}")))?;
    let result = tokio::time::timeout(PER_TRY_TIMEOUT, async {
        let response = sender
            .send_request(request)
            .await
            .map_err(|e| retry("metadata request", &e))?;
        let status = response.status();
        if status.is_server_error() {
            return Err(FetchError::Retryable(format!(
                "metadata server returned {status}"
            )));
        }
        if status == http::StatusCode::NOT_FOUND {
            return Err(FetchError::Fatal(format!(
                "instance metadata attribute {name} is not set"
            )));
        }
        if status != http::StatusCode::OK {
            return Err(FetchError::Fatal(format!(
                "metadata server returned {status} for {name}"
            )));
        }
        let flavor_ok = response
            .headers()
            .get("metadata-flavor")
            .is_some_and(|v| v.as_bytes() == b"Google");
        if !flavor_ok {
            return Err(FetchError::Fatal(
                "response lacks Metadata-Flavor: Google; not the metadata server".into(),
            ));
        }
        let body = Limited::new(response.into_body(), MAX_ATTRIBUTE_BYTES)
            .collect()
            .await
            .map_err(|e| FetchError::Fatal(format!("reading attribute {name}: {e}")))?
            .to_bytes();
        String::from_utf8(body.to_vec())
            .map_err(|_| FetchError::Fatal(format!("attribute {name} is not UTF-8")))
    })
    .await
    .map_err(|e| retry("metadata request", &e))
    .and_then(|r| r);
    conn_task.abort();
    result
}

/// Fetches an attribute, retrying transient failures until `deadline`; a
/// try still in flight at the deadline is abandoned.
pub async fn fetch_attribute_retry(
    addr: &str,
    name: &str,
    deadline: Instant,
) -> anyhow::Result<String> {
    let mut delay = Duration::from_millis(250);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let attempt = tokio::time::timeout(left, fetch_attribute(addr, name))
            .await
            .unwrap_or_else(|_| Err(FetchError::Retryable("deadline reached".into())));
        match attempt {
            Ok(v) => return Ok(v),
            Err(FetchError::Fatal(e)) => anyhow::bail!("{e}"),
            Err(FetchError::Retryable(e)) => {
                if Instant::now() + delay >= deadline {
                    anyhow::bail!("giving up on metadata attribute {name}: {e}");
                }
                tracing::info!(attribute = name, error = %e, "metadata not available yet; retrying");
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_secs(5));
            }
        }
    }
}

/// Fetches and parses the owner key and access mode; `timeout` bounds both
/// fetches together.
pub async fn fetch_owner_config(addr: &str, timeout: Duration) -> anyhow::Result<OwnerConfig> {
    let deadline = Instant::now() + timeout;
    let key = fetch_attribute_retry(addr, OWNER_KEY_ATTR, deadline).await?;
    let access = fetch_attribute_retry(addr, ACCESS_ATTR, deadline).await?;
    Ok(OwnerConfig {
        owner_pubkey: parse_owner_key(&key)
            .map_err(|e| anyhow::anyhow!("metadata {OWNER_KEY_ATTR}: {e}"))?,
        access: parse_access(&access)
            .map_err(|e| anyhow::anyhow!("metadata {ACCESS_ATTR}: {e}"))?,
    })
}

/// Parses the owner key attribute: surrounding whitespace trimmed, then
/// strict standard padded base64 of exactly 32 bytes that form a canonical
/// ([`ensure_canonical_key`]), non-weak Ed25519 public key.
pub fn parse_owner_key(value: &str) -> anyhow::Result<[u8; 32]> {
    let bytes = vopenshell_protocol::bytes::b64_decode(value.trim())
        .map_err(|e| anyhow::anyhow!("owner key is not standard padded base64: {e}"))?;
    let key = parse_public_key("owner key", &bytes)?;
    ensure_canonical_key("owner key", &bytes).map_err(anyhow::Error::msg)?;
    Ok(key.to_bytes())
}

/// Parses the access mode attribute (`restricted` or `public`).
pub fn parse_access(value: &str) -> anyhow::Result<AccessMode> {
    crate::config::parse_access(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use vopenshell_protocol::Base64Bytes;

    fn owner_b64() -> String {
        let k = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        Base64Bytes::new(k.verifying_key().to_bytes().to_vec()).to_b64()
    }

    #[test]
    fn owner_key_parsing() {
        let b64 = owner_b64();
        assert!(parse_owner_key(&b64).is_ok());
        assert!(parse_owner_key(&format!("  {b64}\n")).is_ok());
        // Unpadded, URL-safe and short values are refused.
        assert!(parse_owner_key(b64.trim_end_matches('=')).is_err());
        assert!(parse_owner_key(&Base64Bytes::new(vec![1; 31]).to_b64()).is_err());
        assert!(parse_owner_key("").is_err());
        let mut weak = [0u8; 32];
        weak[0] = 1;
        assert!(parse_owner_key(&Base64Bytes::new(weak.to_vec()).to_b64()).is_err());
        // A non-canonical encoding of a point is refused.
        let non_canonical = crate::ledger::tests::non_canonical_key();
        let e = parse_owner_key(&Base64Bytes::new(non_canonical.to_vec()).to_b64()).unwrap_err();
        assert!(e.to_string().contains("not canonically encoded"), "{e}");
        assert_eq!(parse_access("public\n").unwrap(), AccessMode::Public);
        assert!(parse_access("s1").is_err());
        assert!(parse_access("Allowlist").is_err());
    }

    /// A one-shot HTTP server returning `responses` in order, one per
    /// connection; returns its address and the captured requests.
    async fn fake_server(
        responses: Vec<&'static str>,
    ) -> (String, tokio::task::JoinHandle<Vec<String>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let task = tokio::spawn(async move {
            let mut seen = Vec::new();
            for resp in responses {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let mut req = Vec::new();
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = s.read(&mut buf).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    req.extend_from_slice(&buf[..n]);
                }
                seen.push(String::from_utf8_lossy(&req).into_owned());
                s.write_all(resp.as_bytes()).await.unwrap();
                s.shutdown().await.ok();
            }
            seen
        });
        (addr, task)
    }

    const OK_RESTRICTED: &str = "HTTP/1.1 200 OK\r\nMetadata-Flavor: Google\r\nContent-Length: 10\r\nConnection: close\r\n\r\nrestricted";

    #[tokio::test]
    async fn fetch_ok_and_request_shape() {
        let (addr, task) = fake_server(vec![OK_RESTRICTED]).await;
        let v = fetch_attribute(&addr, ACCESS_ATTR).await.unwrap();
        assert_eq!(v, "restricted");
        let seen = task.await.unwrap();
        let req = seen[0].to_ascii_lowercase();
        assert!(
            req.starts_with(
                "get /computemetadata/v1/instance/attributes/vopenshell-access http/1.1"
            )
        );
        assert!(req.contains("metadata-flavor: google"));
        assert!(req.contains("host: metadata.google.internal"));
    }

    #[tokio::test]
    async fn fetch_failures() {
        let (addr, _t) = fake_server(vec![
            "HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nprivate",
        ])
        .await;
        assert!(matches!(
            fetch_attribute(&addr, ACCESS_ATTR).await,
            Err(FetchError::Fatal(_))
        ));
        let (addr, _t) = fake_server(vec![
            "HTTP/1.1 404 Not Found\r\nMetadata-Flavor: Google\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        ])
        .await;
        assert!(matches!(
            fetch_attribute(&addr, ACCESS_ATTR).await,
            Err(FetchError::Fatal(_))
        ));
        let (addr, _t) = fake_server(vec![
            "HTTP/1.1 503 Unavailable\r\nMetadata-Flavor: Google\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        ])
        .await;
        assert!(matches!(
            fetch_attribute(&addr, ACCESS_ATTR).await,
            Err(FetchError::Retryable(_))
        ));
        let big: &'static str = Box::leak(
            format!(
                "HTTP/1.1 200 OK\r\nMetadata-Flavor: Google\r\nContent-Length: {n}\r\nConnection: close\r\n\r\n{}",
                "a".repeat(MAX_ATTRIBUTE_BYTES + 1),
                n = MAX_ATTRIBUTE_BYTES + 1
            )
            .into_boxed_str(),
        );
        let (addr, _t) = fake_server(vec![big]).await;
        assert!(matches!(
            fetch_attribute(&addr, ACCESS_ATTR).await,
            Err(FetchError::Fatal(_))
        ));
        assert!(matches!(
            fetch_attribute(&addr, "../x").await,
            Err(FetchError::Fatal(_))
        ));
        // Nothing listening: retryable.
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead = l.local_addr().unwrap().to_string();
        drop(l);
        assert!(matches!(
            fetch_attribute(&dead, ACCESS_ATTR).await,
            Err(FetchError::Retryable(_))
        ));
    }

    /// A metadata response carrying `body`.
    fn ok_response(body: &str) -> &'static str {
        Box::leak(
            format!(
                "HTTP/1.1 200 OK\r\nMetadata-Flavor: Google\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .into_boxed_str(),
        )
    }

    #[tokio::test]
    async fn retry_then_owner_config() {
        let key_resp = ok_response(&format!("{}\n", owner_b64()));
        let (addr, task) = fake_server(vec![
            "HTTP/1.1 500 Oops\r\nMetadata-Flavor: Google\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            key_resp,
            OK_RESTRICTED,
        ])
        .await;
        let cfg = fetch_owner_config(&addr, Duration::from_secs(20))
            .await
            .unwrap();
        assert_eq!(cfg.access, AccessMode::Restricted);
        assert_eq!(
            Base64Bytes::new(cfg.owner_pubkey.to_vec()).to_b64(),
            owner_b64()
        );
        assert_eq!(task.await.unwrap().len(), 3);
    }

    #[tokio::test]
    async fn legacy_or_bad_access_values_are_fatal() {
        for value in ["s1", "Private", ""] {
            let key_resp = ok_response(&owner_b64());
            let (addr, _t) = fake_server(vec![key_resp, ok_response(value)]).await;
            let e = fetch_owner_config(&addr, Duration::from_secs(20))
                .await
                .unwrap_err();
            assert!(e.to_string().contains(ACCESS_ATTR), "{value}: {e}");
        }
    }

    #[tokio::test]
    async fn owner_config_timeout_is_one_overall_deadline() {
        // A server that accepts connections and never answers: without an
        // overall deadline each try would run its full per-try timeout.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let hold = tokio::spawn(async move {
            let mut open = Vec::new();
            while let Ok((s, _)) = listener.accept().await {
                open.push(s);
            }
        });
        let start = Instant::now();
        let e = fetch_owner_config(&addr, Duration::from_millis(800))
            .await
            .unwrap_err();
        assert!(e.to_string().contains("giving up"), "{e}");
        assert!(
            start.elapsed() < PER_TRY_TIMEOUT,
            "took {:?}",
            start.elapsed()
        );
        hold.abort();
    }
}
