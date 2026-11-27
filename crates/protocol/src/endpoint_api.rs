// SPDX-License-Identifier: Apache-2.0

//! The endpoint's HTTPS API (per-boot self-signed certificate; the client
//! pins the SPKI after verifying evidence on the same connection).
//!
//! - `POST /v1/evidence`, body [`EvidenceRequest`] -> [`crate::EvidenceBundle`]
//! - `POST /v1/deploy`, headers [`HDR_DEPLOY`] and [`HDR_SECRETS`], body the
//!   image tar ([`crate::deploy::ImageSource::upload_len`] bytes) ->
//!   [`DeployResponse`].
//!   Accepted while [`crate::tracker::LedgerTracker::deploy_open`] holds,
//!   one session at a time; [`crate::admit::admit_check`] runs before the
//!   body is read, and a failure before ADMIT records nothing and leaves
//!   deploy open. Any other outcome closes it for the rest of the boot.
//! - `GET /v1/status` -> [`EndpointStatus`]
//! - `ANY /agent/<sandbox>/<rest>` for the serving sandbox (only once
//!   CLOSED is recorded), and `/agent/<sandbox>--<service>/<rest>` for a
//!   named route ([`parse_agent_target`]; the endpoint serves only the
//!   routes of the admitted spec, [`crate::deploy::SandboxSpec::services`]).
//!   In `restricted` access mode the call needs [`HDR_TS`], [`HDR_SIG`],
//!   [`HDR_BODY_LEN`], [`HDR_BODY_SHA256`] and [`HDR_NONCE`] (see
//!   [`crate::call`]) and optionally [`HDR_KEY`] to select the signing key
//!   (absent: the owner key), unless it carries none of them on a
//!   connection bound to a key by an earlier signed call ([`HDR_CONN_KEY`]);
//!   `public` takes no signature. Proxied to the gateway service route
//!   [`GATEWAY_ADDR`] with the `Host` of [`service_host`] and the
//!   `/agent/<sandbox>[--<service>]` prefix removed. The endpoint strips
//!   every inbound `x-vos-*` header and, in restricted mode, adds
//!   [`HDR_CALLER`] with the verified key.
//!
//! Errors are [`ApiError`] JSON with a 4xx/5xx status.

use serde::{Deserialize, Serialize};

use crate::bytes::{Base64Bytes, BootId, b64_decode, b64_encode};
use crate::common::{AccessMode, Platform};
use crate::deploy::{MAX_REQUEST_CANONICAL_BYTES, MAX_SECRETS_CANONICAL_BYTES, is_sandbox_name};
use crate::error::{ProtocolError, Result};
use crate::keys::{PUBLIC_KEY_LEN, parse_public_key};
use crate::ledger::Phase;

/// Evidence path.
pub const PATH_EVIDENCE: &str = "/v1/evidence";
/// Deploy path.
pub const PATH_DEPLOY: &str = "/v1/deploy";
/// Status path.
pub const PATH_STATUS: &str = "/v1/status";
/// Agent proxy prefix: `/agent/<sandbox>[--<service>]/...`.
pub const AGENT_PREFIX: &str = "/agent/";
/// Separates the sandbox from a named route in an agent path and in the
/// gateway `Host` (neither name may contain it).
pub const SERVICE_SEPARATOR: &str = "--";

/// Prefix of every vopenshell header. The endpoint strips inbound ones
/// before proxying.
pub const VOS_HEADER_PREFIX: &str = "x-vos-";
/// Signed deploy request header (base64 canonical JSON).
pub const HDR_DEPLOY: &str = "x-vos-deploy";
/// Deploy secrets header (base64 canonical JSON).
pub const HDR_SECRETS: &str = "x-vos-secrets";
/// Agent call timestamp header (unix seconds).
pub const HDR_TS: &str = "x-vos-ts";
/// Agent call signature header (base64 Ed25519).
pub const HDR_SIG: &str = "x-vos-sig";
/// Agent call key selector (base64 raw 32-byte Ed25519 key). Absent means
/// the owner key. The endpoint verifies against exactly that key and
/// refuses an unknown key (401) before reading the body.
pub const HDR_KEY: &str = "x-vos-key";
/// Call signature v2: the declared request body length (decimal;
/// [`crate::call::parse_body_len`]).
pub const HDR_BODY_LEN: &str = "x-vos-body-len";
/// Call signature v2: the declared request body SHA-256 (64 lowercase hex;
/// [`crate::call::parse_body_sha256`]).
pub const HDR_BODY_SHA256: &str = "x-vos-body-sha256";
/// Call signature v2: the caller's 16-byte nonce (32 lowercase hex;
/// [`crate::call::parse_nonce`]).
pub const HDR_NONCE: &str = "x-vos-nonce";
/// Header the endpoint adds for the agent in restricted mode:
/// the base64 key that signed the call (after stripping any inbound copy).
pub const HDR_CALLER: &str = "x-vos-caller";
/// Connection proof (design D.5.1): standard base64 of the Ed25519
/// signature, by the key that signs the call, over
/// [`crate::call::conn_bind_signing_message`] for this TLS connection. A
/// signed call that carries a valid one binds the connection to its key.
pub const HDR_CONN_SIG: &str = "x-vos-conn-sig";
/// Response header the endpoint adds in `restricted` mode to an agent
/// call's answer once the TLS connection is bound to a caller key (design
/// D.5.1): the base64 key, as in [`HDR_CALLER`]. A later call on the same
/// connection, by that key, may then omit the signature headers. The
/// endpoint drops every `x-vos-*` header of the agent's answer, so the
/// agent cannot set it.
pub const HDR_CONN_KEY: &str = "x-vos-conn-key";

/// Endpoint TLS port.
pub const ENDPOINT_PORT: u16 = 443;
/// Gateway loopback address the endpoint proxies to.
pub const GATEWAY_ADDR: &str = "127.0.0.1:17670";
/// Gateway service-route base domain.
pub const SERVICE_BASE_DOMAIN: &str = "openshell.localhost";
/// Size of the endpoint's HTTP header buffer (hyper `max_buf_size`). It
/// must hold the largest valid [`HDR_DEPLOY`] and [`HDR_SECRETS`] values
/// ([`MAX_DEPLOY_HEADERS_BYTES`]).
pub const MAX_HEADER_BUF_BYTES: usize = 2 * 1024 * 1024;
/// Upper bound on the deploy headers of a valid request: base64 of the
/// largest canonical signed request and secrets, plus 64 KiB for the rest
/// of the request head.
pub const MAX_DEPLOY_HEADERS_BYTES: usize =
    b64_len(MAX_REQUEST_CANONICAL_BYTES + 256) + b64_len(MAX_SECRETS_CANONICAL_BYTES) + 64 * 1024;

const fn b64_len(n: usize) -> usize {
    n.div_ceil(3) * 4
}

/// Host header for a gateway service route of a sandbox in the `default`
/// workspace: `default--<sandbox>.openshell.localhost` for the default
/// route (`service` empty) and
/// `default--<sandbox>--<service>.openshell.localhost` for a named one
/// (upstream's `endpoint_host`). With names of at most 19 characters the
/// first label has at most 49.
pub fn service_host(sandbox: &str, service: &str) -> String {
    if service.is_empty() {
        format!("default{SERVICE_SEPARATOR}{sandbox}.{SERVICE_BASE_DOMAIN}")
    } else {
        format!(
            "default{SERVICE_SEPARATOR}{sandbox}{SERVICE_SEPARATOR}{service}.{SERVICE_BASE_DOMAIN}"
        )
    }
}

/// An `/agent/...` request target split into its sandbox, its route and the
/// target forwarded to the route's service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentTarget<'a> {
    /// The sandbox name, exactly as it appears in the path.
    pub sandbox: &'a str,
    /// The named route, exactly as it appears in the path
    /// (`/agent/<sandbox>--<service>/`); `None` for the default route
    /// (`/agent/<sandbox>/`).
    pub service: Option<&'a str>,
    /// The forwarded origin-form target: `/<rest>` (with any query), `/`
    /// for `/agent/<segment>`, `/?q` for `/agent/<segment>?q`.
    pub forward: String,
}

impl AgentTarget<'_> {
    /// The route name as the deploy request spells it: the service, or
    /// `""` for the default route ([`crate::deploy::ServiceSpec::name`]).
    pub fn route_name(&self) -> &str {
        self.service.unwrap_or("")
    }
}

/// Parses an `/agent/<sandbox>[--<service>][/<rest>][?query]` request
/// target (origin form, exactly as received). The first segment is split at
/// its first `--`; `<sandbox>` and `<service>` are each matched
/// byte-exactly against the sandbox-name rule (which has no `--`, so the
/// split is unambiguous), with no percent-decoding. Returns `None` (404)
/// for anything else, including `/agent`, `/agent/`, a bad name, an empty
/// or bad service (`a--`, `--b`, `a---b`, `a--B`, `a--b--c`), the legacy
/// `/agent/<path>` form whose first segment is not a sandbox name,
/// fragments and control characters. The caller must also require the
/// sandbox to be serving ([`crate::tracker::LedgerTracker::is_serving`]) and
/// the route to be one of its admitted routes, and answer 404 otherwise,
/// before reading the body.
pub fn parse_agent_target(target: &str) -> Option<AgentTarget<'_>> {
    if target
        .bytes()
        .any(|b| b.is_ascii_control() || b == b' ' || b == b'#' || b >= 0x80)
    {
        return None;
    }
    let rest = target.strip_prefix(AGENT_PREFIX)?;
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (segment, tail) = rest.split_at(end);
    let (sandbox, service) = match segment.split_once(SERVICE_SEPARATOR) {
        Some((sandbox, service)) => (sandbox, Some(service)),
        None => (segment, None),
    };
    if !is_sandbox_name(sandbox) || service.is_some_and(|s| !is_sandbox_name(s)) {
        return None;
    }
    let forward = if tail.is_empty() {
        "/".to_string()
    } else if tail.starts_with('?') {
        format!("/{tail}")
    } else {
        tail.to_string()
    };
    Some(AgentTarget {
        sandbox,
        service,
        forward,
    })
}

/// Parses an [`HDR_KEY`] value: standard base64 of a canonical, non-weak
/// raw 32-byte Ed25519 key.
pub fn parse_key_header(value: &str) -> Result<[u8; PUBLIC_KEY_LEN]> {
    let bytes = b64_decode(value)?;
    parse_public_key("x-vos-key", &bytes)?;
    bytes.try_into().map_err(|_| ProtocolError::Invalid {
        what: "x-vos-key",
        reason: "must be 32 bytes".into(),
    })
}

/// Formats an [`HDR_KEY`] or [`HDR_CALLER`] value.
pub fn format_key_header(key: &[u8; PUBLIC_KEY_LEN]) -> String {
    b64_encode(key)
}

/// Body of `POST /v1/evidence`. The endpoint parses it with
/// [`crate::canonical::from_typed_json_slice`], so `"include_ccel": false`,
/// a second encoding of the default, is refused (400).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceRequest {
    /// Fresh nonce, [`crate::binding::NONCE_MIN_LEN`] to
    /// [`crate::binding::NONCE_MAX_LEN`] bytes.
    pub nonce_b64: Base64Bytes,
    /// Return the TD's CC event log in a gcp-tdx bundle
    /// ([`crate::evidence::TdxEvidence::ccel_b64`]). Without it the
    /// endpoint removes the log, so a client that does not know the field
    /// can still parse the bundle. An endpoint older than the field
    /// answers 400 to it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub include_ccel: bool,
}

/// Body of `GET /v1/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointStatus {
    /// Platform.
    pub platform: Platform,
    /// Boot ID.
    pub boot_id: BootId,
    /// Ledger phase.
    pub phase: Phase,
    /// Number of ledger events.
    pub ledger_len: u64,
    /// Access mode, once OWNER_KEY is recorded.
    pub access: Option<AccessMode>,
    /// `/v1/deploy` accepts a request now (the ledger is at GATEWAY_READY
    /// and no session is in progress).
    pub deploy_open: bool,
    /// The sandbox `/agent/<sandbox>/` routes to, once CLOSED is recorded.
    pub serving_sandbox: Option<String>,
}

/// Body returned by `POST /v1/deploy` once the session ends: after CLOSED,
/// after a FAULT, or after a failure before ADMIT (nothing recorded, deploy
/// open again).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeployResponse {
    /// True if the deployment reached CLOSED.
    pub ok: bool,
    /// Ledger phase after the attempt.
    pub phase: Phase,
    /// Number of ledger events.
    pub ledger_len: u64,
    /// Failure reason, if any (never secrets).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// The `ApiError` text of the endpoint's HTTP 503 to `POST /v1/evidence`
/// when the client IP's turns or the evidence slots stay taken for the
/// whole of the endpoint's wait. The client retries that answer, and only
/// that one, a few times within its evidence timeout.
pub const EVIDENCE_BUSY: &str = "evidence is busy; retry later";

/// Error body for any non-2xx response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiError {
    /// Reason; never contains secrets.
    pub error: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::tests::public_key;

    #[test]
    fn host_and_bodies() {
        assert_eq!(
            service_host("demo", ""),
            "default--demo.openshell.localhost"
        );
        assert_eq!(
            service_host("demo", "term"),
            "default--demo--term.openshell.localhost"
        );
        let longest = service_host(&"s".repeat(19), &"t".repeat(19));
        assert_eq!(longest.split('.').next().unwrap().len(), 49);
        let r: EvidenceRequest =
            serde_json::from_str(r#"{"nonce_b64":"AAAAAAAAAAAAAAAAAAAAAA=="}"#).unwrap();
        assert_eq!(r.nonce_b64.len(), 16);
        assert!(!r.include_ccel);
        assert!(serde_json::from_str::<EvidenceRequest>(r#"{"nonce_b64":"AA==","x":1}"#).is_err());
        let d = DeployResponse {
            ok: true,
            phase: Phase::Closed,
            ledger_len: 8,
            error: None,
        };
        assert_eq!(
            serde_json::to_string(&d).unwrap(),
            r#"{"ok":true,"phase":"closed","ledger_len":8}"#
        );
        let refused = DeployResponse {
            ok: false,
            phase: Phase::GatewayReady,
            ledger_len: 4,
            error: Some("invalid image reference".into()),
        };
        assert_eq!(
            serde_json::to_string(&refused).unwrap(),
            r#"{"ok":false,"phase":"gateway_ready","ledger_len":4,"error":"invalid image reference"}"#
        );
        assert!(
            serde_json::from_str::<DeployResponse>(
                r#"{"ok":true,"round":1,"phase":"closed","ledger_len":8}"#
            )
            .is_err()
        );
        let st = EndpointStatus {
            platform: Platform::Mock,
            boot_id: BootId([0; 16]),
            phase: Phase::Closed,
            ledger_len: 8,
            access: Some(AccessMode::Public),
            deploy_open: false,
            serving_sandbox: Some("demo".into()),
        };
        let back: EndpointStatus =
            serde_json::from_str(&serde_json::to_string(&st).unwrap()).unwrap();
        assert_eq!(back, st);
        let mut v = serde_json::to_value(&st).unwrap();
        v["scenario"] = serde_json::json!("s2");
        assert!(serde_json::from_value::<EndpointStatus>(v).is_err());
    }

    /// `include_ccel` is sent only when true, so a request without it is
    /// byte for byte what clients sent before the field; an explicit
    /// `false` is refused by the typed parse the endpoint uses.
    #[test]
    fn evidence_request_include_ccel() {
        use crate::canonical::from_typed_json_slice;
        let nonce = Base64Bytes(vec![0; 16]);
        let plain = EvidenceRequest {
            nonce_b64: nonce.clone(),
            include_ccel: false,
        };
        let json = serde_json::to_string(&plain).unwrap();
        assert_eq!(json, r#"{"nonce_b64":"AAAAAAAAAAAAAAAAAAAAAA=="}"#);
        assert_eq!(
            from_typed_json_slice::<EvidenceRequest>(json.as_bytes()).unwrap(),
            plain
        );
        let with = EvidenceRequest {
            nonce_b64: nonce,
            include_ccel: true,
        };
        let json = serde_json::to_string(&with).unwrap();
        assert_eq!(
            json,
            r#"{"nonce_b64":"AAAAAAAAAAAAAAAAAAAAAA==","include_ccel":true}"#
        );
        assert_eq!(
            from_typed_json_slice::<EvidenceRequest>(json.as_bytes()).unwrap(),
            with
        );
        for bad in [
            r#"{"nonce_b64":"AAAAAAAAAAAAAAAAAAAAAA==","include_ccel":false}"#,
            r#"{"nonce_b64":"AAAAAAAAAAAAAAAAAAAAAA==","include_ccel":null}"#,
            r#"{"nonce_b64":"AAAAAAAAAAAAAAAAAAAAAA==","include_ccel":1}"#,
            r#"{"nonce_b64":"AAAAAAAAAAAAAAAAAAAAAA==","include_ccel":"true"}"#,
            r#"["AAAAAAAAAAAAAAAAAAAAAA==",true]"#,
        ] {
            assert!(
                from_typed_json_slice::<EvidenceRequest>(bad.as_bytes()).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn agent_targets() {
        let t = |s: &str| {
            parse_agent_target(s).map(|t| {
                assert_eq!(t.route_name(), t.service.unwrap_or(""));
                (
                    t.sandbox.to_string(),
                    t.service.map(str::to_string),
                    t.forward,
                )
            })
        };
        let some = |sb: &str, f: &str| Some((sb.to_string(), None, f.to_string()));
        let named = |sb: &str, svc: &str, f: &str| {
            Some((sb.to_string(), Some(svc.to_string()), f.to_string()))
        };
        assert_eq!(t("/agent/demo/run"), some("demo", "/run"));
        assert_eq!(t("/agent/demo/run?x=1&y=2"), some("demo", "/run?x=1&y=2"));
        assert_eq!(t("/agent/demo/"), some("demo", "/"));
        assert_eq!(t("/agent/demo"), some("demo", "/"));
        assert_eq!(t("/agent/demo?q=1"), some("demo", "/?q=1"));
        assert_eq!(t("/agent/demo?"), some("demo", "/?"));
        assert_eq!(t("/agent/a-b/x/y%2Fz"), some("a-b", "/x/y%2Fz"));
        assert_eq!(t("/agent/demo//x"), some("demo", "//x"));
        // Named routes: the first segment splits at `--`.
        assert_eq!(t("/agent/a--b/run"), named("a", "b", "/run"));
        assert_eq!(t("/agent/demo--term"), named("demo", "term", "/"));
        assert_eq!(t("/agent/demo--term?x"), named("demo", "term", "/?x"));
        assert_eq!(t("/agent/a-b--c-d/x--y"), named("a-b", "c-d", "/x--y"));
        assert_eq!(
            t(&format!("/agent/{}--{}/", "s".repeat(19), "t".repeat(19))),
            named(&"s".repeat(19), &"t".repeat(19), "/")
        );
        for bad in [
            "/agent",
            "/agent/",
            "/agent//run",
            "/agent?x",
            "/agentdemo/run",
            "/agent/Demo/run",
            "/agent/d%65mo/run",
            "/agent/a---b/run",
            "/agent/--b/run",
            "/agent/a--/run",
            "/agent/a--",
            "/agent/a--B/run",
            "/agent/a--b--c/run",
            "/agent/a--b-/run",
            "/agent/a--%62/run",
            "/agent/a--bbbbbbbbbbbbbbbbbbbb/run",
            "/agent/-a/run",
            "/agent/aaaaaaaaaaaaaaaaaaaa/run",
            "/agent/demo/run#frag",
            "/agent/demo/r un",
            "/agent/demo/\u{1b}",
            "/agent/demo/é",
            "/agent/demo.x/run",
            "/v1/status",
            "agent/demo/run",
        ] {
            assert_eq!(t(bad), None, "{bad}");
        }
    }

    #[test]
    fn key_headers() {
        let k = public_key(3);
        let h = format_key_header(&k);
        assert_eq!(parse_key_header(&h).unwrap(), k);
        assert!(parse_key_header("AAAA").is_err());
        assert!(parse_key_header(&b64_encode(&[0u8; 32])).is_err());
        let e =
            parse_key_header(&b64_encode(&crate::keys::tests::non_canonical_key())).unwrap_err();
        assert!(e.to_string().contains("not canonically encoded"), "{e}");
        assert!(parse_key_header("not base64!").is_err());
        for h in [
            HDR_KEY,
            HDR_CALLER,
            HDR_TS,
            HDR_SIG,
            HDR_BODY_LEN,
            HDR_BODY_SHA256,
            HDR_NONCE,
        ] {
            assert!(h.starts_with(VOS_HEADER_PREFIX), "{h}");
        }
    }

    #[test]
    fn largest_deploy_headers_fit_the_header_buffer() {
        // 4/3 * (768 KiB + 256 KiB) + 64 KiB <= max_buf_size, checked at
        // compile time.
        const {
            assert!(MAX_DEPLOY_HEADERS_BYTES <= MAX_HEADER_BUF_BYTES);
            assert!(
                4 * (MAX_REQUEST_CANONICAL_BYTES + MAX_SECRETS_CANONICAL_BYTES) / 3 + 64 * 1024
                    <= MAX_HEADER_BUF_BYTES
            );
        }
    }
}
