// SPDX-License-Identifier: Apache-2.0

//! The transport of `/agent` through the real [`super::serve`] against a
//! mock attestd and a fake gateway and agent
//! (`super::proxy::tests::fake_agent`): call signature v2 and the body
//! rules (design D.5), classification and header hygiene (D.6), streamed
//! responses (D.7), limits (D.8), activity slots (D.9), WebSocket sessions
//! (D.10), and the FAULT watch; and the budget of `/v1/evidence` responses
//! (D.7).

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::BodyExt as _;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use vopenshell_protocol::call::{CallKind, CallV2};
use vopenshell_protocol::endpoint_api::{HDR_CALLER, format_key_header};
use vopenshell_protocol::{AccessMode, EventBody, FaultBody, Writer, sha256};

use super::EndpointLimits;
use super::auth::tests::{sign_call, sign_call_with};
use crate::integration_tests::{
    EndpointFixture, TestClient, endpoint_fixture_with, signed_headers, tls_client_config,
};
use crate::testing::{owner_key, public, route, sample_request, with_routes};

const MIB: usize = 1024 * 1024;

/// An endpoint serving sandbox `demo` with routes `""` (bodies up to 64
/// MiB), `small` (16 bytes) and `term` (WebSocket, at most 2 sessions).
async fn routes_fixture(access: AccessMode, limits: EndpointLimits) -> EndpointFixture {
    let fx = endpoint_fixture_with(access, limits).await;
    fx.mock.gateway_ready();
    let req = with_routes(
        sample_request(access),
        &[
            route("", 8080, false, 64 * MIB as u64),
            route("small", 8080, false, 16),
            route("term", 7681, true, 4 * MIB as u64),
        ],
        true,
    );
    fx.mock.deploy(&req);
    fx
}

async fn tls(addr: SocketAddr) -> TlsStream<TcpStream> {
    let tcp = TcpStream::connect(addr).await.unwrap();
    tokio_rustls::TlsConnector::from(Arc::new(tls_client_config()))
        .connect(ServerName::try_from("vopenshell".to_string()).unwrap(), tcp)
        .await
        .unwrap()
}

/// [`tls`] from the loopback address `local` (each client IP has its own
/// connection limit).
async fn tls_from(local: &str, addr: SocketAddr) -> TlsStream<TcpStream> {
    let s = tokio::net::TcpSocket::new_v4().unwrap();
    s.bind(format!("{local}:0").parse().unwrap()).unwrap();
    let tcp = s.connect(addr).await.unwrap();
    tokio_rustls::TlsConnector::from(Arc::new(tls_client_config()))
        .connect(ServerName::try_from("vopenshell".to_string()).unwrap(), tcp)
        .await
        .unwrap()
}

/// Reads a response head: the status, the lowercase head text, and the
/// bytes read after it.
async fn read_head(io: &mut TlsStream<TcpStream>) -> (u16, String, Vec<u8>) {
    let read = async {
        let mut buf = Vec::new();
        loop {
            if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let text = String::from_utf8_lossy(&buf[..i]).to_ascii_lowercase();
                let status = text.split(' ').nth(1).unwrap().parse().unwrap();
                return (status, text, buf[i + 4..].to_vec());
            }
            let mut chunk = [0u8; 4096];
            let n = io.read(&mut chunk).await.unwrap();
            assert!(n > 0, "connection closed before the response head");
            buf.extend_from_slice(&chunk[..n]);
        }
    };
    tokio::time::timeout(Duration::from_secs(10), read)
        .await
        .expect("no response head in time")
}

/// A raw request head with `lines` (each without CRLF).
fn raw_head(method: &str, path: &str, version: &str, lines: &[String]) -> Vec<u8> {
    let mut h = format!("{method} {path} {version}\r\nhost: vopenshell\r\n");
    for l in lines {
        h.push_str(l);
        h.push_str("\r\n");
    }
    h.push_str("\r\n");
    h.into_bytes()
}

fn lines(headers: &[(&str, String)]) -> Vec<String> {
    headers.iter().map(|(k, v)| format!("{k}: {v}")).collect()
}

/// The handshake headers of a WebSocket upgrade.
fn ws_lines() -> Vec<String> {
    [
        "upgrade: websocket",
        "connection: Upgrade",
        "sec-websocket-version: 13",
        "sec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==",
        "sec-websocket-protocol: echo",
        "sec-websocket-extensions: permessage-deflate",
        "origin: https://evil.example",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

fn owner_ws_lines(spki: &vopenshell_protocol::Digest32, path: &str) -> Vec<String> {
    let mut l = ws_lines();
    l.extend(lines(&sign_call(
        &owner_key(),
        CallKind::Websocket,
        "GET",
        path,
        b"",
        crate::now_unix(),
        spki,
    )));
    l
}

/// Opens a WebSocket session on `path` with `extra` header lines; returns
/// the connection after a 101, or the refusal's status and head.
async fn open_ws(
    addr: SocketAddr,
    path: &str,
    extra: Vec<String>,
) -> Result<(TlsStream<TcpStream>, String), (u16, String)> {
    let mut io = tls(addr).await;
    io.write_all(&raw_head("GET", path, "HTTP/1.1", &extra))
        .await
        .unwrap();
    let (status, head, rest) = read_head(&mut io).await;
    if status != 101 {
        return Err((status, head));
    }
    assert!(rest.is_empty());
    Ok((io, head))
}

async fn echo(io: &mut TlsStream<TcpStream>, msg: &[u8]) -> Vec<u8> {
    io.write_all(msg).await.unwrap();
    io.flush().await.unwrap();
    let mut got = vec![0u8; msg.len()];
    tokio::time::timeout(Duration::from_secs(5), io.read_exact(&mut got))
        .await
        .expect("no echo in time")
        .unwrap();
    got
}

/// Waits until no call or session holds a slot.
async fn idle(fx: &EndpointFixture) {
    eventually("every slot to be released", || {
        fx.state.activity.in_use() == (0, 0)
    })
    .await;
}

async fn eventually(what: &str, cond: impl FnMut() -> bool) {
    eventually_within(Duration::from_secs(10), what, cond).await;
}

async fn eventually_within(limit: Duration, what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + limit;
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Call signature v2 and the body rules (design D.5): a buffered body is
/// checked before anything reaches the agent; a streamed one reaches it
/// only incomplete unless its hash matches; framing and route limits are
/// refused before the body.
#[tokio::test]
async fn v2_bodies_are_checked_before_the_agent_sees_them() {
    let fx = routes_fixture(AccessMode::Restricted, EndpointLimits::default()).await;
    let spki = fx.state.identity.spki_sha256;
    let mut c = TestClient::connect(fx.addr).await;
    let seen = || fx.seen.lock().unwrap().len();

    // A buffered body: forwarded with the asserted hash.
    let body = Bytes::from(vec![b'a'; 1024]);
    let path = "/agent/demo/upload?case=ok";
    let h = signed_headers(&owner_key(), false, "POST", path, &body, &spki);
    let (code, _) = c.call("POST", path, &h, body.clone()).await;
    assert_eq!(code, 201);
    {
        let s = fx.seen.lock().unwrap();
        let (_, _, headers, got) = s.last().unwrap();
        assert_eq!(got, &body);
        assert_eq!(
            headers.get("x-vos-body-sha256").unwrap().to_str().unwrap(),
            sha256(&body).to_hex()
        );
    }
    // A buffered body that does not match its signed hash: 400, nothing
    // forwarded.
    let path = "/agent/demo/upload?case=mismatch";
    let h = signed_headers(&owner_key(), false, "POST", path, &body, &spki);
    let other = Bytes::from(vec![b'b'; 1024]);
    let before = seen();
    let (code, text) = c.call("POST", path, &h, other).await;
    assert_eq!(code, 400, "{}", String::from_utf8_lossy(&text));
    assert_eq!(seen(), before);
    // An empty body must declare SHA-256 of nothing.
    let path = "/agent/demo/upload?case=empty";
    let mut nonce = [0u8; 16];
    crate::os_random(&mut nonce).unwrap();
    let mut h = sign_call_with(
        &owner_key(),
        &CallV2 {
            kind: CallKind::Request,
            method: "POST",
            path,
            body_len: 0,
            body_sha256: sha256(b"x"),
            nonce,
            ts: crate::now_unix(),
        },
        &spki,
    );
    h.push(("content-length", "0".into()));
    let (code, _) = c.call("POST", path, &h, Bytes::new()).await;
    assert_eq!(code, 400);
    assert_eq!(seen(), before);

    // Framing, before the body: Content-Length missing, different from
    // the declared length, or Transfer-Encoding; a declared length above
    // the route's limit.
    let cases: Vec<(&str, Vec<String>, u16)> = vec![
        ("/agent/demo/f?1", vec![], 400),
        ("/agent/demo/f?2", vec!["content-length: 3".into()], 400),
        (
            "/agent/demo/f?3",
            vec!["transfer-encoding: chunked".into()],
            400,
        ),
    ];
    for (path, extra, want) in cases {
        let mut l = lines(&crate::endpoint::auth::tests::sign_call(
            &owner_key(),
            CallKind::Request,
            "POST",
            path,
            b"hi",
            crate::now_unix(),
            &spki,
        ));
        l.extend(extra);
        let mut io = tls(fx.addr).await;
        io.write_all(&raw_head("POST", path, "HTTP/1.1", &l))
            .await
            .unwrap();
        let (status, head, _) = read_head(&mut io).await;
        assert_eq!(status, want, "{path}: {head}");
    }
    let path = "/agent/demo--small/f";
    let big = vec![b'z'; 17];
    let mut l = lines(&signed_headers(
        &owner_key(),
        false,
        "POST",
        path,
        &big,
        &spki,
    ));
    l.retain(|x| !x.starts_with("content-length"));
    l.push("content-length: 17".into());
    let mut io = tls(fx.addr).await;
    io.write_all(&raw_head("POST", path, "HTTP/1.1", &l))
        .await
        .unwrap();
    let (status, _, _) = read_head(&mut io).await;
    assert_eq!(status, 413);
    // A WebSocket signature does not authorize a call.
    let path = "/agent/demo/f?ws";
    let mut h = sign_call(
        &owner_key(),
        CallKind::Websocket,
        "GET",
        path,
        b"",
        crate::now_unix(),
        &spki,
    );
    h.push(("content-length", "0".into()));
    let (code, _) = c.call("GET", path, &h, Bytes::new()).await;
    assert_eq!(code, 401);
    assert_eq!(seen(), before);

    // A streamed body (above 4 MiB) with the right hash.
    let mut c = TestClient::connect(fx.addr).await;
    let big = Bytes::from(vec![b'q'; 6 * MIB]);
    let path = "/agent/demo/upload?case=big";
    let h = signed_headers(&owner_key(), false, "POST", path, &big, &spki);
    let (code, _) = c.call("POST", path, &h, big.clone()).await;
    assert_eq!(code, 201);
    {
        let s = fx.seen.lock().unwrap();
        let (_, _, headers, got) = s.last().unwrap();
        assert_eq!(got.len(), big.len());
        assert_eq!(sha256(got), sha256(&big));
        assert_eq!(headers.get("content-length").unwrap(), "6291456");
    }
    // Streamed bodies that differ from the signed one, at the start or in
    // the last byte: the agent sees an incomplete request, never a
    // complete one, and the client gets 400. The gateway connection is
    // reset, not closed.
    let resets = || fx.stats.body_reset.load(Ordering::SeqCst);
    for at in [0, 6 * MIB - 1] {
        let path = format!("/agent/demo/upload?case=bad-{at}");
        let h = signed_headers(&owner_key(), false, "POST", &path, &big, &spki);
        let mut bad = big.to_vec();
        bad[at] = b'x';
        let before = (seen(), fx.stats.incomplete.load(Ordering::SeqCst));
        let reset_before = resets();
        let mut c = TestClient::connect(fx.addr).await;
        let (code, _) = c.call("POST", &path, &h, Bytes::from(bad)).await;
        assert_eq!(code, 400, "{at}");
        eventually("the agent to see an incomplete body", || {
            fx.stats.incomplete.load(Ordering::SeqCst) > before.1
        })
        .await;
        assert_eq!(seen(), before.0, "{at}");
        assert_eq!(resets(), reset_before + 1, "{at}: closed, not reset");
    }
    // A client that stops sending: the agent sees an incomplete body.
    let path = "/agent/demo/upload?case=short";
    let l = lines(&signed_headers(
        &owner_key(),
        false,
        "POST",
        path,
        &big,
        &spki,
    ));
    let before = fx.stats.incomplete.load(Ordering::SeqCst);
    let reset_before = resets();
    let seen_before = seen();
    let mut io = tls(fx.addr).await;
    io.write_all(&raw_head("POST", path, "HTTP/1.1", &l))
        .await
        .unwrap();
    io.write_all(&big[..5 * MIB]).await.unwrap();
    io.flush().await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    drop(io);
    eventually("the agent to see the short body", || {
        fx.stats.incomplete.load(Ordering::SeqCst) > before
    })
    .await;
    assert_eq!(seen(), seen_before);
    assert_eq!(resets(), reset_before + 1, "closed, not reset");
}

/// Public mode: bodies stream (Content-Length or chunked) within the
/// route's limit; an owner signature changes nothing (no signature is
/// read, and the owner has no reserve).
#[tokio::test]
async fn public_bodies_stream_within_route_limits() {
    let limits = EndpointLimits {
        activity: super::activity::ActivityCaps {
            public_per_ip: 1,
            ..Default::default()
        },
        ..EndpointLimits::default()
    };
    let fx = routes_fixture(AccessMode::Public, limits).await;
    let spki = fx.state.identity.spki_sha256;
    // Chunked.
    let mut io = tls(fx.addr).await;
    let l = vec!["transfer-encoding: chunked".to_string()];
    io.write_all(&raw_head("POST", "/agent/demo/up", "HTTP/1.1", &l))
        .await
        .unwrap();
    io.write_all(b"5\r\nhello\r\n0\r\n\r\n").await.unwrap();
    let (status, _, _) = read_head(&mut io).await;
    assert_eq!(status, 201);
    assert_eq!(&fx.seen.lock().unwrap().last().unwrap().3[..], b"hello");
    // Content-Length above the route's limit: 413 before the body.
    let mut io = tls(fx.addr).await;
    let l = vec!["content-length: 17".to_string()];
    io.write_all(&raw_head("POST", "/agent/demo--small/up", "HTTP/1.1", &l))
        .await
        .unwrap();
    let (status, _, _) = read_head(&mut io).await;
    assert_eq!(status, 413);
    // A chunked body that grows past the limit.
    idle(&fx).await;
    let before = fx.stats.incomplete.load(Ordering::SeqCst);
    let mut io = tls(fx.addr).await;
    let l = vec!["transfer-encoding: chunked".to_string()];
    io.write_all(&raw_head("POST", "/agent/demo--small/up", "HTTP/1.1", &l))
        .await
        .unwrap();
    io.write_all(b"a\r\n0123456789\r\na\r\n0123456789\r\n0\r\n\r\n")
        .await
        .unwrap();
    let (status, _, _) = read_head(&mut io).await;
    assert_eq!(status, 413);
    eventually("an incomplete body at the agent", || {
        fx.stats.incomplete.load(Ordering::SeqCst) > before
    })
    .await;
    assert_eq!(fx.stats.body_reset.load(Ordering::SeqCst), 1);
    // One unsigned public request at a time per IP (this fixture's cap):
    // a second one is refused at once while a stream is open...
    idle(&fx).await;
    let mut c = TestClient::connect(fx.addr).await;
    let held = c
        .send("GET", "/agent/demo/hang?n=1", &[], Bytes::new())
        .await;
    assert_eq!(held.status(), 200);
    let mut c2 = TestClient::connect(fx.addr).await;
    let started = Instant::now();
    let (code, body) = c2.call("GET", "/agent/demo/x", &[], Bytes::new()).await;
    assert_eq!(code, 503, "{}", String::from_utf8_lossy(&body));
    assert!(started.elapsed() < Duration::from_secs(1));
    // ...and so is an owner-signed one: public mode reads no signature,
    // and the owner has no reserve.
    let h = signed_headers(&owner_key(), false, "GET", "/agent/demo/x", b"", &spki);
    let (code, _) = c2.call("GET", "/agent/demo/x", &h, Bytes::new()).await;
    assert_eq!(code, 503);
    drop(held);
    drop(c);
    idle(&fx).await;
    let (code, _) = c2.call("GET", "/agent/demo/x", &[], Bytes::new()).await;
    assert_eq!(code, 201);
    // No caller header in public mode, even when owner-signed.
    let h = signed_headers(&owner_key(), false, "GET", "/agent/demo/y", b"", &spki);
    let (code, _) = c2.call("GET", "/agent/demo/y", &h, Bytes::new()).await;
    assert_eq!(code, 201);
    assert!(
        fx.seen
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .2
            .get(HDR_CALLER)
            .is_none()
    );
}

/// Streamed responses (design D.7): frames arrive as the agent sends them,
/// small ones coalesced; Content-Length is never passed through; a
/// failure, silence or an informational answer is visible to the client.
#[tokio::test]
async fn responses_stream_coalesced_and_truncation_is_visible() {
    let limits = EndpointLimits {
        upstream_silence: Duration::from_millis(500),
        ..EndpointLimits::default()
    };
    let fx = routes_fixture(AccessMode::Public, limits).await;
    let mut c = TestClient::connect(fx.addr).await;
    // Five frames 300 ms apart: the first arrives long before the last.
    let started = Instant::now();
    let resp = c
        .send(
            "GET",
            "/agent/demo/stream?n=5&ms=300&size=10",
            &[],
            Bytes::new(),
        )
        .await;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("content-type").unwrap(),
        "text/event-stream"
    );
    let mut body = resp.into_body();
    let mut arrivals = Vec::new();
    let mut total = 0;
    while let Some(f) = body.frame().await {
        let f = f.unwrap();
        if let Ok(d) = f.into_data() {
            total += d.len();
            arrivals.push(started.elapsed());
        }
    }
    assert_eq!(total, 50);
    assert!(arrivals.len() >= 4, "{arrivals:?}");
    assert!(arrivals[0] < Duration::from_millis(800), "{arrivals:?}");
    assert!(*arrivals.last().unwrap() - arrivals[0] >= Duration::from_millis(900));
    // Forty frames 2 ms apart: coalesced into fewer frames.
    let resp = c
        .send(
            "GET",
            "/agent/demo/stream?n=40&ms=2&size=10",
            &[],
            Bytes::new(),
        )
        .await;
    let mut body = resp.into_body();
    let (mut frames, mut total) = (0, 0);
    while let Some(f) = body.frame().await {
        if let Ok(d) = f.unwrap().into_data() {
            frames += 1;
            total += d.len();
        }
    }
    assert_eq!(total, 400);
    assert!(frames < 20, "{frames} frames for 40 small writes");
    // The agent's Content-Length is not passed on: the body is chunked.
    let resp = c
        .send("POST", "/agent/demo/echo", &[], Bytes::from("hi"))
        .await;
    assert_eq!(resp.status(), 201);
    assert!(resp.headers().get("content-length").is_none());
    assert!(resp.headers().get("x-vos-leak").is_none());
    assert_eq!(
        &resp.into_body().collect().await.unwrap().to_bytes()[..],
        b"echo:hi"
    );
    // The agent fails mid-stream: the client's body ends with an error.
    let mut c = TestClient::connect(fx.addr).await;
    let resp = c
        .send("GET", "/agent/demo/fail?n=10", &[], Bytes::new())
        .await;
    assert_eq!(resp.status(), 200);
    assert!(resp.into_body().collect().await.is_err());
    // The agent goes silent: the stream is cut after the silence limit.
    let mut c = TestClient::connect(fx.addr).await;
    let started = Instant::now();
    let resp = c
        .send("GET", "/agent/demo/hang?n=10", &[], Bytes::new())
        .await;
    assert!(resp.into_body().collect().await.is_err());
    assert!(started.elapsed() >= Duration::from_millis(450));
    // An informational answer to a call is a gateway error.
    let mut c = TestClient::connect(fx.addr).await;
    let (code, _) = c.call("GET", "/agent/demo/switch", &[], Bytes::new()).await;
    assert_eq!(code, 502);
    // Browser context headers never reach the agent.
    let headers = [
        ("origin", "https://evil.example".to_string()),
        ("referer", "https://evil.example/".to_string()),
        ("sec-fetch-site", "cross-site".to_string()),
        ("sec-fetch-mode", "cors".to_string()),
    ];
    let (code, _) = c
        .call("POST", "/agent/demo/ctx", &headers, Bytes::from("x"))
        .await;
    assert_eq!(code, 201);
    let h = fx.seen.lock().unwrap().last().unwrap().2.clone();
    for name in ["origin", "referer", "sec-fetch-site", "sec-fetch-mode"] {
        assert!(h.get(name).is_none(), "{name}");
    }
    idle(&fx).await;
}

/// A buffered body's budget goes with its bytes: it is released once
/// they are written to the gateway, not when the agent answers, so an
/// agent that is slow to answer does not hold the agent budget, and
/// streams do not wait for it.
#[tokio::test]
async fn a_buffered_body_releases_its_budget_once_written() {
    let fx = routes_fixture(AccessMode::Restricted, EndpointLimits::default()).await;
    let spki = fx.state.identity.spki_sha256;
    // Everything but 4 MiB is in use by other traffic.
    let all = fx.state.agent_budget.available();
    let others = fx
        .state
        .agent_budget
        .whole()
        .reserve(all - 4 * MIB)
        .await
        .unwrap();
    let body = Bytes::from(vec![b'h'; 4 * MIB]);
    let path = "/agent/demo/late?ms=5000";
    let h = signed_headers(&owner_key(), false, "POST", path, &body, &spki);
    let mut c = TestClient::connect(fx.addr).await;
    let slow = tokio::spawn(async move { c.call("POST", path, &h, body).await });
    eventually("the agent to have the whole body", || {
        !fx.seen.lock().unwrap().is_empty()
    })
    .await;
    eventually_within(
        Duration::from_secs(2),
        "the body's budget to be released before the answer",
        || fx.state.agent_budget.available() == 4 * MIB,
    )
    .await;
    // An owner stream gets the budget at once.
    let path = "/agent/demo/stream?n=3&ms=0&size=100";
    let h = signed_headers(&owner_key(), false, "GET", path, b"", &spki);
    let mut c = TestClient::connect(fx.addr).await;
    let (code, got) = tokio::time::timeout(
        Duration::from_secs(2),
        c.call("GET", path, &h, Bytes::new()),
    )
    .await
    .expect("the stream waited for the slow call's budget");
    assert_eq!((code, got.len()), (200, 300));
    assert!(!slow.is_finished());
    let (code, text) = slow.await.unwrap();
    assert_eq!(code, 201, "{}", String::from_utf8_lossy(&text));
    assert_eq!(text, format!("got {}", 4 * MIB));
    drop(others);
}

/// Header names with `_` reach neither the agent (CGI-style agents would
/// read `x_vos_caller` as the endpoint's `x-vos-caller`) nor the client.
#[tokio::test]
async fn underscore_headers_reach_neither_side() {
    let fx = routes_fixture(AccessMode::Restricted, EndpointLimits::default()).await;
    let spki = fx.state.identity.spki_sha256;
    let path = "/agent/demo/echo";
    let mut h = signed_headers(&owner_key(), false, "POST", path, b"hi", &spki);
    for name in [
        "x_vos_caller",
        "x-vos_caller",
        "x_vos_body_sha256",
        "x_forwarded_for",
        "openshell_sandbox",
        "x_custom",
    ] {
        h.push((name, "FORGED".to_string()));
    }
    let mut c = TestClient::connect(fx.addr).await;
    let resp = c.send("POST", path, &h, Bytes::from_static(b"hi")).await;
    assert_eq!(resp.status(), 201);
    // The fake agent answers with `x_vos_leak`.
    assert!(
        resp.headers().keys().all(|n| !n.as_str().contains('_')),
        "{:?}",
        resp.headers()
    );
    resp.into_body().collect().await.unwrap();
    let s = fx.seen.lock().unwrap();
    let headers = &s.last().unwrap().2;
    assert!(
        headers.keys().all(|n| !n.as_str().contains('_')),
        "{headers:?}"
    );
    assert_eq!(headers.get_all(HDR_CALLER).iter().count(), 1);
    assert_eq!(
        headers.get(HDR_CALLER).unwrap().to_str().unwrap(),
        format_key_header(&public(&owner_key()))
    );
    assert_eq!(headers.get_all("x-forwarded-for").iter().count(), 1);
}

/// A stream whose frames find the agent budget exhausted waits for it
/// (backpressure), and is never truncated for it.
#[tokio::test]
async fn a_busy_budget_delays_streams_without_truncating_them() {
    let fx = routes_fixture(AccessMode::Public, EndpointLimits::default()).await;
    let all = fx.state.agent_budget.available();
    let held = fx.state.agent_budget.whole().reserve(all).await.unwrap();
    let mut c = TestClient::connect(fx.addr).await;
    let resp = c
        .send(
            "GET",
            "/agent/demo/stream?n=3&ms=0&size=100",
            &[],
            Bytes::new(),
        )
        .await;
    assert_eq!(resp.status(), 200);
    let mut body = resp.into_body();
    let first = tokio::time::timeout(Duration::from_millis(300), body.frame()).await;
    assert!(first.is_err(), "a frame passed without budget");
    drop(held);
    let mut total = 0;
    while let Some(f) = body.frame().await {
        if let Ok(d) = f.unwrap().into_data() {
            total += d.len();
        }
    }
    assert_eq!(total, 300);
    eventually("the budget to be released", || {
        fx.state.agent_budget.available() == all
    })
    .await;
}

/// A client that stops reading a stream is cut after the write-stall
/// limit, and the call's slots are released.
#[tokio::test]
async fn a_client_that_stops_reading_is_cut() {
    let limits = EndpointLimits {
        write_stall: Duration::from_millis(300),
        ..EndpointLimits::default()
    };
    let fx = routes_fixture(AccessMode::Public, limits).await;
    let mut c = TestClient::connect(fx.addr).await;
    let resp = c
        .send(
            "GET",
            "/agent/demo/stream?n=400&ms=0&size=65536",
            &[],
            Bytes::new(),
        )
        .await;
    assert_eq!(resp.status(), 200);
    // Never read the body.
    idle(&fx).await;
    eventually("the budget to be released", || {
        fx.state.agent_budget.available() == super::BODY_BUDGET_BYTES - super::CONTROL_BUDGET_BYTES
    })
    .await;
    drop(resp);
}

/// WebSocket sessions (design D.6 and D.10): only exact upgrades on routes
/// declared with `websocket`, authorized by a `websocket` signature;
/// the endpoint writes the upgrade headers itself, the relay echoes
/// opaquely, and the route's `max_sessions` holds.
#[tokio::test]
async fn websocket_sessions_relay_and_refusals() {
    let fx = routes_fixture(AccessMode::Restricted, EndpointLimits::default()).await;
    let spki = fx.state.identity.spki_sha256;
    let path = "/agent/demo--term/ws";
    let signed = owner_ws_lines(&spki, path);
    let (mut io, head) = open_ws(fx.addr, path, signed.clone()).await.unwrap();
    assert!(head.contains("sec-websocket-accept: fake-accept"), "{head}");
    assert!(head.contains("sec-websocket-protocol: echo"), "{head}");
    assert!(!head.contains("x-vos-leak"), "{head}");
    assert_eq!(echo(&mut io, b"hello").await, b"hello");
    assert_eq!(echo(&mut io, &[0u8, 255, 1, 2]).await, [0u8, 255, 1, 2]);
    {
        let s = fx.seen.lock().unwrap();
        let h = &s.last().unwrap().2;
        assert_eq!(h.get("upgrade").unwrap(), "websocket");
        assert_eq!(h.get("connection").unwrap(), "upgrade");
        assert_eq!(
            h.get(HDR_CALLER).unwrap().to_str().unwrap(),
            format_key_header(&public(&owner_key()))
        );
        assert!(h.get("sec-websocket-extensions").is_none());
        assert!(h.get("origin").is_none());
        assert!(h.get("x-vos-sig").is_none());
        assert_eq!(
            h.get("host").unwrap(),
            "default--demo--term.openshell.localhost"
        );
    }
    assert_eq!(fx.state.activity.in_use(), (1, 1));
    // The same upgrade again: a replay.
    let (status, head) = open_ws(fx.addr, path, signed).await.unwrap_err();
    assert_eq!(status, 401, "{head}");
    assert!(head.contains("connection: close"), "{head}");
    // The route's max_sessions (2).
    let (mut io2, _) = open_ws(fx.addr, path, owner_ws_lines(&spki, path))
        .await
        .unwrap();
    let (status, head) = open_ws(fx.addr, path, owner_ws_lines(&spki, path))
        .await
        .unwrap_err();
    assert_eq!(status, 503, "{head}");
    assert_eq!(echo(&mut io2, b"two").await, b"two");
    // Closing a session frees its slot.
    drop(io2);
    eventually("the session to end", || {
        fx.state.activity.in_use() == (1, 1)
    })
    .await;
    let (_io3, _) = open_ws(fx.addr, path, owner_ws_lines(&spki, path))
        .await
        .unwrap();
    // The default route does not accept WebSocket sessions.
    let p = "/agent/demo/ws";
    let (status, head) = open_ws(fx.addr, p, owner_ws_lines(&spki, p))
        .await
        .unwrap_err();
    assert_eq!(status, 403, "{head}");
    // A call signature does not open a session.
    let mut l = ws_lines();
    l.extend(lines(&sign_call(
        &owner_key(),
        CallKind::Request,
        "GET",
        path,
        b"",
        crate::now_unix(),
        &spki,
    )));
    let (status, _) = open_ws(fx.addr, path, l).await.unwrap_err();
    assert_eq!(status, 401);
    // Unsigned.
    let (status, _) = open_ws(fx.addr, path, ws_lines()).await.unwrap_err();
    assert_eq!(status, 401);
    // Inexact upgrades, CONNECT and HTTP/1.0: refused, connection closed.
    let mut h2c = owner_ws_lines(&spki, path);
    h2c[0] = "upgrade: h2c".into();
    let mut no_key = owner_ws_lines(&spki, path);
    no_key.remove(3);
    for (what, method, version, l, want) in [
        ("h2c", "GET", "HTTP/1.1", h2c, 400),
        ("no key", "GET", "HTTP/1.1", no_key, 400),
        ("post", "POST", "HTTP/1.1", owner_ws_lines(&spki, path), 400),
        ("http/1.0", "GET", "HTTP/1.0", vec![], 505),
        (
            "connect",
            "CONNECT",
            "HTTP/1.1",
            owner_ws_lines(&spki, path),
            405,
        ),
    ] {
        let mut io = tls(fx.addr).await;
        io.write_all(&raw_head(method, path, version, &l))
            .await
            .unwrap();
        let (status, head, _) = read_head(&mut io).await;
        assert_eq!(status, want, "{what}: {head}");
        if version == "HTTP/1.1" {
            assert!(head.contains("connection: close"), "{what}: {head}");
        }
    }
    drop(io);
    assert_eq!(fx.stats.ws_opened.load(Ordering::SeqCst), 3);
}

/// In restricted mode a WebSocket session (the terminal) obeys the
/// deployment's caller list exactly as calls do: with only a caller key
/// listed, the owner's signed upgrade is refused, with or without naming
/// its key, and the listed caller's is accepted.
#[tokio::test]
async fn websocket_sessions_need_a_listed_key() {
    let fx = endpoint_fixture_with(AccessMode::Restricted, EndpointLimits::default()).await;
    fx.mock.gateway_ready();
    let mut req = with_routes(
        sample_request(AccessMode::Restricted),
        &[
            route("", 8080, false, 64 * MIB as u64),
            route("term", 7681, true, 4 * MIB as u64),
        ],
        true,
    );
    let caller = crate::testing::caller_key();
    req.callers = vec![vopenshell_protocol::Base64Bytes(public(&caller).to_vec())];
    fx.mock.deploy(&req);
    let spki = fx.state.identity.spki_sha256;
    let path = "/agent/demo--term/ws";
    let signed = |key: &ed25519_dalek::SigningKey, name_key: bool| {
        let mut l = ws_lines();
        l.extend(lines(&sign_call(
            key,
            CallKind::Websocket,
            "GET",
            path,
            b"",
            crate::now_unix(),
            &spki,
        )));
        if name_key {
            l.push(format!("x-vos-key: {}", format_key_header(&public(key))));
        }
        l
    };
    for name_key in [false, true] {
        let (status, head) = open_ws(fx.addr, path, signed(&owner_key(), name_key))
            .await
            .unwrap_err();
        assert_eq!(status, 401, "owner, x-vos-key {name_key}: {head}");
    }
    let (mut io, _) = open_ws(fx.addr, path, signed(&caller, true)).await.unwrap();
    assert_eq!(echo(&mut io, b"hi").await, b"hi");
    let s = fx.seen.lock().unwrap();
    assert_eq!(
        s.len(),
        1,
        "only the listed caller's session reached the agent"
    );
    assert_eq!(
        s[0].2.get(HDR_CALLER).unwrap().to_str().unwrap(),
        format_key_header(&public(&caller))
    );
}

/// A refused upgrade at the agent goes back as an ordinary answer, and
/// the connection closes after it.
#[tokio::test]
async fn an_agent_that_refuses_an_upgrade() {
    let fx = routes_fixture(AccessMode::Public, EndpointLimits::default()).await;
    let (status, head) = open_ws(fx.addr, "/agent/demo--term/ws-refuse", ws_lines())
        .await
        .unwrap_err();
    assert_eq!(status, 403, "{head}");
    assert!(head.contains("connection: close"), "{head}");
    idle(&fx).await;
}

/// Sessions end when idle, and every session and stream ends on a FAULT;
/// later requests are refused.
#[tokio::test]
async fn idle_sessions_end_and_a_fault_ends_everything() {
    let limits = EndpointLimits {
        session_idle: Duration::from_millis(400),
        fault_poll: Duration::from_millis(100),
        ..EndpointLimits::default()
    };
    let fx = routes_fixture(AccessMode::Public, limits).await;
    let path = "/agent/demo--term/ws";
    // Idle: closed by the endpoint.
    let (mut io, _) = open_ws(fx.addr, path, ws_lines()).await.unwrap();
    assert_eq!(echo(&mut io, b"x").await, b"x");
    let mut buf = [0u8; 8];
    let r = tokio::time::timeout(Duration::from_secs(5), io.read(&mut buf))
        .await
        .expect("the idle session was not closed");
    assert!(matches!(r, Ok(0) | Err(_)), "{r:?}");
    eventually("the agent side to close", || {
        fx.stats.ws_closed.load(Ordering::SeqCst) >= 1
    })
    .await;
    // The endpoint ended it: the gateway connection was reset, not
    // half-closed.
    assert_eq!(fx.stats.ws_reset.load(Ordering::SeqCst), 1);
    // A session kept busy, and a stream: both end on a FAULT.
    let (mut io, _) = open_ws(fx.addr, path, ws_lines()).await.unwrap();
    let mut c = TestClient::connect(fx.addr).await;
    let resp = c
        .send(
            "GET",
            "/agent/demo/stream?n=100&ms=100&size=1",
            &[],
            Bytes::new(),
        )
        .await;
    assert_eq!(resp.status(), 200);
    assert_eq!(echo(&mut io, b"y").await, b"y");
    fx.mock.push_body(&EventBody::Fault(FaultBody {
        writer: Writer::Endpoint,
        reason: "test".into(),
    }));
    assert!(
        tokio::time::timeout(Duration::from_secs(5), resp.into_body().collect())
            .await
            .expect("the stream did not end")
            .is_err()
    );
    let r = tokio::time::timeout(Duration::from_secs(5), io.read(&mut buf))
        .await
        .expect("the session did not end");
    assert!(matches!(r, Ok(0) | Err(_)), "{r:?}");
    eventually("the agent side of the session to close", || {
        fx.stats.ws_closed.load(Ordering::SeqCst) >= 2
    })
    .await;
    let mut c = TestClient::connect(fx.addr).await;
    let (code, _) = c.call("GET", "/agent/demo/x", &[], Bytes::new()).await;
    assert_eq!(code, 503);
}

/// How the endpoint's connection to a gateway ended.
#[derive(Debug, PartialEq, Eq)]
enum GatewayEnd {
    /// Closed before the request head arrived.
    BeforeHead,
    /// A FIN: closed normally.
    Closed,
    /// A reset.
    Reset,
}

/// A gateway that answers each WebSocket upgrade with 101 only `delay`
/// after its head arrived (for the target `/ends`, the agent's side then
/// ends at once), then reports how the endpoint's connection ended.
async fn slow_upgrade_gateway(
    delay: Duration,
) -> (SocketAddr, tokio::sync::mpsc::UnboundedReceiver<GatewayEnd>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                return;
            };
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut chunk = [0u8; 4096];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut chunk).await {
                        Ok(0) | Err(_) => {
                            let _ = tx.send(GatewayEnd::BeforeHead);
                            return;
                        }
                        Ok(n) => head.extend_from_slice(&chunk[..n]),
                    }
                }
                tokio::time::sleep(delay).await;
                let _ = s
                    .write_all(b"HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: upgrade\r\nsec-websocket-accept: x\r\n\r\n")
                    .await;
                if head.starts_with(b"GET /ends ") {
                    let _ = s.shutdown().await;
                }
                let end = loop {
                    match s.read(&mut chunk).await {
                        Ok(0) => break GatewayEnd::Closed,
                        Ok(_) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {
                            break GatewayEnd::Reset;
                        }
                        Err(_) => break GatewayEnd::Closed,
                    }
                };
                let _ = tx.send(end);
            });
        }
    });
    (addr, rx)
}

/// A session whose client goes away while the agent's 101 is on its way
/// (its upgrade then fails) resets the gateway connection, as every
/// session the agent did not end does, so the gateway and the supervisor
/// drop it at once; its slots are released.
#[tokio::test]
async fn a_failed_client_upgrade_resets_the_gateway_connection() {
    use crate::testing::{ENDPOINT_TOKEN, MockAttestd, TempDir};
    let tmp = TempDir::new("ws-upgrade-fails");
    let mock = MockAttestd::start(tmp.path(), &owner_key(), AccessMode::Public);
    std::fs::write(tmp.path().join("endpoint.token"), ENDPOINT_TOKEN).unwrap();
    let (gateway, mut ends) = slow_upgrade_gateway(Duration::from_millis(500)).await;
    let (state, listener) = super::start(super::tests::config(&tmp, &mock, gateway))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(super::serve(state.clone(), listener));
    mock.gateway_ready();
    mock.deploy(&with_routes(
        sample_request(AccessMode::Public),
        &[
            route("", 8080, false, 1024),
            route("term", 7681, true, 1024),
        ],
        true,
    ));
    for attempt in 0..3 {
        let mut io = tls(addr).await;
        // One byte after the head, then the client vanishes with a reset.
        let mut head = raw_head("GET", "/agent/demo--term/ws", "HTTP/1.1", &ws_lines());
        head.push(b'X');
        io.write_all(&head).await.unwrap();
        io.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let (tcp, _) = io.into_inner();
        tcp.set_zero_linger().unwrap();
        drop(tcp);
        let end = tokio::time::timeout(Duration::from_secs(20), ends.recv())
            .await
            .expect("the gateway connection did not end")
            .unwrap();
        assert_eq!(end, GatewayEnd::Reset, "attempt {attempt}");
        eventually("the session's slots to be released", || {
            state.activity.in_use() == (0, 0)
        })
        .await;
    }
    // A session the agent's side ends: the gateway connection closes
    // normally, and the client sees the end.
    let (mut io, _) = open_ws(addr, "/agent/demo--term/ends", ws_lines())
        .await
        .unwrap();
    let mut buf = [0u8; 8];
    let r = tokio::time::timeout(Duration::from_secs(5), io.read(&mut buf))
        .await
        .expect("the client did not see the session end");
    assert!(matches!(r, Ok(0)), "{r:?}");
    let end = tokio::time::timeout(Duration::from_secs(20), ends.recv())
        .await
        .expect("the gateway connection did not end")
        .unwrap();
    assert_eq!(end, GatewayEnd::Closed);
    eventually("the session's slots to be released", || {
        state.activity.in_use() == (0, 0)
    })
    .await;
}

/// A request body that does not keep up with the progress floor is
/// refused before the response starts.
#[tokio::test]
async fn a_slow_upload_is_refused() {
    let limits = EndpointLimits {
        body_progress_window: Duration::from_millis(300),
        ..EndpointLimits::default()
    };
    let fx = routes_fixture(AccessMode::Restricted, limits).await;
    let spki = fx.state.identity.spki_sha256;
    for size in [1024, 5 * MIB] {
        let body = vec![b'a'; size];
        let path = format!("/agent/demo/up?size={size}");
        let l = lines(&signed_headers(
            &owner_key(),
            false,
            "POST",
            &path,
            &body,
            &spki,
        ));
        let mut io = tls(fx.addr).await;
        io.write_all(&raw_head("POST", &path, "HTTP/1.1", &l))
            .await
            .unwrap();
        io.write_all(&body[..10]).await.unwrap();
        let started = Instant::now();
        let (status, head, _) = read_head(&mut io).await;
        assert_eq!(status, 408, "{size}: {head}");
        assert!(started.elapsed() >= Duration::from_millis(250));
    }
}

/// Time in which the agent does not read an upload does not count
/// against the client's progress floor: a client that keeps sending far
/// above the floor is not refused when the agent stops reading for longer
/// than the window (once the buffers between them are full, the endpoint
/// does not read from the client either). The window's share is larger
/// than any frame the endpoint reads, so only time can start a new
/// window.
#[tokio::test]
async fn an_agent_that_stops_reading_does_not_fail_an_upload() {
    let limits = EndpointLimits {
        body_progress_bytes: 4 * MIB as u64,
        body_progress_window: Duration::from_secs(1),
        ..EndpointLimits::default()
    };
    let fx = routes_fixture(AccessMode::Public, limits).await;
    let total = 32 * MIB;
    let mut c = TestClient::connect(fx.addr).await;
    let (code, text) = c
        .call(
            "POST",
            "/agent/demo/pause?after=262144&ms=2500",
            &[],
            Bytes::from(vec![b'p'; total]),
        )
        .await;
    assert_eq!(code, 201, "{}", String::from_utf8_lossy(&text));
    assert_eq!(text, format!("got {total}"));
}

/// A connection takes no new request after its lifetime, but a call in
/// flight then runs to its end (graceful, design D.8).
#[tokio::test]
async fn an_old_connection_finishes_its_call_and_takes_no_more() {
    let limits = EndpointLimits {
        connection_lifetime: Duration::from_millis(300),
        ..EndpointLimits::default()
    };
    let fx = routes_fixture(AccessMode::Public, limits).await;
    let mut c = TestClient::connect(fx.addr).await;
    // A stream that outlives the connection's lifetime.
    let resp = c
        .send(
            "GET",
            "/agent/demo/stream?n=4&ms=200&size=5",
            &[],
            Bytes::new(),
        )
        .await;
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body.len(), 20);
    // The connection then closes instead of taking another request.
    let mut io = tls(fx.addr).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    io.write_all(&raw_head("GET", "/agent/demo/x", "HTTP/1.1", &[]))
        .await
        .unwrap();
    let mut buf = [0u8; 64];
    let r = tokio::time::timeout(Duration::from_secs(5), io.read(&mut buf))
        .await
        .expect("the connection stayed open");
    assert!(matches!(r, Ok(0) | Err(_)), "{r:?}");
}

/// A raw `POST /v1/evidence` request.
fn evidence_request() -> Vec<u8> {
    let body = serde_json::to_vec(&vopenshell_protocol::endpoint_api::EvidenceRequest {
        nonce_b64: vopenshell_protocol::Base64Bytes(vec![9; 32]),
        include_ccel: false,
    })
    .unwrap();
    let mut r = raw_head(
        "POST",
        "/v1/evidence",
        "HTTP/1.1",
        &[format!("content-length: {}", body.len())],
    );
    r.extend_from_slice(&body);
    r
}

/// Reads a whole response framed by `Content-Length`: the status and the
/// body.
async fn read_response(io: &mut TlsStream<TcpStream>) -> (u16, Vec<u8>) {
    let (status, head, mut body) = read_head(io).await;
    let len: usize = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length: "))
        .expect("no content-length")
        .trim()
        .parse()
        .unwrap();
    let read = async {
        let mut chunk = vec![0u8; 64 * 1024];
        while body.len() < len {
            let n = io.read(&mut chunk).await.unwrap();
            assert!(n > 0, "connection closed before the whole body");
            body.extend_from_slice(&chunk[..n]);
        }
    };
    tokio::time::timeout(Duration::from_secs(20), read)
        .await
        .expect("no whole body in time");
    assert_eq!(body.len(), len);
    (status, body)
}

/// [`tls`] with a 64 KiB receive buffer, so that the kernel cannot take a
/// response of megabytes that the client does not read.
async fn tls_small_window(addr: SocketAddr) -> TlsStream<TcpStream> {
    let s = tokio::net::TcpSocket::new_v4().unwrap();
    s.set_recv_buffer_size(64 * 1024).unwrap();
    let tcp = s.connect(addr).await.unwrap();
    tokio_rustls::TlsConnector::from(Arc::new(tls_client_config()))
        .connect(ServerName::try_from("vopenshell".to_string()).unwrap(), tcp)
        .await
        .unwrap()
}

/// An evidence response that finds no room in its client IP's share of
/// the evidence response budget, or in the whole budget, is refused with
/// 503 at once (no wait, the evidence slot given back), while other IPs
/// are served.
#[tokio::test]
async fn evidence_responses_without_budget_are_refused_at_once() {
    let fx = endpoint_fixture_with(AccessMode::Public, EndpointLimits::default()).await;
    let budget = &fx.state.evidence_responses;
    let all = budget.available();
    assert_eq!(all, super::EVIDENCE_RESPONSE_BUDGET_BYTES);
    let ask = |local: &'static str| async move {
        let mut io = tls_from(local, fx.addr).await;
        let started = Instant::now();
        io.write_all(&evidence_request()).await.unwrap();
        let (status, body) = read_response(&mut io).await;
        (
            status,
            String::from_utf8_lossy(&body).into_owned(),
            started.elapsed(),
        )
    };
    // 127.0.0.1's share is taken: refused at once, well before the 10 s a
    // buffered read would wait for budget.
    let share = super::EVIDENCE_RESPONSE_PEER_BYTES;
    let held = budget
        .try_reserve("127.0.0.1".parse().unwrap(), share)
        .unwrap();
    let (status, text, took) = ask("127.0.0.1").await;
    assert_eq!(status, 503, "{text}");
    assert!(text.contains("too many evidence responses"), "{text}");
    assert!(took < Duration::from_secs(5), "the refusal waited {took:?}");
    assert_eq!(
        fx.state.evidence_slots.available_permits(),
        super::MAX_CONCURRENT_EVIDENCE
    );
    // Another IP has its own share.
    let (status, text, _) = ask("127.0.0.2").await;
    assert_eq!(status, 200, "{text}");
    eventually("the served response's budget to be released", || {
        budget.available() == all - share
    })
    .await;
    // The whole budget is taken by other IPs (as many as it takes to fill
    // every connection slot): refused at once although 127.0.0.3's share is
    // free.
    drop(held);
    let n_shares = super::EVIDENCE_RESPONSE_BUDGET_BYTES / share;
    let shares: Vec<_> = (0..n_shares)
        .map(|n| {
            let ip = std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, n as u16);
            budget.try_reserve(ip.into(), share).unwrap()
        })
        .collect();
    assert_eq!(budget.available(), 0);
    let (status, text, took) = ask("127.0.0.3").await;
    assert_eq!(status, 503, "{text}");
    assert!(took < Duration::from_secs(5), "the refusal waited {took:?}");
    // Room again: served.
    drop(shares);
    let (status, text, _) = ask("127.0.0.1").await;
    assert_eq!(status, 200, "{text}");
    eventually("the budget to be released", || budget.available() == all).await;
}

/// An evidence response holds its bytes' reservation until hyper has
/// written them: while the client does not read, after hyper took the
/// whole body, and it is released once the client has read it, or once
/// the connection ends without that (the client leaves, or the
/// write-stall limit cuts it).
#[tokio::test]
async fn an_evidence_response_holds_its_budget_until_written() {
    let fx = endpoint_fixture_with(AccessMode::Public, EndpointLimits::default()).await;
    // Evidence of about 3.7 MiB, more than the endpoint's send buffer and
    // the client's receive buffer take.
    fx.mock.state.lock().unwrap().mock_report_bytes = 11 * MIB / 4;
    let budget = &fx.state.evidence_responses;
    let all = budget.available();
    let mut io = tls_small_window(fx.addr).await;
    io.write_all(&evidence_request()).await.unwrap();
    eventually("the response to reserve its bytes", || {
        budget.available() < all
    })
    .await;
    let held = all - budget.available();
    assert!(held > 3 * MIB, "{held}");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(all - budget.available(), held, "released before written");
    let (status, body) = read_response(&mut io).await;
    assert_eq!(status, 200);
    assert_eq!(held, body.len().div_ceil(1024) * 1024);
    eventually("the budget to be released once written", || {
        budget.available() == all
    })
    .await;
    // A client that leaves without reading.
    let mut io = tls_small_window(fx.addr).await;
    io.write_all(&evidence_request()).await.unwrap();
    eventually("the response to reserve its bytes", || {
        budget.available() <= all - 3 * MIB
    })
    .await;
    drop(io);
    eventually("the budget to be released once the client left", || {
        budget.available() == all
    })
    .await;
    // A client that neither reads nor leaves: the write-stall limit ends
    // the connection.
    let limits = EndpointLimits {
        write_stall: Duration::from_millis(300),
        ..EndpointLimits::default()
    };
    let fx = endpoint_fixture_with(AccessMode::Public, limits).await;
    fx.mock.state.lock().unwrap().mock_report_bytes = 11 * MIB / 4;
    let budget = &fx.state.evidence_responses;
    let mut io = tls_small_window(fx.addr).await;
    io.write_all(&evidence_request()).await.unwrap();
    eventually("the response to reserve its bytes", || {
        budget.available() <= all - 3 * MIB
    })
    .await;
    eventually("the budget to be released once the write stalled", || {
        budget.available() == all
    })
    .await;
    drop(io);
}

/// Design D.5.1: a signed call with a valid connection proof (the same
/// key over this connection's own TLS exporter value) binds the connection
/// to its key when it is forwarded. Later calls on that connection may omit
/// the signature headers and count for that key; the agent sees
/// `x-vos-caller` but no `x-vos-body-sha256`. A signed call without a proof
/// binds nothing. A call signature and proof moved to another connection
/// gain nothing there beyond that one signed call. Refused, with no binding
/// left: a proof that is malformed, repeated, by another key, for another
/// connection, on an unsigned request or on an upgrade; a call without
/// signature on an unbound connection; another key's signed call on a bound
/// one; an unsigned WebSocket upgrade. Public mode binds nothing.
#[tokio::test]
async fn a_connection_is_bound_only_by_a_proof_over_its_own_exporter() {
    use crate::integration_tests::{conn_proof, signed_headers};
    use crate::testing::caller_key;
    use vopenshell_protocol::endpoint_api::{HDR_CONN_KEY, HDR_CONN_SIG, HDR_KEY};
    let fx = routes_fixture(AccessMode::Restricted, EndpointLimits::default()).await;
    let spki = fx.state.identity.spki_sha256;
    let seen = || fx.seen.lock().unwrap().len();
    let owner = format_key_header(&public(&owner_key()));
    let signed =
        |path: &str, body: &[u8]| signed_headers(&owner_key(), false, "POST", path, body, &spki);

    // TLS 1.3, so the connection has an exporter value.
    let mut c = TestClient::connect(fx.addr).await;
    let exp = c
        .exporter
        .expect("a TLS 1.3 connection has an exporter value");

    // Unbound: no signature, no call.
    let before = seen();
    let r = c
        .send(
            "POST",
            "/agent/demo/upload?case=u0",
            &[],
            Bytes::from_static(b"x"),
        )
        .await;
    assert_eq!(r.status(), 401);
    assert!(r.headers().get(HDR_CONN_KEY).is_none());
    assert_eq!(seen(), before);

    // A signed call without a proof is served and binds nothing.
    let path = "/agent/demo/upload?case=noproof";
    let r = c
        .send(
            "POST",
            path,
            &signed(path, b"abc"),
            Bytes::from_static(b"abc"),
        )
        .await;
    assert_eq!(r.status(), 201);
    assert!(r.headers().get(HDR_CONN_KEY).is_none());
    r.into_body().collect().await.unwrap();
    let r = c
        .send(
            "POST",
            "/agent/demo/upload?case=u1",
            &[],
            Bytes::from_static(b"x"),
        )
        .await;
    assert_eq!(r.status(), 401);

    // Refused proofs leave no binding: malformed, repeated, by another key,
    // for another connection's exporter value, on an unsigned request.
    let other_exp = [0x5a; 32];
    let bad_proofs: Vec<(&str, Vec<(&'static str, String)>)> = vec![
        ("malformed", vec![(HDR_CONN_SIG, "not base64!".into())]),
        ("short", vec![(HDR_CONN_SIG, "AAAA".into())]),
        (
            "repeated",
            vec![
                conn_proof(&owner_key(), &spki, &exp),
                conn_proof(&owner_key(), &spki, &exp),
            ],
        ),
        ("other-key", vec![conn_proof(&caller_key(), &spki, &exp)]),
        (
            "other-conn",
            vec![conn_proof(&owner_key(), &spki, &other_exp)],
        ),
        (
            "other-spki",
            vec![conn_proof(
                &owner_key(),
                &vopenshell_protocol::Digest32([7; 32]),
                &exp,
            )],
        ),
    ];
    for (case, proof) in bad_proofs {
        let path = format!("/agent/demo/upload?case=bad-{case}");
        let mut h = signed(&path, b"abc");
        h.extend(proof);
        let before = seen();
        let (code, text) = c.call("POST", &path, &h, Bytes::from_static(b"abc")).await;
        assert_eq!(code, 401, "{case}: {}", String::from_utf8_lossy(&text));
        assert_eq!(seen(), before, "{case}");
        // The refusal came before the replay cache: the same signed call
        // without the proof is still accepted once.
        let h = h
            .into_iter()
            .filter(|(k, _)| *k != HDR_CONN_SIG)
            .collect::<Vec<_>>();
        let (code, _) = c.call("POST", &path, &h, Bytes::from_static(b"abc")).await;
        assert_eq!(code, 201, "{case}: the signature was not consumed");
        let r = c
            .send(
                "POST",
                "/agent/demo/upload?case=after-bad",
                &[],
                Bytes::from_static(b"x"),
            )
            .await;
        assert_eq!(r.status(), 401, "{case}: no binding");
    }
    let r = c
        .send(
            "POST",
            "/agent/demo/upload?case=proof-alone",
            &[conn_proof(&owner_key(), &spki, &exp)],
            Bytes::from_static(b"x"),
        )
        .await;
    assert_eq!(r.status(), 401);
    // A refused signed call with a valid proof (bad body) binds nothing.
    let path = "/agent/demo/upload?case=badbody";
    let mut h = signed(path, b"abc");
    h.push(conn_proof(&owner_key(), &spki, &exp));
    let (code, _) = c.call("POST", path, &h, Bytes::from_static(b"abd")).await;
    assert_eq!(code, 400);
    let r = c
        .send(
            "POST",
            "/agent/demo/upload?case=u2",
            &[],
            Bytes::from_static(b"x"),
        )
        .await;
    assert_eq!(r.status(), 401);

    // Moved: a fresh call signature and a proof made for connection c, sent
    // on another connection d first. d gets that one call (the signature is
    // valid for this endpoint) only if the proof is left out; with it, the
    // proof fails on d's exporter value and d stays unbound.
    let path = "/agent/demo/upload?case=moved";
    let mut moved = signed(path, b"abc");
    moved.push(conn_proof(&owner_key(), &spki, &exp));
    let mut d = TestClient::connect(fx.addr).await;
    assert_ne!(
        d.exporter, c.exporter,
        "each handshake has its own exporter value"
    );
    let (code, _) = d
        .call("POST", path, &moved, Bytes::from_static(b"abc"))
        .await;
    assert_eq!(code, 401);
    let without: Vec<_> = moved
        .iter()
        .filter(|(k, _)| *k != HDR_CONN_SIG)
        .cloned()
        .collect();
    let r = d
        .send("POST", path, &without, Bytes::from_static(b"abc"))
        .await;
    assert_eq!(r.status(), 201, "the moved signature buys that one call");
    assert!(r.headers().get(HDR_CONN_KEY).is_none());
    r.into_body().collect().await.unwrap();
    let before = seen();
    let r = d
        .send(
            "POST",
            "/agent/demo/upload?case=moved-then",
            &[],
            Bytes::from_static(b"x"),
        )
        .await;
    assert_eq!(r.status(), 401, "and nothing more");
    assert_eq!(seen(), before);

    // A signed call with a valid proof over c's own exporter binds c.
    let path = "/agent/demo/upload?case=signed";
    let mut h = signed(path, b"abc");
    h.push(conn_proof(&owner_key(), &spki, &exp));
    let r = c.send("POST", path, &h, Bytes::from_static(b"abc")).await;
    assert_eq!(r.status(), 201);
    assert_eq!(r.headers().get(HDR_CONN_KEY).unwrap(), owner.as_str());
    r.into_body().collect().await.unwrap();

    // Unsigned calls on the bound connection: forwarded for the owner key,
    // with Content-Length or chunked, and without a signed body hash.
    for (case, extra) in [
        ("len", vec![]),
        ("empty", vec![]),
        (
            "chunked",
            vec![("transfer-encoding", "chunked".to_string())],
        ),
    ] {
        let path = format!("/agent/demo/upload?case={case}");
        let body = if case == "empty" {
            Bytes::new()
        } else {
            Bytes::from(vec![b'b'; 2048])
        };
        let r = c.send("POST", &path, &extra, body.clone()).await;
        assert_eq!(r.status(), 201, "{case}");
        assert_eq!(r.headers().get(HDR_CONN_KEY).unwrap(), owner.as_str());
        r.into_body().collect().await.unwrap();
        let s = fx.seen.lock().unwrap();
        let (_, target, headers, got) = s.last().unwrap();
        assert_eq!(target, &format!("/upload?case={case}"));
        assert_eq!(got, &body, "{case}");
        assert_eq!(headers.get(HDR_CALLER).unwrap(), owner.as_str());
        assert!(headers.get("x-vos-body-sha256").is_none(), "{case}");
    }
    // The route's limit still applies before the body.
    let r = c
        .send(
            "POST",
            "/agent/demo--small/f",
            &[],
            Bytes::from(vec![b'z'; 17]),
        )
        .await;
    assert_eq!(r.status(), 413);
    // Another key's valid signed call (with its own valid proof) on the
    // bound connection: refused.
    let path = "/agent/demo/upload?case=other";
    let mut h = signed_headers(&caller_key(), false, "POST", path, b"abc", &spki);
    h.push((HDR_KEY, format_key_header(&public(&caller_key()))));
    h.push(conn_proof(&caller_key(), &spki, &exp));
    let before = seen();
    let (code, text) = c.call("POST", path, &h, Bytes::from_static(b"abc")).await;
    assert_eq!(code, 401, "{}", String::from_utf8_lossy(&text));
    assert_eq!(seen(), before);
    // The same key may still sign (a fresh signature is checked as ever).
    let path = "/agent/demo/upload?case=again";
    let (code, _) = c
        .call(
            "POST",
            path,
            &signed(path, b"abc"),
            Bytes::from_static(b"abc"),
        )
        .await;
    assert_eq!(code, 201);
    // Malformed signature headers are refused, not read as absent.
    let r = c
        .send(
            "POST",
            "/agent/demo/upload?case=junk",
            &[("x-vos-ts", "nope".to_string())],
            Bytes::from_static(b"x"),
        )
        .await;
    assert_eq!(r.status(), 401);

    // A reconnect (a new handshake) starts unbound.
    let mut e = TestClient::connect(fx.addr).await;
    let r = e
        .send(
            "POST",
            "/agent/demo/upload?case=fresh",
            &[],
            Bytes::from_static(b"x"),
        )
        .await;
    assert_eq!(r.status(), 401);

    // WebSocket: a proof on an upgrade is refused; an unsigned upgrade is
    // refused even on a bound connection.
    let mut io = tls(fx.addr).await;
    let io_exp = crate::integration_tests::client_exporter(io.get_ref().1).unwrap();
    let mut h = signed_headers(&owner_key(), false, "GET", "/agent/demo/b", b"", &spki);
    h.push(conn_proof(&owner_key(), &spki, &io_exp));
    io.write_all(&raw_head("GET", "/agent/demo/b", "HTTP/1.1", &lines(&h)))
        .await
        .unwrap();
    let (status, head, _) = read_head(&mut io).await;
    assert_eq!(status, 201, "{head}");
    assert!(head.contains("x-vos-conn-key"), "{head}");
    io.write_all(&raw_head(
        "GET",
        "/agent/demo--term/ws",
        "HTTP/1.1",
        &ws_lines(),
    ))
    .await
    .unwrap();
    let (status, head, _) = read_head(&mut io).await;
    assert_eq!(status, 401, "{head}");
    let mut io = tls(fx.addr).await;
    let io_exp = crate::integration_tests::client_exporter(io.get_ref().1).unwrap();
    let mut l = owner_ws_lines(&spki, "/agent/demo--term/ws");
    let (k, v) = conn_proof(&owner_key(), &spki, &io_exp);
    l.push(format!("{k}: {v}"));
    io.write_all(&raw_head("GET", "/agent/demo--term/ws", "HTTP/1.1", &l))
        .await
        .unwrap();
    let (status, head, _) = read_head(&mut io).await;
    assert_eq!(status, 401, "an upgrade takes no connection proof: {head}");

    // Public mode: no binding, no header.
    let fx = routes_fixture(AccessMode::Public, EndpointLimits::default()).await;
    let mut c = TestClient::connect(fx.addr).await;
    let r = c
        .send(
            "POST",
            "/agent/demo/upload?case=pub",
            &[],
            Bytes::from_static(b"x"),
        )
        .await;
    assert_eq!(r.status(), 201);
    assert!(r.headers().get(HDR_CONN_KEY).is_none());
}

/// Design D.5.1: a connection without an exporter value (TLS 1.2) is never
/// bound; a proof there is refused.
#[tokio::test]
async fn a_tls12_connection_is_never_bound() {
    use crate::integration_tests::{conn_proof, signed_headers};
    let fx = routes_fixture(AccessMode::Restricted, EndpointLimits::default()).await;
    let spki = fx.state.identity.spki_sha256;
    let config = crate::integration_tests::tls12_client_config();
    let tcp = TcpStream::connect(fx.addr).await.unwrap();
    let mut io = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("vopenshell".to_string()).unwrap(), tcp)
        .await
        .unwrap();
    assert_eq!(
        io.get_ref().1.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_2)
    );
    assert!(crate::integration_tests::client_exporter(io.get_ref().1).is_none());
    let path = "/agent/demo/upload?case=tls12";
    let mut h = signed_headers(&owner_key(), false, "POST", path, b"abc", &spki);
    h.push(conn_proof(&owner_key(), &spki, &[0u8; 32]));
    let mut req = raw_head("POST", path, "HTTP/1.1", &lines(&h));
    req.extend_from_slice(b"abc");
    io.write_all(&req).await.unwrap();
    let (status, head, _) = read_head(&mut io).await;
    assert_eq!(status, 401, "{head}");
}

/// Design D.5.1: a resumed TLS 1.3 session is a new handshake with its own
/// exporter value: a proof made on the first connection is refused on the
/// resumed one, which starts unbound.
#[tokio::test]
async fn a_resumed_session_has_its_own_exporter_value() {
    use crate::integration_tests::{client_exporter, conn_proof, signed_headers};
    let fx = routes_fixture(AccessMode::Restricted, EndpointLimits::default()).await;
    let spki = fx.state.identity.spki_sha256;
    // One client configuration, so its session cache resumes.
    let config = Arc::new(tls_client_config());
    let open = || async {
        let tcp = TcpStream::connect(fx.addr).await.unwrap();
        tokio_rustls::TlsConnector::from(config.clone())
            .connect(ServerName::try_from("vopenshell".to_string()).unwrap(), tcp)
            .await
            .unwrap()
    };
    let mut first = open().await;
    // Read the session tickets the server sends after the handshake.
    let path = "/agent/demo/upload?case=r0";
    let mut req = raw_head(
        "POST",
        path,
        "HTTP/1.1",
        &lines(&signed_headers(
            &owner_key(),
            false,
            "POST",
            path,
            b"abc",
            &spki,
        )),
    );
    req.extend_from_slice(b"abc");
    first.write_all(&req).await.unwrap();
    let (status, _, _) = read_head(&mut first).await;
    assert_eq!(status, 201);
    let first_exp = client_exporter(first.get_ref().1).unwrap();
    let mut second = open().await;
    assert_eq!(
        second.get_ref().1.handshake_kind(),
        Some(rustls::HandshakeKind::Resumed),
        "the second connection resumed the first one's session"
    );
    let second_exp = client_exporter(second.get_ref().1).unwrap();
    assert_ne!(first_exp, second_exp);
    // The first connection's proof on the resumed one: refused, unbound.
    let path = "/agent/demo/upload?case=r1";
    let mut h = signed_headers(&owner_key(), false, "POST", path, b"abc", &spki);
    h.push(conn_proof(&owner_key(), &spki, &first_exp));
    let mut req = raw_head("POST", path, "HTTP/1.1", &lines(&h));
    req.extend_from_slice(b"abc");
    second.write_all(&req).await.unwrap();
    let (status, head, _) = read_head(&mut second).await;
    assert_eq!(status, 401, "{head}");
    // Its own proof binds it.
    let path = "/agent/demo/upload?case=r2";
    let mut h = signed_headers(&owner_key(), false, "POST", path, b"abc", &spki);
    h.push(conn_proof(&owner_key(), &spki, &second_exp));
    let mut req = raw_head("POST", path, "HTTP/1.1", &lines(&h));
    req.extend_from_slice(b"abc");
    second.write_all(&req).await.unwrap();
    let (status, head, _) = read_head(&mut second).await;
    assert_eq!(status, 201, "{head}");
    assert!(head.contains("x-vos-conn-key"), "{head}");
}

/// Design D.5.1: a signed call over 4 MiB with a valid connection proof
/// binds when its forwarding starts, before its body's hash is known. A body
/// that does not match its signed hash fails that call (400, the agent sees
/// an incomplete request) and the endpoint closes the connection
/// (`Connection: close`), so the binding ends with it: no later request is
/// read on that connection, and a new connection starts unbound.
#[tokio::test]
async fn a_streamed_body_mismatch_fails_the_call_and_ends_the_connection() {
    use crate::integration_tests::{client_exporter, conn_proof, signed_headers};
    let fx = routes_fixture(AccessMode::Restricted, EndpointLimits::default()).await;
    let spki = fx.state.identity.spki_sha256;
    let mut io = tls(fx.addr).await;
    let exp = client_exporter(io.get_ref().1).unwrap();
    let big = vec![b'q'; 6 * MIB];
    let path = "/agent/demo/upload?case=big-bad";
    let mut h = signed_headers(&owner_key(), false, "POST", path, &big, &spki);
    h.push(conn_proof(&owner_key(), &spki, &exp));
    let mut bad = big.clone();
    bad[6 * MIB - 1] = b'x';
    let incomplete = fx.stats.incomplete.load(Ordering::SeqCst);
    let seen_before = fx.seen.lock().unwrap().len();
    io.write_all(&raw_head("POST", path, "HTTP/1.1", &lines(&h)))
        .await
        .unwrap();
    io.write_all(&bad).await.unwrap();
    io.flush().await.unwrap();
    let (status, head, _) = read_head(&mut io).await;
    assert_eq!(status, 400, "{head}");
    assert!(head.contains("connection: close"), "{head}");
    eventually("the agent to see an incomplete body", || {
        fx.stats.incomplete.load(Ordering::SeqCst) > incomplete
    })
    .await;
    assert_eq!(fx.seen.lock().unwrap().len(), seen_before, "never complete");
    // No later request is answered on that connection.
    let _ = io
        .write_all(&raw_head("GET", "/agent/demo/after", "HTTP/1.1", &[]))
        .await;
    let mut rest = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(5), io.read_to_end(&mut rest)).await;
    assert!(
        matches!(read, Ok(Ok(_)) | Ok(Err(_))),
        "the endpoint closes the connection"
    );
    assert!(
        !String::from_utf8_lossy(&rest).contains("HTTP/1.1 201"),
        "no request after the failure is served: {}",
        String::from_utf8_lossy(&rest)
    );
    assert_eq!(fx.seen.lock().unwrap().len(), seen_before);
    // A new connection starts unbound.
    let mut c = TestClient::connect(fx.addr).await;
    let r = c.send("GET", "/agent/demo/fresh", &[], Bytes::new()).await;
    assert_eq!(r.status(), 401);
}

/// An endpoint serving a per-caller deployment: callers
/// [`crate::testing::caller_key`], [`crate::testing::other_key`] and
/// [`crate::testing::third_key`] with sandboxes `demo-1`, `demo-2` and
/// `demo-3`, each with routes `""` and `term` (WebSocket).
async fn per_caller_fixture() -> EndpointFixture {
    let fx = endpoint_fixture_with(AccessMode::Restricted, EndpointLimits::default()).await;
    fx.mock.gateway_ready();
    let req = with_routes(
        crate::testing::per_caller_request(),
        &[
            route("", 8080, false, 64 * MIB as u64),
            route("term", 7681, true, 4 * MIB as u64),
        ],
        true,
    );
    fx.mock.deploy(&req);
    fx
}

/// The Host of the last request the fake agent saw.
fn last_host(fx: &EndpointFixture) -> String {
    let s = fx.seen.lock().unwrap();
    s.last()
        .unwrap()
        .2
        .get(http::header::HOST)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string()
}

/// Each caller key reaches its own sandbox only, on every route kind.
#[tokio::test]
async fn per_caller_keys_reach_only_their_own_sandbox() {
    use crate::testing::{caller_key, other_key, third_key};
    let fx = per_caller_fixture().await;
    let spki = fx.state.identity.spki_sha256;
    let keys = [caller_key(), other_key(), third_key()];
    let mut c = TestClient::connect(fx.addr).await;
    for (i, key) in keys.iter().enumerate() {
        for (j, _) in keys.iter().enumerate() {
            let path = format!("/agent/demo-{}/run", j + 1);
            let path: &'static str = Box::leak(path.into_boxed_str());
            let before = fx.seen.lock().unwrap().len();
            let (status, body) = c.signed_call(key, true, "POST", path, b"hi", &spki).await;
            if i == j {
                assert_eq!(status, 201, "caller {} -> demo-{}: {body:?}", i + 1, j + 1);
                assert!(
                    last_host(&fx).starts_with(&format!("default--demo-{}.", j + 1)),
                    "{}",
                    last_host(&fx)
                );
            } else {
                assert_eq!(status, 403, "caller {} -> demo-{}: {body:?}", i + 1, j + 1);
                assert_eq!(
                    std::str::from_utf8(&body).unwrap(),
                    r#"{"error":"this sandbox belongs to another caller"}"#
                );
                assert_eq!(
                    fx.seen.lock().unwrap().len(),
                    before,
                    "nothing reached an agent"
                );
            }
        }
    }
    // The template name is not a sandbox, and the owner is no caller.
    let (status, _) = c
        .signed_call(&caller_key(), true, "POST", "/agent/demo/run", b"hi", &spki)
        .await;
    assert_eq!(status, 404);
    let (status, _) = c
        .signed_call(
            &owner_key(),
            true,
            "POST",
            "/agent/demo-1/run",
            b"hi",
            &spki,
        )
        .await;
    assert_eq!(status, 401);
    // A forged x-vos-caller naming the sandbox's owner changes nothing:
    // the verified signature decides.
    let path = "/agent/demo-1/run";
    let mut headers = signed_headers(&other_key(), true, "POST", path, b"hi", &spki);
    headers.push((HDR_CALLER, format_key_header(&public(&caller_key()))));
    let (status, _) = c
        .call("POST", path, &headers, Bytes::from_static(b"hi"))
        .await;
    assert_eq!(status, 403);
    // An unsigned request is refused before the sandbox is considered.
    let (status, _) = c.call("POST", path, &[], Bytes::from_static(b"hi")).await;
    assert_eq!(status, 401);
}

/// Per-caller isolation and connection binding together: a connection
/// bound to a caller key (signed call plus a valid connection proof) reaches
/// that key's own sandbox without further signatures, and an unsigned call
/// on it to another caller's sandbox is refused (403) like a signed one.
#[tokio::test]
async fn per_caller_a_bound_connection_reaches_only_its_own_sandbox() {
    use crate::integration_tests::{conn_proof, signed_headers};
    use crate::testing::caller_key;
    use vopenshell_protocol::endpoint_api::HDR_CONN_KEY;
    let fx = per_caller_fixture().await;
    let spki = fx.state.identity.spki_sha256;
    let mut c = TestClient::connect(fx.addr).await;
    let exp = c
        .exporter
        .expect("a TLS 1.3 connection has an exporter value");
    let path = "/agent/demo-1/run";
    let mut h = signed_headers(&caller_key(), true, "POST", path, b"abc", &spki);
    h.push(conn_proof(&caller_key(), &spki, &exp));
    let r = c.send("POST", path, &h, Bytes::from_static(b"abc")).await;
    assert_eq!(r.status(), 201);
    assert!(
        r.headers().get(HDR_CONN_KEY).is_some(),
        "the connection is bound"
    );
    r.into_body().collect().await.unwrap();
    // Unsigned, own sandbox: served.
    let (status, _) = c.call("POST", path, &[], Bytes::from_static(b"x")).await;
    assert_eq!(status, 201);
    // Unsigned, other callers' sandboxes: refused before any agent sees it.
    for other in ["/agent/demo-2/run", "/agent/demo-3/run"] {
        let before = fx.seen.lock().unwrap().len();
        let (status, body) = c.call("POST", other, &[], Bytes::from_static(b"x")).await;
        assert_eq!(status, 403, "{other}: {body:?}");
        assert_eq!(
            std::str::from_utf8(&body).unwrap(),
            r#"{"error":"this sandbox belongs to another caller"}"#
        );
        assert_eq!(
            fx.seen.lock().unwrap().len(),
            before,
            "nothing reached an agent"
        );
    }
    // The connection is still bound to its key and still served.
    let (status, _) = c.call("POST", path, &[], Bytes::from_static(b"y")).await;
    assert_eq!(status, 201);
}

/// WebSocket sessions (terminals) and their reconnects follow the same
/// rule, and a route's sessions count per sandbox.
#[tokio::test]
async fn per_caller_sessions_are_bound_to_the_key() {
    use crate::testing::{caller_key, other_key};
    let fx = per_caller_fixture().await;
    let spki = fx.state.identity.spki_sha256;
    let signed = |key: &ed25519_dalek::SigningKey, path: &str| {
        let mut l = ws_lines();
        l.extend(lines(&sign_call(
            key,
            CallKind::Websocket,
            "GET",
            path,
            b"",
            crate::now_unix(),
            &spki,
        )));
        l.push(format!("x-vos-key: {}", format_key_header(&public(key))));
        l
    };
    // Another caller's terminal: refused before the gateway.
    let (status, head) = open_ws(
        fx.addr,
        "/agent/demo-1--term/ws",
        signed(&other_key(), "/agent/demo-1--term/ws"),
    )
    .await
    .unwrap_err();
    assert_eq!(status, 403, "{head}");
    assert!(fx.seen.lock().unwrap().is_empty());
    // The route admits 2 sessions: caller 1 takes both of its own...
    let p1 = "/agent/demo-1--term/ws";
    let (mut a, _) = open_ws(fx.addr, p1, signed(&caller_key(), p1))
        .await
        .unwrap();
    let (_b, _) = open_ws(fx.addr, p1, signed(&caller_key(), p1))
        .await
        .unwrap();
    assert_eq!(echo(&mut a, b"one").await, b"one");
    let (status, _) = open_ws(fx.addr, p1, signed(&caller_key(), p1))
        .await
        .unwrap_err();
    assert_eq!(status, 503, "caller 1's route sessions are full");
    // ...and caller 2 still opens its own.
    let p2 = "/agent/demo-2--term/ws";
    let (mut c2, _) = open_ws(fx.addr, p2, signed(&other_key(), p2))
        .await
        .unwrap();
    assert_eq!(echo(&mut c2, b"two").await, b"two");
    assert!(
        last_host(&fx).starts_with("default--demo-2--term."),
        "{}",
        last_host(&fx)
    );
    // A reconnect is a new signed request: caller 2 cannot pick up caller
    // 1's route by reconnecting to it.
    drop(c2);
    let (status, _) = open_ws(fx.addr, p1, signed(&other_key(), p1))
        .await
        .unwrap_err();
    assert_eq!(status, 403);
}

/// A FAULT ends every caller's sandbox.
#[tokio::test]
async fn per_caller_fault_stops_everyone() {
    use crate::testing::{caller_key, other_key};
    let fx = per_caller_fixture().await;
    let spki = fx.state.identity.spki_sha256;
    fx.mock.push_body(&EventBody::Fault(FaultBody {
        writer: Writer::Controller,
        reason: "sandbox demo-2 exited".into(),
    }));
    let mut c = TestClient::connect(fx.addr).await;
    for (key, path) in [
        (caller_key(), "/agent/demo-1/run"),
        (other_key(), "/agent/demo-2/run"),
    ] {
        let (status, _) = c.signed_call(&key, true, "POST", path, b"hi", &spki).await;
        assert_eq!(status, 503, "{path}");
    }
}
