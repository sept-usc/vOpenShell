// SPDX-License-Identifier: Apache-2.0

//! Streamed bodies between a client and the gateway (design D.5 and D.7).
//!
//! [`StreamBody`] passes an agent's response to the client as it arrives:
//! - frames are coalesced (at most `coalesce_bytes`, flushed when full,
//!   `coalesce_delay` after the first unflushed byte, or at the end), a
//!   partial mitigation of the timing side channel of small frames; the
//!   coalescing buffer never holds more than `coalesce_bytes`: of an
//!   upstream frame only what fits is copied, and its rest (a slice of
//!   the frame, not a copy, bounded by the gateway connection's read
//!   buffer, `super::proxy::GATEWAY_READ_BUFFER_BYTES`) follows before the
//!   next upstream frame is read;
//! - each frame goes through the stream's [`Meter`]: a window of bytes
//!   hyper holds, and the agent budget (a busy budget makes the stream
//!   wait; it is never truncated for it);
//! - the stream ends with an error, which makes hyper abort the client
//!   connection without the final chunk (a truncated stream is visible as
//!   such), when the agent fails, when no byte arrives for
//!   `upstream_silence`, at the call's deadline, or when the call is
//!   cancelled (a FAULT, or the request body failed its checks); the
//!   client's write stall is caught by `super::limits::StallIo`;
//! - it owns the gateway connection ([`super::proxy::GatewayGuard`]): if
//!   the stream does not end normally, the connection is reset;
//! - it holds the call's activity slot until it is dropped.
//!
//! [`ForwardBody`] passes a request body to the gateway as it arrives
//! (public mode, and signed bodies larger than
//! `super::proxy::MAX_BUFFERED_REQUEST_BYTES`): it counts the bytes
//! against the declared length or the route's limit, hashes a signed body
//! and releases its last frame only once the hash matches the signed one,
//! and must keep up with a [`ProgressFloor`], which runs only while it
//! waits for the client (not while a frame waits for the meter, or for
//! hyper to take the next one because the gateway does not read). A
//! failure is recorded for the handler (which answers it if the response
//! has not started), cancels the call and sets the gateway connection's
//! [`ResetFlag`], so the connection is reset when hyper drops it on the
//! body's error: the agent sees an incomplete request.

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use sha2::{Digest as _, Sha256};
use tokio::time::{Instant, Sleep};
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};
use vopenshell_protocol::Digest32;

use super::activity::ActivitySlot;
use super::limits::{BoxError, Meter, ProgressFloor};
use super::proxy::{GatewayGuard, ResetFlag};

fn error(msg: &str) -> BoxError {
    msg.to_string().into()
}

/// Coalescing of response frames.
#[derive(Debug, Clone, Copy)]
pub struct Coalesce {
    /// Flush at this many bytes.
    pub bytes: usize,
    /// Flush this long after the first unflushed byte.
    pub delay: Duration,
}

/// A streamed agent response (module docs).
pub struct StreamBody {
    upstream: Incoming,
    coalesce: Coalesce,
    buf: BytesMut,
    /// The part of an upstream frame that did not fit in `buf`.
    rest: Bytes,
    flush_at: Option<Pin<Box<Sleep>>>,
    pending: Option<Bytes>,
    blocked: bool,
    upstream_done: bool,
    finished: bool,
    meter: Meter,
    silence_limit: Duration,
    silence: Pin<Box<Sleep>>,
    deadline: Pin<Box<Sleep>>,
    cancelled: Pin<Box<WaitForCancellationFutureOwned>>,
    guard: GatewayGuard,
    _slot: Option<ActivitySlot>,
}

impl std::fmt::Debug for StreamBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamBody")
            .field("buffered", &self.buf.len())
            .field("rest", &self.rest.len())
            .field("finished", &self.finished)
            .finish_non_exhaustive()
    }
}

/// The limits of one [`StreamBody`].
#[derive(Debug, Clone, Copy)]
pub struct StreamLimits {
    /// Coalescing.
    pub coalesce: Coalesce,
    /// Longest time without a byte from the agent.
    pub upstream_silence: Duration,
    /// The end of the call.
    pub deadline: Instant,
}

impl StreamBody {
    /// Streams `upstream`, owning `guard` and `slot` until it ends.
    pub fn new(
        upstream: Incoming,
        guard: GatewayGuard,
        slot: Option<ActivitySlot>,
        meter: Meter,
        limits: StreamLimits,
        cancel: CancellationToken,
    ) -> Self {
        Self {
            upstream,
            coalesce: limits.coalesce,
            buf: BytesMut::new(),
            rest: Bytes::new(),
            flush_at: None,
            pending: None,
            blocked: false,
            upstream_done: false,
            finished: false,
            meter,
            silence_limit: limits.upstream_silence,
            silence: Box::pin(tokio::time::sleep(limits.upstream_silence)),
            deadline: Box::pin(tokio::time::sleep_until(limits.deadline)),
            cancelled: Box::pin(cancel.cancelled_owned()),
            guard,
            _slot: slot,
        }
    }

    fn reset_silence(&mut self) {
        let at = Instant::now() + self.silence_limit;
        self.silence.as_mut().reset(at);
    }

    /// Copies what fits of `data` into the coalescing buffer, which never
    /// holds more than `coalesce.bytes`; the rest waits in `rest`.
    fn fill(&mut self, mut data: Bytes) {
        if self.buf.is_empty() {
            self.flush_at = Some(Box::pin(tokio::time::sleep(self.coalesce.delay)));
        }
        let room = self.coalesce.bytes.saturating_sub(self.buf.len()).max(1);
        if data.len() > room {
            self.rest = data.split_off(room);
        }
        self.buf.extend_from_slice(&data);
    }

    /// Bytes held outside the meter: the coalescing buffer and the rest of
    /// an upstream frame (tests).
    #[cfg(test)]
    pub(crate) fn unmetered(&self) -> (usize, usize) {
        (self.buf.len(), self.rest.len())
    }

    /// Moves at most `coalesce.bytes` buffered bytes to `pending`.
    fn take_buffered(&mut self) {
        let n = self.buf.len().min(self.coalesce.bytes);
        self.pending = Some(self.buf.split_to(n).freeze());
        self.flush_at = if self.buf.is_empty() {
            None
        } else {
            Some(Box::pin(tokio::time::sleep(self.coalesce.delay)))
        };
    }

    /// The stream failed: hyper aborts the client connection.
    fn fail(&mut self, msg: &str) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        self.finished = true;
        tracing::info!(reason = msg, "agent response stream truncated");
        Poll::Ready(Some(Err(error(msg))))
    }
}

impl Body for StreamBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        if this.finished {
            return Poll::Ready(None);
        }
        if this.cancelled.as_mut().poll(cx).is_ready() {
            return this.fail("the call was cancelled");
        }
        if this.deadline.as_mut().poll(cx).is_ready() {
            return this.fail("the call reached its time limit");
        }
        loop {
            if let Some(frame) = this.pending.take() {
                match this.meter.poll_admit(cx, &frame) {
                    Poll::Pending => {
                        this.pending = Some(frame);
                        this.blocked = true;
                        return Poll::Pending;
                    }
                    Poll::Ready(Err(())) => return this.fail("the body budget is closed"),
                    Poll::Ready(Ok(metered)) => {
                        if std::mem::take(&mut this.blocked) {
                            // The client was slow, not the agent.
                            this.reset_silence();
                        }
                        return Poll::Ready(Some(Ok(Frame::data(metered))));
                    }
                }
            }
            if this.upstream_done {
                if this.buf.is_empty() {
                    this.finished = true;
                    this.guard.complete();
                    return Poll::Ready(None);
                }
                this.take_buffered();
                continue;
            }
            if this.buf.len() >= this.coalesce.bytes {
                this.take_buffered();
                continue;
            }
            // The rest of a large frame goes before the next one is read.
            if !this.rest.is_empty() {
                let rest = std::mem::take(&mut this.rest);
                this.fill(rest);
                continue;
            }
            match Pin::new(&mut this.upstream).poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => {
                    // Trailers are dropped.
                    let Ok(data) = frame.into_data() else {
                        continue;
                    };
                    if data.is_empty() {
                        continue;
                    }
                    this.reset_silence();
                    this.fill(data);
                }
                Poll::Ready(Some(Err(e))) => {
                    tracing::debug!(error = %e, "agent response failed");
                    return this.fail("the agent's response failed");
                }
                Poll::Ready(None) => this.upstream_done = true,
                Poll::Pending => {
                    if !this.buf.is_empty()
                        && this
                            .flush_at
                            .as_mut()
                            .is_none_or(|t| t.as_mut().poll(cx).is_ready())
                    {
                        this.take_buffered();
                        continue;
                    }
                    if this.silence.as_mut().poll(cx).is_ready() {
                        return this.fail("the agent sent nothing for too long");
                    }
                    return Poll::Pending;
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.finished
    }

    fn size_hint(&self) -> SizeHint {
        // Unknown: hyper frames the response with chunked encoding, so a
        // truncated stream lacks the final chunk.
        SizeHint::default()
    }
}

/// Why a forwarded request body failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyFailure {
    /// More bytes than the declared length or the route's limit.
    TooLarge,
    /// The body does not hash to the signed `x-vos-body-sha256`.
    HashMismatch,
    /// The body ended before its declared length.
    Incomplete,
    /// The body did not keep up with its progress floor.
    TooSlow,
    /// The client's connection failed.
    Read,
    /// The call was cancelled (a FAULT).
    Cancelled,
    /// The body budget is closed.
    Budget,
}

impl BodyFailure {
    /// The status and text the client gets if the response has not
    /// started.
    pub fn answer(self) -> (http::StatusCode, &'static str) {
        use http::StatusCode;
        match self {
            Self::TooLarge => (
                StatusCode::PAYLOAD_TOO_LARGE,
                "the request body exceeds this route's limit",
            ),
            Self::HashMismatch => (
                StatusCode::BAD_REQUEST,
                "the request body does not match its signed SHA-256",
            ),
            Self::Incomplete => (
                StatusCode::BAD_REQUEST,
                "the request body ended before its declared length",
            ),
            Self::TooSlow => (
                StatusCode::REQUEST_TIMEOUT,
                "the request body arrived too slowly",
            ),
            Self::Read => (StatusCode::BAD_REQUEST, "could not read the request body"),
            Self::Cancelled => (
                StatusCode::SERVICE_UNAVAILABLE,
                "the deployment has faulted",
            ),
            Self::Budget => (StatusCode::SERVICE_UNAVAILABLE, "busy; retry later"),
        }
    }
}

/// Where a [`ForwardBody`] records its failure for the handler.
pub type FailureSlot = Arc<Mutex<Option<BodyFailure>>>;

/// How a forwarded request body is checked.
#[derive(Debug, Clone, Copy)]
pub struct ForwardPlan {
    /// The exact length (a signed body, or a public body with
    /// `Content-Length`); `None` for a chunked public body.
    pub expected: Option<u64>,
    /// The route's `max_request_bytes`.
    pub max: u64,
    /// The signed SHA-256: the last frame is released only once the body
    /// hashes to it.
    pub sha256: Option<Digest32>,
    /// The progress floor: bytes per window.
    pub floor_bytes: u64,
    /// The progress floor's window.
    pub floor_window: Duration,
}

/// A request body streamed to the gateway (module docs).
pub struct ForwardBody {
    incoming: Incoming,
    plan: ForwardPlan,
    hasher: Option<Sha256>,
    count: u64,
    floor: ProgressFloor,
    floor_timer: Pin<Box<Sleep>>,
    /// Since when the body has not read from the client (a frame waits
    /// for the meter or for hyper to poll again): not the client's time.
    not_reading: Option<Instant>,
    meter: Meter,
    pending: Option<(Bytes, bool)>,
    done: bool,
    failure: FailureSlot,
    reset: ResetFlag,
    call: CancellationToken,
    cancelled: Pin<Box<WaitForCancellationFutureOwned>>,
}

impl std::fmt::Debug for ForwardBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForwardBody")
            .field("count", &self.count)
            .field("plan", &self.plan)
            .finish_non_exhaustive()
    }
}

impl ForwardBody {
    /// Streams `incoming` under `plan`. A failure is written to `failure`,
    /// cancels `call` and sets `reset` (the gateway connection's flag).
    pub fn new(
        incoming: Incoming,
        plan: ForwardPlan,
        meter: Meter,
        failure: FailureSlot,
        reset: ResetFlag,
        call: CancellationToken,
    ) -> Self {
        let now = Instant::now();
        let floor = ProgressFloor::new(plan.floor_window, plan.floor_bytes, plan.expected, now);
        Self {
            incoming,
            hasher: plan.sha256.map(|_| Sha256::new()),
            count: 0,
            floor_timer: Box::pin(tokio::time::sleep_until(floor.deadline())),
            floor,
            // The floor starts when hyper first asks for the body, once
            // the gateway connection is open.
            not_reading: Some(now),
            plan,
            meter,
            pending: None,
            done: plan.expected == Some(0),
            failure,
            reset,
            cancelled: Box::pin(call.clone().cancelled_owned()),
            call,
        }
    }

    fn fail(&mut self, why: BodyFailure) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        self.done = true;
        self.failure
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_or_insert(why);
        // Before hyper sees the error and drops the connection.
        self.reset.set();
        self.call.cancel();
        tracing::info!(reason = ?why, "request body refused while streaming");
        Poll::Ready(Some(Err(error(why.answer().1))))
    }

    /// Reading from the client again: the time since the last frame was
    /// read does not count against the floor.
    fn resume_reading(&mut self) {
        if let Some(since) = self.not_reading.take() {
            self.floor.skip(since.elapsed());
            self.floor_timer.as_mut().reset(self.floor.deadline());
        }
    }
}

impl Body for ForwardBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        if this.done && this.pending.is_none() {
            return Poll::Ready(None);
        }
        if this.cancelled.as_mut().poll(cx).is_ready() {
            return this.fail(BodyFailure::Cancelled);
        }
        loop {
            if let Some((frame, last)) = this.pending.take() {
                match this.meter.poll_admit(cx, &frame) {
                    Poll::Pending => {
                        this.pending = Some((frame, last));
                        return Poll::Pending;
                    }
                    Poll::Ready(Err(())) => return this.fail(BodyFailure::Budget),
                    Poll::Ready(Ok(metered)) => {
                        if last {
                            this.done = true;
                        }
                        return Poll::Ready(Some(Ok(Frame::data(metered))));
                    }
                }
            }
            this.resume_reading();
            match Pin::new(&mut this.incoming).poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => {
                    let Ok(data) = frame.into_data() else {
                        continue;
                    };
                    if data.is_empty() {
                        continue;
                    }
                    this.count = this.count.saturating_add(data.len() as u64);
                    if this.count > this.plan.max
                        || this.plan.expected.is_some_and(|e| this.count > e)
                    {
                        return this.fail(BodyFailure::TooLarge);
                    }
                    let now = Instant::now();
                    this.floor.record(data.len() as u64, now);
                    // Until this frame is through, the body does not read;
                    // the floor's timer is set again when it does.
                    this.not_reading = Some(now);
                    let last = this.plan.expected == Some(this.count);
                    if let Some(h) = &mut this.hasher {
                        h.update(&data);
                    }
                    if last && let Some(h) = this.hasher.take() {
                        // The frame with the last byte goes out only now.
                        let got = Digest32(h.finalize().into());
                        if Some(got) != this.plan.sha256 {
                            return this.fail(BodyFailure::HashMismatch);
                        }
                    }
                    this.pending = Some((data, last));
                }
                Poll::Ready(Some(Err(e))) => {
                    tracing::debug!(error = %e, "request body read failed");
                    return this.fail(BodyFailure::Read);
                }
                Poll::Ready(None) => {
                    if this.plan.expected.is_some_and(|e| this.count < e) {
                        return this.fail(BodyFailure::Incomplete);
                    }
                    this.done = true;
                    return Poll::Ready(None);
                }
                Poll::Pending => {
                    if this.floor_timer.as_mut().poll(cx).is_ready() {
                        return this.fail(BodyFailure::TooSlow);
                    }
                    return Poll::Pending;
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.done && self.pending.is_none()
    }

    fn size_hint(&self) -> SizeHint {
        match self.plan.expected {
            Some(n) => SizeHint::with_exact(n),
            None => SizeHint::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::endpoint::limits::ByteBudget;
    use crate::endpoint::proxy::{self, Forward};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use vopenshell_protocol::call::CallKind;

    const KIB: usize = 1024;

    /// A gateway that answers one request with a single chunk of `n`
    /// bytes, then the end of the body.
    async fn one_chunk_gateway(n: usize) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            let mut b = [0u8; 4096];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                let got = s.read(&mut b).await.unwrap();
                assert!(got > 0);
                head.extend_from_slice(&b[..got]);
            }
            let mut out = format!("HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n{n:x}\r\n")
                .into_bytes();
            out.extend(std::iter::repeat_n(b'x', n));
            out.extend_from_slice(b"\r\n0\r\n\r\n");
            let _ = s.write_all(&out).await;
            let _ = s.read(&mut b).await;
        });
        addr
    }

    /// An agent that sends one large chunk while the client does not read:
    /// the stream holds at most the coalescing size in its buffer, and of
    /// an upstream frame's rest no more than the gateway connection's read
    /// buffer allows (twice its size once hyper grew it); every other byte
    /// it holds is metered.
    #[tokio::test]
    async fn large_upstream_frames_never_grow_the_coalescing_buffer() {
        let n = 4 * 1024 * KIB;
        let gateway = one_chunk_gateway(n).await;
        let headers = http::HeaderMap::new();
        let f = Forward {
            gateway,
            sandbox: "demo",
            service: "",
            kind: CallKind::Request,
            method: &http::Method::GET,
            target: "/download",
            headers: &headers,
            peer: "198.51.100.7".parse().unwrap(),
            caller: None,
            body_sha256: None,
        };
        let deadline = Instant::now() + Duration::from_secs(30);
        let empty = http_body_util::BodyExt::boxed_unsync(http_body_util::BodyExt::map_err(
            http_body_util::Empty::<Bytes>::new(),
            |e| match e {},
        ));
        let (resp, guard) = proxy::open(
            &f,
            empty,
            ResetFlag::default(),
            deadline,
            &CancellationToken::new(),
        )
        .await
        .unwrap();
        // Let the gateway's bytes arrive.
        tokio::time::sleep(Duration::from_millis(300)).await;
        let total = 240 * 1024 * KIB;
        let budget = ByteBudget::new(total, Duration::from_secs(1));
        let coalesce = 64 * KIB;
        let mut body = StreamBody::new(
            resp.into_body(),
            guard,
            None,
            Meter::new(budget.clone(), 512 * KIB),
            StreamLimits {
                coalesce: Coalesce {
                    bytes: coalesce,
                    delay: Duration::from_millis(50),
                },
                upstream_silence: Duration::from_secs(30),
                deadline,
            },
            CancellationToken::new(),
        );
        // Frames are held, as hyper holds them while the client does not
        // read, until the stream's window is full.
        let mut held: Vec<Bytes> = Vec::new();
        let (mut buf_most, mut rest_most) = (0, 0);
        loop {
            let r = tokio::time::timeout(
                Duration::from_millis(300),
                std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)),
            )
            .await;
            let (buf, rest) = body.unmetered();
            buf_most = buf_most.max(buf);
            rest_most = rest_most.max(rest);
            match r {
                Ok(Some(Ok(frame))) => held.push(frame.into_data().unwrap()),
                Ok(other) => panic!("the stream ended: {:?}", other.map(|r| r.is_ok())),
                Err(_) => break,
            }
        }
        assert!(buf_most <= coalesce, "coalescing buffer {buf_most} bytes");
        assert!(rest_most > 0, "no frame was larger than the room left");
        assert!(
            rest_most < 2 * proxy::GATEWAY_READ_BUFFER_BYTES,
            "rest {rest_most} bytes"
        );
        assert!(held.iter().all(|f| f.len() <= coalesce));
        let metered: usize = held.iter().map(Bytes::len).sum();
        assert_eq!(total - budget.available(), metered);
        assert!(metered >= 512 * KIB - coalesce, "{metered}");
        // The client reads again: the whole body arrives, in order.
        let mut got = metered;
        drop(held);
        while let Some(frame) = std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await
        {
            let d = frame.unwrap().into_data().unwrap();
            assert!(d.iter().all(|&b| b == b'x'));
            got += d.len();
            let (buf, rest) = body.unmetered();
            assert!(buf <= coalesce && rest < 2 * proxy::GATEWAY_READ_BUFFER_BYTES);
        }
        assert_eq!(got, n);
        assert_eq!(budget.available(), total);
    }
}
