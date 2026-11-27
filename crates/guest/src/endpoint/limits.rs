// SPDX-License-Identifier: Apache-2.0

//! Resource limits of the network-facing endpoint.
//!
//! Unauthenticated and authorized-but-hostile clients must not be able to
//! exhaust memory, connection slots or the gateway (an OOM kill of the
//! endpoint is a FAULT that powers off the VM):
//! - [`PeerLimiter`]: at most [`super::MAX_CONNECTIONS_PER_PEER`]
//!   connections per client network, besides the global connection limit;
//! - [`ByteBudget`]: bytes the endpoint holds for bodies (buffered request
//!   bodies, evidence request bodies, and every streamed request and
//!   response frame until hyper has written it) are reserved from a global
//!   budget. The agent traffic and the evidence request bodies have
//!   separate budgets, so streams cannot starve evidence. A buffered read
//!   waits a bounded time for budget and then fails with 503; a stream
//!   waits as long as it takes (backpressure, never truncation);
//! - [`AgentBudget`]: the agent traffic's budget, of which each caller (a
//!   caller key, the owner's included when listed, or a client IP of
//!   unsigned public requests) holds at most
//!   [`super::CALLER_BUDGET_BYTES`], so that no one caller within its
//!   activity caps takes all the bodies and streams;
//! - [`PeerBudget`]: the evidence responses the endpoint builds hold their
//!   bytes' reservation ([`owning_reservation`]) in a budget of their own,
//!   with a cap per client IP. A reservation never waits: a full budget or
//!   cap is a 503 at once, so it holds up no evidence slot;
//! - [`Meter`]: one stream's (or relay direction's) frames that hyper has
//!   not written yet stay within a window ([`super::EndpointLimits`]);
//!   each frame owns its reservation ([`Bytes::from_owner`]), so it is
//!   released exactly when hyper drops the frame. A buffered request body
//!   owns its reservation the same way ([`owning_reservation`]);
//! - [`collect_body`]: a size limit and a deadline for a whole small body;
//!   [`ProgressFloor`]: a minimum rate for bodies that may be large. A
//!   whole body is read into one buffer allocated once, which its
//!   reservation covers in full;
//! - [`PeerLines`]: one line per client IP in front of a shared queue (the
//!   evidence slots), so that one IP holds at most a few places in that
//!   queue however many connections it has;
//! - [`ReplayCache`]: an accepted call signature is never accepted again
//!   (it is forgotten only once its timestamp is outside the validity
//!   window, and the cache refuses such a timestamp from then on); each
//!   caller key has a quota, so no one key takes the whole cache; a key at
//!   its quota is refused without rescanning the cache more than once per
//!   second;
//! - [`StallIo`]: a write to a client that makes no progress for the
//!   write-stall limit fails, which ends the connection (a client that
//!   stopped reading a stream or a session cannot hold it).

use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Body, Frame, SizeHint};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, Sleep};

use super::activity::Caller;

/// Budget unit: permits are KiB.
const UNIT: usize = 1024;

/// Boxed error of streamed bodies.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

fn units(bytes: usize) -> Option<u32> {
    u32::try_from(bytes.div_ceil(UNIT)).ok()
}

/// One pool of a [`ByteBudget`]: its semaphore and its size in units.
#[derive(Debug, Clone)]
struct Pool {
    sem: Arc<Semaphore>,
    units: usize,
}

impl Pool {
    fn new(bytes: usize) -> Self {
        let units = bytes.div_ceil(UNIT);
        Self {
            sem: Arc::new(Semaphore::new(units)),
            units,
        }
    }
}

/// Takes `n` units from every pool, in order; `None` if a pool is closed.
/// A failed or abandoned attempt releases what it took.
async fn acquire(pools: &[Pool], n: u32) -> Option<BudgetPermit> {
    let mut permits = Vec::with_capacity(pools.len());
    for p in pools {
        permits.push(p.sem.clone().acquire_many_owned(n).await.ok()?);
    }
    Some(BudgetPermit { _held: permits })
}

/// Takes `n` units from every pool, in order, without waiting; `None` if
/// a pool lacks them now (what was taken is released).
fn try_acquire(pools: &[Pool], n: u32) -> Option<BudgetPermit> {
    pools
        .iter()
        .map(|p| p.sem.clone().try_acquire_many_owned(n).ok())
        .collect::<Option<Vec<_>>>()
        .map(|held| BudgetPermit { _held: held })
}

/// A budget of body bytes held in memory: one pool, or (agent traffic of
/// a caller, [`AgentBudget::for_caller`]) a chain of pools that every
/// reservation takes from, in order.
#[derive(Debug, Clone)]
pub struct ByteBudget {
    pools: Arc<[Pool]>,
    wait: Duration,
}

/// A reservation in a [`ByteBudget`], one permit per pool; released when
/// dropped.
#[derive(Debug)]
pub struct BudgetPermit {
    /// Held for their `Drop`, which gives the units back.
    _held: Vec<OwnedSemaphorePermit>,
}

impl ByteBudget {
    /// A budget of `bytes`; a bounded reservation waits at most `wait`.
    pub fn new(bytes: usize, wait: Duration) -> Self {
        Self::chain(vec![Pool::new(bytes)], wait)
    }

    fn chain(pools: Vec<Pool>, wait: Duration) -> Self {
        Self {
            pools: pools.into(),
            wait,
        }
    }

    /// `n` units, if every pool can ever hold them.
    fn fits(&self, bytes: usize) -> Option<u32> {
        units(bytes).filter(|&n| self.pools.iter().all(|p| n as usize <= p.units))
    }

    /// Reserves room for `bytes` more bytes, waiting at most the budget's
    /// wait (503 for the caller after that).
    pub async fn reserve(&self, bytes: usize) -> Result<BudgetPermit, BodyError> {
        let n = self.fits(bytes).ok_or(BodyError::TooLarge)?;
        match tokio::time::timeout(self.wait, acquire(&self.pools, n)).await {
            Ok(Some(p)) => Ok(p),
            _ => Err(BodyError::Busy),
        }
    }

    /// Reserves room for `bytes`, waiting as long as it takes (streams:
    /// backpressure). `None` if the budget is closed or `bytes` is more
    /// than it can ever hold.
    pub fn reserve_unbounded(
        &self,
        bytes: usize,
    ) -> impl Future<Output = Option<BudgetPermit>> + Send + 'static {
        let pools = self.pools.clone();
        let n = self.fits(bytes);
        async move { acquire(&pools, n?).await }
    }

    /// Bytes a reservation could take now: the least any pool has free
    /// (tests).
    pub fn available(&self) -> usize {
        self.pools
            .iter()
            .map(|p| p.sem.available_permits() * UNIT)
            .min()
            .unwrap_or(0)
    }
}

/// The agent traffic's budget (design D.7 and D.9). Every caller's
/// reservations take first from that caller's own cap (each caller key,
/// the owner's included when the deployment lists it, and each client IP
/// of unsigned public requests), then from the whole. A caller that holds
/// its cap or finds the whole taken waits (a buffered read up to the
/// budget's wait, then 503; a stream as long as it takes).
#[derive(Debug)]
pub struct AgentBudget {
    all: Pool,
    per_caller: usize,
    /// The caps of callers that hold or wait for a reservation, or whose
    /// [`ByteBudget`] is alive; forgotten once none is.
    callers: Mutex<HashMap<Caller, Pool>>,
    wait: Duration,
}

impl AgentBudget {
    /// `bytes` in all, each caller at most `per_caller`; a bounded
    /// reservation waits at most `wait`.
    pub fn new(bytes: usize, per_caller: usize, wait: Duration) -> Self {
        Self {
            all: Pool::new(bytes),
            per_caller,
            callers: Mutex::new(HashMap::new()),
            wait,
        }
    }

    /// The budget of `caller`'s bodies, streams and session buffers.
    pub fn for_caller(&self, caller: Caller) -> ByteBudget {
        let own = {
            let mut callers = self.callers.lock().unwrap_or_else(|e| e.into_inner());
            // A cap nobody else refers to is idle: no reservation (a permit
            // holds its semaphore) and no budget of that caller is alive,
            // and a new reference is only taken under this lock.
            callers.retain(|_, p| Arc::strong_count(&p.sem) > 1);
            callers
                .entry(caller)
                .or_insert_with(|| Pool::new(self.per_caller))
                .clone()
        };
        ByteBudget::chain(vec![own, self.all.clone()], self.wait)
    }

    /// Free bytes of the whole budget.
    pub fn available(&self) -> usize {
        self.all.sem.available_permits() * UNIT
    }

    /// The whole budget without a caller's cap: other traffic, in tests.
    #[cfg(test)]
    pub fn whole(&self) -> ByteBudget {
        ByteBudget::chain(vec![self.all.clone()], self.wait)
    }

    /// Callers whose cap is tracked (tests).
    #[cfg(test)]
    fn tracked_callers(&self) -> usize {
        self.callers.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

/// A budget of bytes that client IPs share, each holding at most
/// `per_peer` of it at once (the evidence responses, design D.7). A
/// reservation never waits.
#[derive(Debug)]
pub struct PeerBudget {
    all: Pool,
    per_peer: usize,
    /// The caps of client IPs that hold a reservation; forgotten once none
    /// does.
    peers: Mutex<HashMap<IpAddr, Pool>>,
}

impl PeerBudget {
    /// `bytes` in all, of which each client IP holds at most `per_peer`.
    pub fn new(bytes: usize, per_peer: usize) -> Self {
        Self {
            all: Pool::new(bytes),
            per_peer,
            peers: Mutex::new(HashMap::new()),
        }
    }

    /// Reserves `bytes` for `peer` now: `Busy` if the peer's cap or the
    /// whole budget lacks room at this moment, `TooLarge` if they never
    /// could hold it.
    pub fn try_reserve(&self, peer: IpAddr, bytes: usize) -> Result<BudgetPermit, BodyError> {
        let n = units(bytes)
            .filter(|&n| n as usize <= self.per_peer.div_ceil(UNIT).min(self.all.units))
            .ok_or(BodyError::TooLarge)?;
        let mut peers = self.peers.lock().unwrap_or_else(|e| e.into_inner());
        // A cap nobody else refers to holds no reservation (a permit holds
        // its semaphore), and a new reference is only taken under this
        // lock.
        peers.retain(|_, p| Arc::strong_count(&p.sem) > 1);
        let own = peers
            .entry(peer)
            .or_insert_with(|| Pool::new(self.per_peer))
            .clone();
        try_acquire(&[own, self.all.clone()], n).ok_or(BodyError::Busy)
    }

    /// Free bytes of the whole budget.
    pub fn available(&self) -> usize {
        self.all.sem.available_permits() * UNIT
    }

    /// Client IPs whose cap is tracked (tests).
    #[cfg(test)]
    fn tracked_peers(&self) -> usize {
        self.peers.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

/// Why a body could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyError {
    /// Larger than the limit.
    TooLarge,
    /// Not complete before the deadline (or too slow for its floor).
    Timeout,
    /// No budget became available in time.
    Busy,
    /// The peer or the upstream failed.
    Read,
}

/// Reads a whole body of at most `limit` bytes within `deadline`. When
/// the first byte arrives, it reserves from `budget` the body's size (its
/// exact size hint, which hyper takes from `Content-Length` and enforces,
/// else `limit`) and allocates a buffer of exactly that size, once: the
/// buffer never holds more memory than its reservation (a buffer grown as
/// bytes arrive can hold up to twice what it received). A body larger
/// than its hint is refused like one larger than `limit`. The returned
/// permit holds the reservation; keep it as long as the bytes are in
/// memory.
pub async fn collect_body<B>(
    body: B,
    limit: usize,
    budget: &ByteBudget,
    deadline: Duration,
) -> Result<(Bytes, Option<BudgetPermit>), BodyError>
where
    B: Body<Data = Bytes> + Unpin,
{
    match tokio::time::timeout(deadline, collect_within(body, limit, budget, None)).await {
        Ok(r) => r,
        Err(_) => Err(BodyError::Timeout),
    }
}

/// [`collect_body`] without a total deadline: the body must keep up with
/// `floor` instead (a body of up to `limit` bytes that may arrive slowly).
pub async fn collect_body_with_floor<B>(
    body: B,
    limit: usize,
    budget: &ByteBudget,
    floor: ProgressFloor,
) -> Result<(Bytes, Option<BudgetPermit>), BodyError>
where
    B: Body<Data = Bytes> + Unpin,
{
    collect_within(body, limit, budget, Some(floor)).await
}

async fn collect_within<B>(
    mut body: B,
    limit: usize,
    budget: &ByteBudget,
    mut floor: Option<ProgressFloor>,
) -> Result<(Bytes, Option<BudgetPermit>), BodyError>
where
    B: Body<Data = Bytes> + Unpin,
{
    // The bytes to hold: the body's exact length when hyper knows it
    // (`Content-Length`, which it enforces), else the limit.
    let size = body
        .size_hint()
        .exact()
        .and_then(|n| usize::try_from(n).ok())
        .map_or(limit, |n| n.min(limit));
    // Reserved and allocated, at `size`, when the first byte arrives.
    let mut buf = BytesMut::new();
    let mut permit: Option<BudgetPermit> = None;
    loop {
        let frame = match &floor {
            Some(f) => {
                let deadline = f.deadline();
                tokio::select! {
                    frame = body.frame() => frame,
                    () = tokio::time::sleep_until(deadline) => return Err(BodyError::Timeout),
                }
            }
            None => body.frame().await,
        };
        let Some(frame) = frame else {
            break;
        };
        let frame = frame.map_err(|_| BodyError::Read)?;
        let Ok(data) = frame.into_data() else {
            continue;
        };
        if data.is_empty() {
            continue;
        }
        if buf.len() + data.len() > size {
            return Err(BodyError::TooLarge);
        }
        if permit.is_none() {
            let waiting = Instant::now();
            permit = Some(budget.reserve(size).await?);
            if let Some(f) = &mut floor {
                // The sender is not waiting for the budget.
                f.skip(waiting.elapsed());
            }
            // The only allocation: the body never outgrows it (checked
            // above), so its capacity stays what the permit covers.
            buf = BytesMut::with_capacity(size);
        }
        if let Some(f) = &mut floor {
            f.record(data.len() as u64, Instant::now());
        }
        buf.extend_from_slice(&data);
    }
    Ok((buf.freeze(), permit))
}

/// A minimum rate for a body: in every window, at least
/// `min(remaining, min_bytes)` bytes must arrive (design D.5: 64 KiB per
/// 60 s). A window starts again once its share arrived. Time in which the
/// reader did not read ([`ProgressFloor::skip`]: it waited for budget, or
/// for the gateway to take what it already read) does not count:
/// backpressure is not the sender's fault.
#[derive(Debug, Clone)]
pub struct ProgressFloor {
    window: Duration,
    min_bytes: u64,
    remaining: Option<u64>,
    required: u64,
    got: u64,
    start: Instant,
}

impl ProgressFloor {
    /// A floor of `min_bytes` per `window` for a body of `remaining` bytes
    /// (`None`: unknown length), starting `now`.
    pub fn new(window: Duration, min_bytes: u64, remaining: Option<u64>, now: Instant) -> Self {
        let mut f = Self {
            window,
            min_bytes,
            remaining,
            required: 0,
            got: 0,
            start: now,
        };
        f.restart(now);
        f
    }

    /// When the current window ends.
    pub fn deadline(&self) -> Instant {
        self.start + self.window
    }

    /// `n` more bytes arrived at `now`.
    pub fn record(&mut self, n: u64, now: Instant) {
        self.got = self.got.saturating_add(n);
        if let Some(r) = &mut self.remaining {
            *r = r.saturating_sub(n);
        }
        if self.got >= self.required {
            self.restart(now);
        }
    }

    /// The reader did not read for `paused`: the current window ends that
    /// much later.
    pub fn skip(&mut self, paused: Duration) {
        self.start += paused;
    }

    /// Starts a new window at `now`.
    fn restart(&mut self, now: Instant) {
        self.start = now;
        self.got = 0;
        self.required = self.min_bytes.min(self.remaining.unwrap_or(u64::MAX));
    }
}

/// Bytes of one stream (or relay direction) that hyper holds: frames it
/// took and has not dropped yet.
#[derive(Debug, Default)]
pub struct InFlight {
    bytes: AtomicUsize,
    waker: Mutex<Option<Waker>>,
}

impl InFlight {
    fn add(&self, n: usize) {
        self.bytes.fetch_add(n, Ordering::SeqCst);
    }

    fn release(&self, n: usize) {
        self.bytes.fetch_sub(n, Ordering::SeqCst);
        let waker = self.waker.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(w) = waker {
            w.wake();
        }
    }

    /// Bytes held now.
    pub fn held(&self) -> usize {
        self.bytes.load(Ordering::SeqCst)
    }

    /// Ready when `n` more bytes fit in `window` (always for an empty
    /// window, so a frame larger than the window still passes alone).
    fn poll_room(&self, cx: &mut Context<'_>, n: usize, window: usize) -> Poll<()> {
        let fits = |held: usize| held == 0 || held + n <= window;
        if fits(self.held()) {
            return Poll::Ready(());
        }
        *self.waker.lock().unwrap_or_else(|e| e.into_inner()) = Some(cx.waker().clone());
        // A release between the check and the registration woke nobody.
        if fits(self.held()) {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

/// The owner of a metered frame: its bytes, its budget reservation and its
/// share of the window, released when hyper drops the frame.
struct MeteredFrame {
    bytes: Bytes,
    _permit: BudgetPermit,
    inflight: Arc<InFlight>,
}

impl AsRef<[u8]> for MeteredFrame {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl Drop for MeteredFrame {
    fn drop(&mut self) {
        self.inflight.release(self.bytes.len());
    }
}

/// The owner of bytes that hold a budget reservation
/// ([`owning_reservation`]).
struct Reserved {
    bytes: Bytes,
    _permit: BudgetPermit,
}

impl AsRef<[u8]> for Reserved {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

/// `bytes` holding `permit` until the last reference to them is dropped:
/// handed to hyper as a body, once hyper has written them (vectored I/O,
/// as for [`Meter`]) or dropped them, not when the call ends.
pub fn owning_reservation(bytes: Bytes, permit: Option<BudgetPermit>) -> Bytes {
    match permit {
        Some(permit) => Bytes::from_owner(Reserved {
            bytes,
            _permit: permit,
        }),
        None => bytes,
    }
}

type Acquire = Pin<Box<dyn Future<Output = Option<BudgetPermit>> + Send>>;

/// Admits the frames of one stream: each waits for room in the stream's
/// window, then for its bytes in the budget, and is handed on as a
/// [`Bytes`] that owns both until hyper drops it. hyper writes frames
/// without copying them only with its vectored (queue) write strategy,
/// so the served I/O must be vectored ([`StallIo`] forwards it).
pub struct Meter {
    budget: ByteBudget,
    inflight: Arc<InFlight>,
    window: usize,
    acquiring: Option<Acquire>,
}

impl std::fmt::Debug for Meter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Meter")
            .field("inflight", &self.inflight.held())
            .field("window", &self.window)
            .finish_non_exhaustive()
    }
}

impl Meter {
    /// A meter drawing on `budget` with a window of `window` bytes.
    pub fn new(budget: ByteBudget, window: usize) -> Self {
        Self {
            budget,
            inflight: Arc::new(InFlight::default()),
            window,
            acquiring: None,
        }
    }

    /// The stream's bytes held by hyper (tests).
    pub fn inflight(&self) -> Arc<InFlight> {
        self.inflight.clone()
    }

    /// Ready with the frame wrapped once `frame` fits in the window and
    /// the budget; `Err` if the budget is closed.
    pub fn poll_admit(&mut self, cx: &mut Context<'_>, frame: &Bytes) -> Poll<Result<Bytes, ()>> {
        if self.acquiring.is_none() {
            std::task::ready!(self.inflight.poll_room(cx, frame.len(), self.window));
            self.acquiring = Some(Box::pin(self.budget.reserve_unbounded(frame.len())));
        }
        let acquiring = self.acquiring.as_mut().expect("set above");
        let permit = std::task::ready!(acquiring.as_mut().poll(cx));
        self.acquiring = None;
        let Some(permit) = permit else {
            return Poll::Ready(Err(()));
        };
        self.inflight.add(frame.len());
        Poll::Ready(Ok(Bytes::from_owner(MeteredFrame {
            bytes: frame.clone(),
            _permit: permit,
            inflight: self.inflight.clone(),
        })))
    }
}

/// A response body: a whole one or a stream.
pub enum BudgetBody {
    /// A whole body in memory. hyper drops the body once it has taken the
    /// last frame, before it writes the bytes, so bytes that hold a budget
    /// reservation must own it ([`owning_reservation`]).
    Full(Full<Bytes>),
    /// A streamed body ([`super::stream::StreamBody`]); an error aborts the
    /// connection, so a client sees a truncated stream, never a short
    /// complete one.
    Stream(Pin<Box<dyn Body<Data = Bytes, Error = BoxError> + Send>>),
}

impl std::fmt::Debug for BudgetBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Full(inner) => f.debug_tuple("Full").field(inner).finish(),
            Self::Stream(_) => f.write_str("Stream"),
        }
    }
}

impl BudgetBody {
    /// A streamed body.
    pub fn stream<B>(body: B) -> Self
    where
        B: Body<Data = Bytes, Error = BoxError> + Send + 'static,
    {
        Self::Stream(Box::pin(body))
    }
}

impl From<Full<Bytes>> for BudgetBody {
    fn from(inner: Full<Bytes>) -> Self {
        Self::Full(inner)
    }
}

impl Body for BudgetBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        match self.get_mut() {
            Self::Full(inner) => Pin::new(inner)
                .poll_frame(cx)
                .map(|f| f.map(|r| r.map_err(|e: Infallible| match e {}))),
            Self::Stream(s) => s.as_mut().poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Full(inner) => inner.is_end_stream(),
            Self::Stream(s) => s.is_end_stream(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Full(inner) => inner.size_hint(),
            Self::Stream(s) => s.size_hint(),
        }
    }
}

/// The served connection's I/O. A write (or flush) that cannot make
/// progress for `limit` fails with `TimedOut`: the client stopped reading,
/// and hyper then ends the connection (and with it any stream on it; a
/// WebSocket relay writes through the same I/O after the upgrade).
/// Forwards vectored writes, so hyper keeps its queue strategy and holds
/// metered frames without copying them.
#[derive(Debug)]
pub struct StallIo<T> {
    inner: T,
    limit: Duration,
    stalled: Option<Pin<Box<Sleep>>>,
}

impl<T> StallIo<T> {
    /// Wraps `inner` with a write-stall limit of `limit`.
    pub fn new(inner: T, limit: Duration) -> Self {
        Self {
            inner,
            limit,
            stalled: None,
        }
    }

    /// Passes `r` on; while it is `Pending`, counts the stall.
    fn watch<R>(&mut self, cx: &mut Context<'_>, r: Poll<io::Result<R>>) -> Poll<io::Result<R>> {
        if r.is_ready() {
            self.stalled = None;
            return r;
        }
        let limit = self.limit;
        let timer = self
            .stalled
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(limit)));
        if timer.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the client stopped reading",
            )));
        }
        Poll::Pending
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for StallIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for StallIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let r = Pin::new(&mut this.inner).poll_write(cx, buf);
        this.watch(cx, r)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let r = Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        this.watch(cx, r)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let r = Pin::new(&mut this.inner).poll_flush(cx);
        this.watch(cx, r)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let r = Pin::new(&mut this.inner).poll_shutdown(cx);
        this.watch(cx, r)
    }
}

/// The network a client IP belongs to for rate limiting: its /24 (IPv4) or
/// /48 (IPv6) prefix. Connections and slots are counted per group, not per
/// address, because a single actor on one cloud provider can cheaply hold
/// many addresses in one subnet; filling the endpoint then needs many
/// distinct networks, not just many addresses. An IPv4-mapped IPv6 address
/// is grouped by the IPv4 /24 it carries, so the two forms of one network
/// share a group.
pub fn peer_group(ip: IpAddr) -> IpAddr {
    match ip {
        // Loopback never reaches the network-facing endpoint in the
        // appliance (it binds the external interface); grouping it would
        // only conflate the distinct loopback addresses the in-process
        // tests use as separate peers. Keep each loopback address its own
        // group.
        IpAddr::V4(v4) if v4.is_loopback() => IpAddr::V4(v4),
        IpAddr::V6(v6) if v6.is_loopback() => IpAddr::V6(v6),
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            IpAddr::from([a, b, c, 0])
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return peer_group(IpAddr::V4(v4));
            }
            let mut o = v6.octets();
            for byte in o.iter_mut().skip(6) {
                *byte = 0;
            }
            IpAddr::from(o)
        }
    }
}

/// Counts open connections per client network ([`peer_group`]).
#[derive(Debug, Clone, Default)]
pub struct PeerLimiter {
    open: Arc<Mutex<HashMap<IpAddr, usize>>>,
    max: usize,
}

/// One counted connection; uncounted when dropped.
#[derive(Debug)]
pub struct PeerSlot {
    open: Arc<Mutex<HashMap<IpAddr, usize>>>,
    group: IpAddr,
}

impl PeerLimiter {
    /// At most `max` connections per client network.
    pub fn new(max: usize) -> Self {
        Self {
            open: Arc::default(),
            max,
        }
    }

    /// Counts a connection from `ip`, or `None` if `ip`'s network is at the
    /// limit.
    pub fn try_acquire(&self, ip: IpAddr) -> Option<PeerSlot> {
        let group = peer_group(ip);
        let mut open = self.open.lock().unwrap_or_else(|e| e.into_inner());
        let n = open.entry(group).or_insert(0);
        if *n >= self.max {
            return None;
        }
        *n += 1;
        Some(PeerSlot {
            open: self.open.clone(),
            group,
        })
    }
}

impl Drop for PeerSlot {
    fn drop(&mut self) {
        let mut open = self.open.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = open.get_mut(&self.group) {
            *n -= 1;
            if *n == 0 {
                open.remove(&self.group);
            }
        }
    }
}

/// A connection's slots (the global one and its peer's), held by the task
/// serving it and, after a WebSocket upgrade, by the relay that outlives
/// the HTTP connection; and the caller key the connection is bound to
/// (design D.5.1), if any.
#[derive(Debug, Default)]
pub struct ConnSlot {
    _global: Option<OwnedSemaphorePermit>,
    _peer: Option<PeerSlot>,
    /// The key of the first signed call with a valid connection proof this
    /// connection forwarded (`restricted` mode). Set once, never changed or
    /// cleared: it ends with the connection, which takes no new request
    /// after `super::MAX_CONNECTION_LIFETIME`.
    bound: OnceLock<[u8; 32]>,
    /// This connection's exporter value for the connection proof, exported
    /// from its own completed TLS 1.3 handshake; never set on TLS 1.2, so
    /// such a connection is never bound.
    exporter: OnceLock<[u8; vopenshell_protocol::call::CONN_BIND_EXPORTER_LEN]>,
}

impl ConnSlot {
    /// The slots of one accepted connection.
    pub fn new(global: OwnedSemaphorePermit, peer: PeerSlot) -> Self {
        Self {
            _global: Some(global),
            _peer: Some(peer),
            bound: OnceLock::new(),
            exporter: OnceLock::new(),
        }
    }

    /// A connection that holds no slot (tests that drive the service
    /// directly).
    pub fn detached() -> Self {
        Self::default()
    }

    /// Records the exporter value of this connection's handshake (once).
    pub fn set_exporter(&self, value: [u8; vopenshell_protocol::call::CONN_BIND_EXPORTER_LEN]) {
        let _ = self.exporter.set(value);
    }

    /// This connection's exporter value for the connection proof, if its
    /// handshake was TLS 1.3.
    pub fn exporter(&self) -> Option<[u8; vopenshell_protocol::call::CONN_BIND_EXPORTER_LEN]> {
        self.exporter.get().copied()
    }

    /// The caller key this connection is bound to.
    pub fn bound_key(&self) -> Option<[u8; 32]> {
        self.bound.get().copied()
    }

    /// Binds the connection to `key` if it is not bound yet. True if the
    /// connection is now bound to `key`; false if it was already bound to
    /// another key (the binding is not changed).
    pub fn bind(&self, key: [u8; 32]) -> bool {
        *self.bound.get_or_init(|| key) == key
    }
}

/// One line per client IP in front of a shared queue (the evidence slots,
/// design D.9): each IP holds at most `per_peer` turns at once, and its
/// further requests wait for a turn in its own line, in arrival order.
/// However many connections an IP has, it then has at most `per_peer`
/// requests in the shared queue, so a request from another IP waits behind
/// at most `per_peer` of them.
#[derive(Debug)]
pub struct PeerLines {
    per_peer: usize,
    /// The lines of client IPs that hold or wait for a turn; forgotten
    /// once none does.
    lines: Mutex<HashMap<IpAddr, Arc<Semaphore>>>,
}

impl PeerLines {
    /// At most `per_peer` turns per client IP.
    pub fn new(per_peer: usize) -> Self {
        Self {
            per_peer,
            lines: Mutex::new(HashMap::new()),
        }
    }

    /// Waits for one of `peer`'s turns, held until the permit is dropped
    /// (bound the wait with a timeout); `None` if the line is closed,
    /// which it never is.
    pub async fn acquire(&self, peer: IpAddr) -> Option<OwnedSemaphorePermit> {
        let line = {
            let mut lines = self.lines.lock().unwrap_or_else(|e| e.into_inner());
            // A line nobody else refers to has no turn held or awaited (a
            // permit, and a waiter's reference, hold its semaphore), and a
            // new reference is only taken under this lock.
            lines.retain(|_, s| Arc::strong_count(s) > 1);
            lines
                .entry(peer)
                .or_insert_with(|| Arc::new(Semaphore::new(self.per_peer)))
                .clone()
        };
        line.acquire_owned().await.ok()
    }

    /// Client IPs whose line is tracked (tests).
    #[cfg(test)]
    fn tracked_peers(&self) -> usize {
        self.lines.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

/// Signatures of accepted calls, keyed by the signing key and the
/// signature, kept while their timestamp is within the validity window, so
/// a captured request cannot be replayed. (Call signature v2 carries a
/// random nonce, so two identical calls in the same second are distinct
/// signatures.)
///
/// Each (key, signature) is admitted at most once for the life of the
/// cache: an entry is forgotten only when its timestamp is outside the
/// window at the pruning time, and from then on [`ReplayCache::admit`]
/// refuses that timestamp as expired, also for a caller whose clock
/// reading is older than the pruning time.
///
/// Capacity: at most `max` entries, and each key (the owner's included)
/// at most `max / 8`.
///
/// Pruning scans every entry, so it runs at most once per second of
/// `now`: a key at its quota that keeps sending is refused without a
/// rescan until the clock moves on.
#[derive(Debug)]
pub struct ReplayCache {
    seen: HashMap<([u8; 32], [u8; 64]), u64>,
    per_key: HashMap<[u8; 32], usize>,
    window: u64,
    max: usize,
    /// The latest pruning time; earlier `now` values count as this one.
    pruned_at: u64,
    /// Prunes so far (tests).
    #[cfg(test)]
    prunes: usize,
}

/// Why [`ReplayCache::admit`] refused a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayError {
    /// The signature was accepted before.
    Replayed,
    /// Too many calls inside one window (for this key, or in total).
    Full,
    /// The timestamp is outside the window.
    Expired,
}

impl ReplayCache {
    /// Remembers signatures for `window` seconds after their timestamp,
    /// at most `max` at a time.
    pub fn new(window: u64, max: usize) -> Self {
        Self {
            seen: HashMap::new(),
            per_key: HashMap::new(),
            window,
            max,
            pruned_at: 0,
            #[cfg(test)]
            prunes: 0,
        }
    }

    /// Quota of one key (every key alike, the owner's included).
    pub fn key_quota(&self) -> usize {
        self.max / 8
    }

    fn full(&self, key: &[u8; 32]) -> bool {
        self.seen.len() >= self.max
            || self.per_key.get(key).copied().unwrap_or(0) >= self.key_quota()
    }

    /// Forgets expired entries and recounts.
    fn prune(&mut self, now: u64) {
        #[cfg(test)]
        {
            self.prunes += 1;
        }
        self.pruned_at = self.pruned_at.max(now);
        let window = self.window;
        self.seen.retain(|_, t| t.saturating_add(window) >= now);
        self.per_key.clear();
        for (k, _) in self.seen.keys() {
            *self.per_key.entry(*k).or_insert(0) += 1;
        }
    }

    /// Accepts the signature `sig` of `key` (timestamp `ts`) once, at
    /// `now`: refused if `ts` is more than the window before `now` (or
    /// before the latest pruning time, if that is later).
    pub fn admit(
        &mut self,
        key: [u8; 32],
        sig: [u8; 64],
        ts: u64,
        now: u64,
    ) -> Result<(), ReplayError> {
        let now = now.max(self.pruned_at);
        if ts.saturating_add(self.window) < now {
            return Err(ReplayError::Expired);
        }
        if self.seen.contains_key(&(key, sig)) {
            return Err(ReplayError::Replayed);
        }
        if self.full(&key) {
            // A prune at `pruned_at` kept only entries with `ts + window
            // >= pruned_at`, and every later entry passed the expiry check
            // above at a `now` of at least `pruned_at`, so another prune at
            // the same `now` would forget nothing (the counts are kept up
            // to date on insert): skip the scan.
            if now > self.pruned_at {
                self.prune(now);
            }
            if self.full(&key) {
                return Err(ReplayError::Full);
            }
        }
        self.seen.insert((key, sig), ts);
        *self.per_key.entry(key).or_insert(0) += 1;
        Ok(())
    }

    /// Number of remembered signatures (tests).
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// True if nothing is remembered.
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn bodies_are_bounded_and_budgeted() {
        let budget = ByteBudget::new(8 * 1024, Duration::from_millis(50));
        let (b, permit) = collect_body(
            Full::new(Bytes::from(vec![1u8; 3000])),
            4096,
            &budget,
            Duration::from_secs(1),
        )
        .await
        .unwrap();
        assert_eq!(b.len(), 3000);
        assert_eq!(budget.available(), 8 * 1024 - 3 * 1024);
        // Over the limit.
        let e = collect_body(
            Full::new(Bytes::from(vec![1u8; 5000])),
            4096,
            &budget,
            Duration::from_secs(1),
        )
        .await
        .unwrap_err();
        assert_eq!(e, BodyError::TooLarge);
        // The budget is exhausted while the first body is held.
        let e = collect_body(
            Full::new(Bytes::from(vec![1u8; 6000])),
            8192,
            &budget,
            Duration::from_secs(1),
        )
        .await
        .unwrap_err();
        assert_eq!(e, BodyError::Busy);
        // The permit holds the reservation, not the bytes.
        drop(b);
        assert_eq!(budget.available(), 5 * 1024);
        drop(permit);
        assert_eq!(budget.available(), 8 * 1024);
        // A body that never ends.
        let e = collect_body(NeverBody, 4096, &budget, Duration::from_millis(50))
            .await
            .unwrap_err();
        assert_eq!(e, BodyError::Timeout);
        assert_eq!(budget.available(), 8 * 1024);
        // With a progress floor instead of a deadline: a silent body fails
        // once a window passes without its share.
        let floor = ProgressFloor::new(Duration::from_millis(50), 1024, Some(4096), Instant::now());
        let e = collect_body_with_floor(NeverBody, 4096, &budget, floor)
            .await
            .unwrap_err();
        assert_eq!(e, BodyError::Timeout);
        let floor = ProgressFloor::new(Duration::from_secs(5), 1024, Some(3000), Instant::now());
        let (b, _p) = collect_body_with_floor(
            Full::new(Bytes::from(vec![2u8; 3000])),
            4096,
            &budget,
            floor,
        )
        .await
        .unwrap();
        assert_eq!(b.len(), 3000);
    }

    /// A body that yields `frames`, with an exact size hint of `hint`
    /// (hyper's `Content-Length`) or none (chunked).
    struct Frames {
        frames: std::collections::VecDeque<Bytes>,
        hint: Option<u64>,
    }

    impl Frames {
        /// `len` bytes in frames of 16 KiB.
        fn new(len: usize, hint: Option<usize>) -> Self {
            const FRAME: usize = 16 * 1024;
            Self {
                frames: (0..len.div_ceil(FRAME))
                    .map(|i| Bytes::from(vec![i as u8; (len - i * FRAME).min(FRAME)]))
                    .collect(),
                hint: hint.map(|n| n as u64),
            }
        }
    }

    impl Body for Frames {
        type Data = Bytes;
        type Error = Infallible;
        fn poll_frame(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
            Poll::Ready(self.frames.pop_front().map(|b| Ok(Frame::data(b))))
        }
        fn size_hint(&self) -> SizeHint {
            self.hint.map(SizeHint::with_exact).unwrap_or_default()
        }
    }

    /// Regression (audit A20): a body read whole grew its buffer as its
    /// frames arrived, and the frozen bytes kept the doubled capacity, so
    /// a body of 2 MiB + 16 KiB held 4 MiB while its reservation covered
    /// its length. The buffer is now allocated once, at the declared
    /// length (or the limit, without one), which is what the reservation
    /// covers; a body longer than it declared is refused.
    #[tokio::test]
    async fn a_body_read_whole_holds_no_more_than_its_reservation() {
        const MIB: usize = 1024 * 1024;
        let budget = ByteBudget::new(16 * MIB, Duration::from_millis(50));
        let len = 2 * MIB + 16 * 1024;
        let held = |b: Bytes| b.try_into_mut().expect("unique bytes").capacity();
        // A declared length: exactly that is reserved and allocated.
        let read = collect_body(
            Frames::new(len, Some(len)),
            4 * MIB,
            &budget,
            Duration::from_secs(5),
        );
        let (b, permit) = read.await.unwrap();
        assert_eq!(b.len(), len);
        assert_eq!(16 * MIB - budget.available(), len);
        assert_eq!(held(b), len);
        drop(permit);
        // The buffered agent path (a progress floor, the signed length as
        // the limit): the same.
        let floor = ProgressFloor::new(
            Duration::from_secs(5),
            1024,
            Some(len as u64),
            Instant::now(),
        );
        let read = collect_body_with_floor(Frames::new(len, Some(len)), len, &budget, floor);
        let (b, permit) = read.await.unwrap();
        assert_eq!(16 * MIB - budget.available(), len);
        assert_eq!(held(b), len);
        drop(permit);
        // No declared length (chunked): the limit is reserved, and the
        // buffer never grows past it.
        let read = collect_body(
            Frames::new(len, None),
            4 * MIB,
            &budget,
            Duration::from_secs(5),
        );
        let (b, permit) = read.await.unwrap();
        assert_eq!(b.len(), len);
        assert_eq!(16 * MIB - budget.available(), 4 * MIB);
        assert!(held(b) <= 4 * MIB);
        drop(permit);
        // More bytes than declared: refused, and nothing stays reserved.
        let read = collect_body(
            Frames::new(len + 1, Some(len)),
            4 * MIB,
            &budget,
            Duration::from_secs(5),
        );
        assert_eq!(read.await.unwrap_err(), BodyError::TooLarge);
        assert_eq!(budget.available(), 16 * MIB);
        // An empty body reserves nothing.
        let read = collect_body(
            Frames::new(0, Some(0)),
            4 * MIB,
            &budget,
            Duration::from_secs(5),
        );
        let (b, permit) = read.await.unwrap();
        assert!(b.is_empty() && permit.is_none());
    }

    /// Every caller (a caller key, the owner's included, or a client IP of
    /// public requests) holds at most its own cap, and all of them together
    /// at most the budget.
    #[tokio::test]
    async fn the_agent_budget_caps_each_caller_and_the_whole() {
        const K: usize = 1024;
        let b = AgentBudget::new(48 * K, 16 * K, Duration::from_millis(50));
        let key = |n: u8| Caller::Key([n; 32]);
        let ip = Caller::Public("192.0.2.1".parse().unwrap());
        // One caller: at most its cap; a buffered read is refused...
        let k1 = b.for_caller(key(1)).reserve(16 * K).await.unwrap();
        assert_eq!(
            b.for_caller(key(1)).reserve(1).await.unwrap_err(),
            BodyError::Busy
        );
        // ...and a stream waits (backpressure).
        let waiting = tokio::spawn(b.for_caller(key(1)).reserve_unbounded(K));
        // Other callers, a client IP of public requests among them, until
        // the whole is taken: then anyone waits.
        let k2 = b.for_caller(key(2)).reserve(16 * K).await.unwrap();
        let k3 = b.for_caller(ip).reserve(16 * K).await.unwrap();
        assert_eq!(b.available(), 0);
        assert_eq!(
            b.for_caller(key(4)).reserve(1).await.unwrap_err(),
            BodyError::Busy
        );
        // What one caller releases, another takes.
        drop(k3);
        let k4 = b.for_caller(key(4)).reserve(16 * K).await.unwrap();
        assert!(!waiting.is_finished());
        // The waiting stream gets the bytes its caller released.
        drop(k1);
        let got = tokio::time::timeout(Duration::from_secs(5), waiting)
            .await
            .expect("the stream still waits")
            .unwrap();
        assert!(got.is_some());
        // Larger than a caller's cap: never possible.
        assert_eq!(
            b.for_caller(key(5)).reserve(16 * K + 1).await.unwrap_err(),
            BodyError::TooLarge
        );
        assert!(
            b.for_caller(key(5))
                .reserve_unbounded(16 * K + 1)
                .await
                .is_none()
        );
        drop((got, k2, k4));
        assert_eq!(b.available(), 48 * K);
        // A caller with nothing held or pending is forgotten.
        let _again = b.for_caller(key(9));
        assert_eq!(b.tracked_callers(), 1);
    }

    /// Each client IP holds at most its cap of a peer budget, all of them
    /// together at most the budget, and a reservation that finds no room
    /// fails at once without keeping what it took from either.
    #[test]
    fn a_peer_budget_caps_each_ip_and_never_waits() {
        const K: usize = 1024;
        let b = PeerBudget::new(32 * K, 16 * K);
        let ip = |n: u8| IpAddr::from([192, 0, 2, n]);
        // One IP: at most its cap.
        let a = b.try_reserve(ip(1), 10 * K).unwrap();
        let a2 = b.try_reserve(ip(1), 6 * K).unwrap();
        assert_eq!(b.try_reserve(ip(1), 1).unwrap_err(), BodyError::Busy);
        assert_eq!(b.available(), 16 * K);
        // Another IP has its own cap, within the whole budget.
        let c = b.try_reserve(ip(2), 12 * K).unwrap();
        assert_eq!(b.available(), 4 * K);
        // The whole budget lacks room: refused although ip(3)'s cap has it,
        // and the refused attempt gives back what it took of ip(3)'s cap.
        assert_eq!(b.try_reserve(ip(3), 16 * K).unwrap_err(), BodyError::Busy);
        let d = b.try_reserve(ip(3), 4 * K).unwrap();
        assert_eq!(b.available(), 0);
        // More than a cap can ever hold.
        assert_eq!(
            b.try_reserve(ip(4), 16 * K + 1).unwrap_err(),
            BodyError::TooLarge
        );
        // Released when the permits are dropped.
        drop((a, a2, c));
        assert_eq!(b.available(), 28 * K);
        let a3 = b.try_reserve(ip(1), 16 * K).unwrap();
        drop((a3, d));
        assert_eq!(b.available(), 32 * K);
        // An IP with nothing held is forgotten.
        let e = b.try_reserve(ip(5), K).unwrap();
        assert_eq!(b.tracked_peers(), 1);
        drop(e);
    }

    #[tokio::test]
    async fn bytes_own_their_reservation() {
        let budget = ByteBudget::new(8 * 1024, Duration::from_millis(10));
        let (b, permit) = collect_body(
            Full::new(Bytes::from(vec![1u8; 3000])),
            4096,
            &budget,
            Duration::from_secs(1),
        )
        .await
        .unwrap();
        let owned = owning_reservation(b, permit);
        assert_eq!(budget.available(), 5 * 1024);
        // Released with the last reference, not the first.
        let part = owned.slice(1..);
        drop(owned);
        assert_eq!(budget.available(), 5 * 1024);
        drop(part);
        assert_eq!(budget.available(), 8 * 1024);
    }

    #[test]
    fn progress_floor_windows() {
        let t0 = Instant::now();
        let w = Duration::from_secs(60);
        let mut f = ProgressFloor::new(w, 64 * 1024, Some(100 * 1024), t0);
        assert_eq!(f.deadline(), t0 + w);
        // Less than the share: the window keeps running.
        f.record(1000, t0 + Duration::from_secs(10));
        assert_eq!(f.deadline(), t0 + w);
        // The share arrived: a new window from then.
        let t1 = t0 + Duration::from_secs(20);
        f.record(64 * 1024, t1);
        assert_eq!(f.deadline(), t1 + w);
        // The rest is smaller than 64 KiB: its share is the rest.
        let t2 = t1 + Duration::from_secs(1);
        f.record(100 * 1024 - 1000 - 64 * 1024 - 10, t2);
        assert_eq!(f.deadline(), t1 + w);
        // The reader did not read for 100 s: the window ends 100 s later,
        // and what arrived in it before still counts.
        f.skip(Duration::from_secs(100));
        assert_eq!(f.deadline(), t1 + Duration::from_secs(100) + w);
        let t3 = t2 + Duration::from_secs(101);
        f.record(10, t3);
        assert_eq!(f.deadline(), t3 + w);
        // Unknown length: 64 KiB per window.
        let mut f = ProgressFloor::new(w, 64 * 1024, None, t0);
        f.record(64 * 1024 - 1, t0 + Duration::from_secs(1));
        assert_eq!(f.deadline(), t0 + w);
        f.record(1, t0 + Duration::from_secs(2));
        assert_eq!(f.deadline(), t0 + Duration::from_secs(2) + w);
    }

    /// A body that never yields a frame.
    struct NeverBody;

    impl Body for NeverBody {
        type Data = Bytes;
        type Error = Infallible;
        fn poll_frame(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
            Poll::Pending
        }
    }

    #[tokio::test]
    async fn metered_frames_hold_window_and_budget_until_dropped() {
        let budget = ByteBudget::new(64 * 1024, Duration::from_millis(10));
        let mut meter = Meter::new(budget.clone(), 8 * 1024);
        let inflight = meter.inflight();
        let frame = Bytes::from(vec![7u8; 6 * 1024]);
        let a = std::future::poll_fn(|cx| meter.poll_admit(cx, &frame))
            .await
            .unwrap();
        assert_eq!(&a[..], &frame[..]);
        assert_eq!(inflight.held(), 6 * 1024);
        assert_eq!(budget.available(), 58 * 1024);
        // The next frame does not fit in the window until `a` is dropped.
        let waiter = tokio::spawn(async move {
            let got = std::future::poll_fn(|cx| meter.poll_admit(cx, &frame)).await;
            (got, meter)
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(!waiter.is_finished());
        assert_eq!(inflight.held(), 6 * 1024);
        drop(a);
        let (b, _meter) = waiter.await.unwrap();
        let b = b.unwrap();
        assert_eq!(inflight.held(), 6 * 1024);
        // A slice of the frame keeps the whole reservation.
        let part = b.slice(..10);
        drop(b);
        assert_eq!(inflight.held(), 6 * 1024);
        drop(part);
        assert_eq!(inflight.held(), 0);
        assert_eq!(budget.available(), 64 * 1024);
    }

    #[tokio::test]
    async fn metered_frames_wait_for_budget() {
        let budget = ByteBudget::new(8 * 1024, Duration::from_millis(10));
        let held = budget.reserve(8 * 1024).await.unwrap();
        let mut meter = Meter::new(budget.clone(), 64 * 1024);
        let frame = Bytes::from(vec![1u8; 4 * 1024]);
        let waiter =
            tokio::spawn(
                async move { std::future::poll_fn(|cx| meter.poll_admit(cx, &frame)).await },
            );
        // Backpressure, not a failure: it waits past the bounded wait.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!waiter.is_finished());
        drop(held);
        assert_eq!(waiter.await.unwrap().unwrap().len(), 4 * 1024);
    }

    #[tokio::test]
    async fn a_stalled_write_fails_after_the_limit() {
        use tokio::io::AsyncWriteExt as _;
        // A peer that never reads: the duplex buffer fills.
        let (a, _b) = tokio::io::duplex(1024);
        let mut io = StallIo::new(a, Duration::from_millis(100));
        let started = std::time::Instant::now();
        let e = io.write_all(&vec![0u8; 64 * 1024]).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() >= Duration::from_millis(100));
        // A peer that reads slowly but steadily never stalls.
        let (a, mut b) = tokio::io::duplex(1024);
        let mut io = StallIo::new(a, Duration::from_millis(200));
        let reader = tokio::spawn(async move {
            use tokio::io::AsyncReadExt as _;
            let mut total = 0;
            let mut buf = [0u8; 512];
            while total < 16 * 1024 {
                tokio::time::sleep(Duration::from_millis(5)).await;
                total += b.read(&mut buf).await.unwrap();
            }
        });
        io.write_all(&vec![0u8; 16 * 1024]).await.unwrap();
        reader.await.unwrap();
    }

    #[test]
    fn peer_limits() {
        let l = PeerLimiter::new(2);
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        // Same /24 as `ip`: it shares `ip`'s group, so it counts against the
        // same cap rather than getting its own.
        let same_net: IpAddr = "192.0.2.99".parse().unwrap();
        // A different /24.
        let other: IpAddr = "198.51.100.2".parse().unwrap();
        let a = l.try_acquire(ip).unwrap();
        let _b = l.try_acquire(same_net).unwrap();
        assert!(l.try_acquire(ip).is_none());
        assert!(l.try_acquire(same_net).is_none());
        assert!(l.try_acquire(other).is_some());
        drop(a);
        assert!(l.try_acquire(ip).is_some());
    }

    #[test]
    fn peer_group_prefixes() {
        // IPv4 /24.
        assert_eq!(
            peer_group("192.0.2.7".parse().unwrap()),
            "192.0.2.0".parse::<IpAddr>().unwrap()
        );
        // IPv6 /48.
        assert_eq!(
            peer_group("2001:db8:1:2:3:4:5:6".parse().unwrap()),
            "2001:db8:1::".parse::<IpAddr>().unwrap()
        );
        // An IPv4-mapped IPv6 address groups by its IPv4 /24.
        assert_eq!(
            peer_group("::ffff:192.0.2.7".parse().unwrap()),
            "192.0.2.0".parse::<IpAddr>().unwrap()
        );
    }

    /// Each client IP holds at most its turns at once; its further
    /// requests wait in its own line (not refused, not in other IPs' way)
    /// and get a turn it gives back.
    #[tokio::test]
    async fn peer_lines_cap_each_ip() {
        let lines = PeerLines::new(2);
        let a: IpAddr = "192.0.2.1".parse().unwrap();
        let b: IpAddr = "192.0.2.2".parse().unwrap();
        let short = Duration::from_millis(50);
        let a1 = lines.acquire(a).await.unwrap();
        let a2 = lines.acquire(a).await.unwrap();
        // A third request of `a` waits...
        assert!(tokio::time::timeout(short, lines.acquire(a)).await.is_err());
        // ...while `b` has a line of its own.
        let b1 = tokio::time::timeout(short, lines.acquire(b))
            .await
            .expect("b waited for a's line")
            .unwrap();
        // A turn `a` gives back goes to its next request.
        let release = async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            drop(a1);
        };
        let (a3, ()) = tokio::join!(
            tokio::time::timeout(Duration::from_secs(5), lines.acquire(a)),
            release
        );
        let a3 = a3.expect("the turn given back was not taken").unwrap();
        // A line with nothing held or awaited is forgotten.
        drop((a2, a3, b1));
        let _b2 = lines.acquire(b).await.unwrap();
        assert_eq!(lines.tracked_peers(), 1);
    }

    #[test]
    fn replay_cache() {
        let owner = [7u8; 32];
        // A key's quota is 16 / 8 = 2.
        let mut c = ReplayCache::new(300, 16);
        c.admit(owner, [1; 64], 1000, 1000).unwrap();
        assert_eq!(
            c.admit(owner, [1; 64], 1000, 1001),
            Err(ReplayError::Replayed)
        );
        c.admit(owner, [2; 64], 1000, 1000).unwrap();
        // Full inside the window.
        assert_eq!(c.admit(owner, [3; 64], 1100, 1100), Err(ReplayError::Full));
        // Old entries expire once the cache needs room.
        c.admit(owner, [3; 64], 1400, 1400).unwrap();
        assert_eq!(c.len(), 1);
        assert_eq!(
            c.admit(owner, [3; 64], 1400, 1401),
            Err(ReplayError::Replayed)
        );
        // The same signature bytes under another key are another entry.
        let mut c = ReplayCache::new(300, 100);
        c.admit([1; 32], [9; 64], 1000, 1000).unwrap();
        c.admit([2; 32], [9; 64], 1000, 1000).unwrap();
    }

    /// Regression: a signature forgotten by pruning is never admitted
    /// again, also by a call that read the clock before the pruning.
    #[test]
    fn pruned_signatures_stay_refused() {
        let owner = [7u8; 32];
        // A key's quota is 32 / 8 = 4.
        let mut c = ReplayCache::new(300, 32);
        c.admit(owner, [1; 64], 1000, 1000).unwrap();
        for i in 2..=4u8 {
            c.admit(owner, [i; 64], 1000, 1000).unwrap();
        }
        // At 1301 a new call needs room: the entries of 1000 are pruned.
        c.admit(owner, [5; 64], 1301, 1301).unwrap();
        assert_eq!(c.len(), 1);
        // The pruned signature, with the time of the pruning or an older
        // reading of the clock: expired, not admitted.
        for now in [1301, 1300, 1000] {
            assert_eq!(
                c.admit(owner, [1; 64], 1000, now),
                Err(ReplayError::Expired),
                "{now}"
            );
        }
        assert_eq!(c.len(), 1);
        // Expired without pruning, too.
        let mut c = ReplayCache::new(300, 32);
        assert_eq!(
            c.admit(owner, [1; 64], 1000, 1301),
            Err(ReplayError::Expired)
        );
        c.admit(owner, [1; 64], 1001, 1301).unwrap();
        assert!(!c.is_empty());
    }

    /// Every key has the same quota, the owner's included, and all keys
    /// share the capacity.
    #[test]
    fn every_key_has_the_same_quota() {
        let owner = [9u8; 32];
        let mut c = ReplayCache::new(300, 80);
        assert_eq!(c.key_quota(), 10);
        let sig = |i: usize| {
            let mut s = [0u8; 64];
            s[..8].copy_from_slice(&(i as u64).to_be_bytes());
            s
        };
        // One key, the owner's too: at most its quota.
        for k in [[1; 32], owner] {
            for i in 0..10 {
                c.admit(k, sig(i), 1000, 1000).unwrap();
            }
            assert_eq!(c.admit(k, sig(10), 1000, 1000), Err(ReplayError::Full));
        }
        // Eight keys fill the cache; a ninth finds it full.
        for k in 2..=7u8 {
            for i in 0..10 {
                c.admit([k; 32], sig(i), 1000, 1000).unwrap();
            }
        }
        assert_eq!(c.len(), 80);
        assert_eq!(c.admit([8; 32], sig(0), 1000, 1000), Err(ReplayError::Full));
        // After the window, everyone has room again.
        c.admit([1; 32], sig(99), 1400, 1400).unwrap();
        c.admit(owner, sig(99), 1400, 1400).unwrap();
        assert_eq!(c.len(), 2);
    }

    /// Regression (audit A45): a key at its quota made every further
    /// request rescan the whole cache under the endpoint's lock, although
    /// nothing can expire within the same second. The cache is now scanned
    /// at most once per second of the clock, and what a scan forgets is
    /// still forgotten once the clock moves on.
    #[test]
    fn a_key_at_its_quota_is_refused_without_rescanning() {
        let owner = [7u8; 32];
        let mut c = ReplayCache::new(300, 80);
        let sig = |i: u64| {
            let mut s = [0u8; 64];
            s[..8].copy_from_slice(&i.to_be_bytes());
            s
        };
        for i in 0..10 {
            c.admit([1; 32], sig(i), 1000, 1000).unwrap();
        }
        // Refused many times within one second: one scan.
        for i in 10..1000 {
            assert_eq!(c.admit([1; 32], sig(i), 1000, 1000), Err(ReplayError::Full));
        }
        assert_eq!(c.prunes, 1);
        // The next second: one more scan, which forgets nothing yet.
        for i in 1000..1100 {
            assert_eq!(c.admit([1; 32], sig(i), 1000, 1001), Err(ReplayError::Full));
        }
        assert_eq!(c.prunes, 2);
        // An older clock reading counts as the last scan's: no scan.
        assert_eq!(
            c.admit([1; 32], sig(5000), 1000, 999),
            Err(ReplayError::Full)
        );
        assert_eq!(c.prunes, 2);
        // Another key is not at its quota: admitted without a scan.
        c.admit(owner, sig(1), 1001, 1001).unwrap();
        assert_eq!(c.prunes, 2);
        // Once the key's entries expire, the scan forgets them and the key
        // has room again.
        c.admit([1; 32], sig(9999), 1301, 1301).unwrap();
        assert_eq!(c.prunes, 3);
        assert_eq!(c.len(), 2);
    }
}
