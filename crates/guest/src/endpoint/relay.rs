// SPDX-License-Identifier: Apache-2.0

//! WebSocket sessions (design D.10).
//!
//! The endpoint answers the client's upgrade with 101 only after the
//! gateway answered 101. The relay task then waits for both upgrades
//! (hyper hands over the client connection once the 101 is written) and
//! takes over the session's slots: the client's connection slot, the
//! activity and session slots, and the budget for its two buffers. It
//! copies bytes both ways without parsing WebSocket frames; bytes from the
//! agent are coalesced like a streamed response (design D.7).
//!
//! A session ends when either side closes, after `session` from the
//! upgrade, after `idle` without a byte delivered either way, on a FAULT,
//! or when a write to the client stalls (`super::limits::StallIo`). Unless
//! the agent's side ended it, the gateway connection is reset, so the
//! gateway and the supervisor drop the session at once instead of waiting
//! for the agent (upstream relays with `copy_bidirectional`, which ends
//! only when both directions have ended). The reset flag is set before the
//! relay waits for the upgrades, so an upgrade that fails or times out,
//! which drops the gateway's upgraded connection while it is awaited, resets
//! it too; it is cleared only when the agent's side ended the session.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::activity::ActivitySlot;
use super::limits::{BudgetPermit, ConnSlot};
use super::proxy::GatewayGuard;
use super::stream::Coalesce;

/// How long the relay waits for both upgrades to complete.
pub const UPGRADE_WAIT: Duration = Duration::from_secs(15);
/// Buffer of the client-to-agent direction.
pub const UP_BUFFER_BYTES: usize = 16 * 1024;

/// The limits of one session.
#[derive(Debug, Clone, Copy)]
pub struct SessionLimits {
    /// Longest session, from the upgrade.
    pub session: Duration,
    /// Longest time without a byte delivered either way.
    pub idle: Duration,
    /// Coalescing of the agent's bytes.
    pub coalesce: Coalesce,
}

/// What a relay holds for its lifetime.
#[derive(Debug)]
pub struct SessionHold {
    /// The client connection's slots.
    pub conn: Arc<ConnSlot>,
    /// The activity and session slots.
    pub slot: ActivitySlot,
    /// The budget of the relay's buffers.
    pub buffers: BudgetPermit,
}

/// One session to relay.
#[derive(Debug)]
pub struct Session {
    /// The client's upgrade.
    pub client: OnUpgrade,
    /// The gateway's upgrade.
    pub gateway: OnUpgrade,
    /// The gateway connection.
    pub guard: GatewayGuard,
    /// Slots and budget.
    pub hold: SessionHold,
    /// Limits.
    pub limits: SessionLimits,
    /// The endpoint's FAULT token.
    pub cancel: CancellationToken,
}

/// Why a session ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    /// The client closed its side.
    Client,
    /// The agent closed its side.
    Agent,
    /// A read or write failed.
    Error,
    /// No byte delivered for `idle`.
    Idle,
    /// The session reached its time limit.
    Limit,
    /// The ledger faulted.
    Fault,
    /// An upgrade did not complete.
    Upgrade,
}

/// Runs one session to its end.
pub async fn run(s: Session) -> Ended {
    let Session {
        client,
        gateway,
        mut guard,
        hold,
        limits,
        cancel,
    } = s;
    // Reset unless the agent ends the session: also when an upgrade fails
    // and the gateway's side is dropped while the upgrades are awaited.
    let reset = guard.reset_flag();
    reset.set();
    let both = tokio::time::timeout(UPGRADE_WAIT, async { tokio::try_join!(client, gateway) });
    let (client, gateway) = match both.await {
        Ok(Ok(both)) => both,
        _ => {
            tracing::debug!("a WebSocket upgrade did not complete");
            return Ended::Upgrade;
        }
    };
    let (mut cr, mut cw) = tokio::io::split(TokioIo::new(client));
    let (mut gr, mut gw) = tokio::io::split(TokioIo::new(gateway));
    let epoch = Instant::now();
    let last = AtomicU64::new(0);
    let ended = {
        let up = copy_up(&mut cr, &mut gw, &last, epoch);
        let down = copy_down(&mut gr, &mut cw, limits.coalesce, &last, epoch);
        let idle = idle_watch(&last, epoch, limits.idle);
        tokio::select! {
            r = up => r.unwrap_or(Ended::Error),
            r = down => r.unwrap_or(Ended::Error),
            () = idle => Ended::Idle,
            () = tokio::time::sleep(limits.session) => Ended::Limit,
            () = cancel.cancelled() => Ended::Fault,
        }
    };
    tracing::debug!(?ended, "WebSocket session ended");
    if ended == Ended::Agent {
        guard.complete();
        reset.clear();
    }
    // The gateway side goes first (reset unless the agent ended), then
    // the client's, then the slots.
    drop((gr, gw));
    drop(guard);
    if ended != Ended::Client {
        let _ = tokio::time::timeout(Duration::from_secs(1), cw.shutdown()).await;
    }
    drop((cr, cw));
    drop(hold);
    ended
}

fn touch(last: &AtomicU64, epoch: Instant) {
    let ms = u64::try_from(epoch.elapsed().as_millis()).unwrap_or(u64::MAX);
    last.store(ms, Ordering::SeqCst);
}

async fn idle_watch(last: &AtomicU64, epoch: Instant, idle: Duration) {
    loop {
        let deadline = epoch + Duration::from_millis(last.load(Ordering::SeqCst)) + idle;
        if Instant::now() >= deadline {
            return;
        }
        tokio::time::sleep_until(deadline).await;
    }
}

/// Client to agent: bytes go on as they arrive (keystrokes are not
/// delayed; their timing is visible to the agent anyway).
async fn copy_up<R, W>(
    from: &mut R,
    to: &mut W,
    last: &AtomicU64,
    epoch: Instant,
) -> io::Result<Ended>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; UP_BUFFER_BYTES];
    loop {
        let n = from.read(&mut buf).await?;
        if n == 0 {
            return Ok(Ended::Client);
        }
        to.write_all(&buf[..n]).await?;
        to.flush().await?;
        touch(last, epoch);
    }
}

/// Agent to client, coalesced: written when the buffer is full,
/// `coalesce.delay` after its first byte, or when the agent closes.
async fn copy_down<R, W>(
    from: &mut R,
    to: &mut W,
    coalesce: Coalesce,
    last: &AtomicU64,
    epoch: Instant,
) -> io::Result<Ended>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; coalesce.bytes.max(1)];
    loop {
        let mut len = from.read(&mut buf).await?;
        if len == 0 {
            let _ = to.shutdown().await;
            return Ok(Ended::Agent);
        }
        let flush_at = Instant::now() + coalesce.delay;
        let mut eof = false;
        while len < buf.len() {
            tokio::select! {
                r = from.read(&mut buf[len..]) => {
                    let n = r?;
                    if n == 0 {
                        eof = true;
                        break;
                    }
                    len += n;
                }
                () = tokio::time::sleep_until(flush_at) => break,
            }
        }
        to.write_all(&buf[..len]).await?;
        to.flush().await?;
        touch(last, epoch);
        if eof {
            let _ = to.shutdown().await;
            return Ok(Ended::Agent);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn coalesces_agent_bytes_and_tracks_activity() {
        let (mut agent, mut from) = tokio::io::duplex(1 << 16);
        let (mut to, mut client) = tokio::io::duplex(1 << 16);
        let epoch = Instant::now();
        let last = Arc::new(AtomicU64::new(0));
        let l2 = last.clone();
        let co = Coalesce {
            bytes: 1024,
            delay: Duration::from_millis(100),
        };
        let task = tokio::spawn(async move { copy_down(&mut from, &mut to, co, &l2, epoch).await });
        // Three small writes within the delay arrive as one.
        for _ in 0..3 {
            agent.write_all(b"ab").await.unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let started = std::time::Instant::now();
        let mut got = [0u8; 16];
        let n = client.read(&mut got).await.unwrap();
        assert_eq!(&got[..n], b"ababab");
        assert!(started.elapsed() >= Duration::from_millis(40));
        assert!(last.load(Ordering::SeqCst) > 0);
        // A full buffer goes out at once.
        agent.write_all(&[7u8; 1024]).await.unwrap();
        let mut big = vec![0u8; 1024];
        let started = std::time::Instant::now();
        client.read_exact(&mut big).await.unwrap();
        assert!(started.elapsed() < Duration::from_millis(90));
        // The agent's EOF ends the direction.
        drop(agent);
        assert_eq!(task.await.unwrap().unwrap(), Ended::Agent);
        assert_eq!(client.read(&mut got).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn idle_watch_follows_activity() {
        let epoch = Instant::now();
        let last = AtomicU64::new(0);
        let started = std::time::Instant::now();
        let idle = idle_watch(&last, epoch, Duration::from_millis(100));
        let poke = async {
            for _ in 0..3 {
                tokio::time::sleep(Duration::from_millis(60)).await;
                touch(&last, epoch);
            }
            std::future::pending::<()>().await;
        };
        tokio::select! {
            () = idle => {}
            () = poke => unreachable!(),
        }
        assert!(started.elapsed() >= Duration::from_millis(270));
    }
}
