// SPDX-License-Identifier: Apache-2.0

//! The endpoint's view of the ledger through attestd (design D.9).
//!
//! attestd serves at most 32 connections and reserves some of them for
//! root (the controller and the fault unit), so the endpoint must never
//! flood it:
//! - every attestd call goes through one gate of
//!   [`super::ATTESTD_CONCURRENCY`] slots; a call that does not get one
//!   within [`super::ATTESTD_WAIT`] fails (the request gets 503);
//! - `status` is single-flight: a request joins the result of a call that
//!   started after the request arrived, so concurrent requests share one
//!   round trip without reading a status older than themselves;
//! - the ledger facts (a full replay) are cached as an
//!   `Arc<LedgerFacts>` and refreshed by one task at a time when the
//!   ledger grew; requests copy the few values they need and drop the
//!   `Arc` before they forward anything, so long calls hold no replayed
//!   ledger;
//! - one FAULT watcher polls `status` (a period of
//!   [`super::FAULT_POLL_PERIOD`], each poll awaited, at most
//!   [`super::FAULT_POLL_TIMEOUT`], never overlapping). A failed poll
//!   means "unknown" and changes nothing (attestd dying is itself a FAULT
//!   of the appliance). Once the ledger is faulted, the endpoint's fault
//!   token is cancelled: every stream, relay, upload and request waiting
//!   for its answer ends.

use std::future::Future;
use std::sync::{Arc, Weak};
use std::time::Duration;

use anyhow::anyhow;
use tokio::time::Instant;
use vopenshell_protocol::{Phase, StatusResponse};

use super::EndpointState;
use crate::facts::LedgerFacts;

/// The last `status` call: when it started and what it returned.
#[derive(Debug)]
pub(super) struct StatusRecord {
    started: Instant,
    result: Result<StatusResponse, String>,
}

impl EndpointState {
    /// Runs one attestd call through the gate: at most
    /// `ATTESTD_CONCURRENCY` at once, waiting at most `ATTESTD_WAIT` for a
    /// slot.
    pub async fn attestd_call<T>(
        &self,
        call: impl Future<Output = anyhow::Result<T>>,
    ) -> anyhow::Result<T> {
        let _slot =
            match tokio::time::timeout(super::ATTESTD_WAIT, self.attestd_gate.acquire()).await {
                Ok(Ok(slot)) => slot,
                Ok(Err(_)) => return Err(anyhow!("attestd gate closed")),
                Err(_) => return Err(anyhow!("attestd is busy")),
            };
        call.await
    }

    /// attestd's status, single-flight: the result of a call that started
    /// after this one was asked for (this call's own, or a concurrent
    /// caller's). A faulted ledger cancels the fault token.
    pub async fn status(&self) -> anyhow::Result<StatusResponse> {
        let asked = Instant::now();
        let mut last = self.status_flight.lock().await;
        if let Some(rec) = last.as_ref()
            && rec.started >= asked
        {
            return rec.result.clone().map_err(anyhow::Error::msg);
        }
        let started = Instant::now();
        let result = self
            .attestd_call(self.attestd.status())
            .await
            .map_err(|e| format!("{e:#}"));
        if let Ok(s) = &result
            && s.phase == Phase::Faulted
        {
            self.fault.cancel();
        }
        *last = Some(StatusRecord {
            started,
            result: result.clone(),
        });
        result.map_err(anyhow::Error::msg)
    }

    /// The cached ledger facts.
    pub fn cached_facts(&self) -> Arc<LedgerFacts> {
        self.facts.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Ledger facts at least as recent as the current ledger length. When
    /// the ledger grew, one caller at a time reads and replays it; the
    /// others wait for that and use its result.
    pub async fn fresh_facts(&self) -> anyhow::Result<Arc<LedgerFacts>> {
        let status = self.status().await?;
        let fresh = |f: &Arc<LedgerFacts>| f.len >= status.ledger_len;
        let cached = self.cached_facts();
        if fresh(&cached) {
            return Ok(cached);
        }
        let _refresh = self.facts_refresh.lock().await;
        let cached = self.cached_facts();
        if fresh(&cached) {
            return Ok(cached);
        }
        let facts = self
            .attestd_call(self.attestd.ledger_facts(self.identity.spki_sha256))
            .await?;
        Ok(self.update_facts(facts))
    }

    /// Replaces the cache with `facts` unless it holds newer ones, and
    /// returns what the cache holds then. A faulted ledger cancels the
    /// fault token.
    pub fn update_facts(&self, facts: LedgerFacts) -> Arc<LedgerFacts> {
        if facts.tracker.is_faulted() {
            self.fault.cancel();
        }
        let mut cached = self.facts.write().unwrap_or_else(|e| e.into_inner());
        if facts.len >= cached.len {
            *cached = Arc::new(facts);
        }
        cached.clone()
    }

    /// True once the endpoint saw the ledger faulted.
    pub fn faulted(&self) -> bool {
        self.fault.is_cancelled()
    }
}

/// Polls attestd's status every `period` (each poll at most `timeout`, the
/// next one only after it) until the ledger is faulted or the endpoint is
/// gone. A failed poll keeps the last known state.
pub(super) async fn fault_watcher(state: Weak<EndpointState>, period: Duration, timeout: Duration) {
    let mut tick = tokio::time::interval(period);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let Some(state) = state.upgrade() else {
            return;
        };
        if state.faulted() {
            return;
        }
        match tokio::time::timeout(timeout, state.status()).await {
            Ok(Ok(s)) if s.phase == Phase::Faulted => {
                tracing::warn!("the ledger is faulted; ending every call and session");
                state.fault.cancel();
                return;
            }
            Ok(Ok(_)) => {}
            Ok(Err(e)) => tracing::debug!(error = %e, "FAULT watch: status unknown"),
            Err(_) => tracing::debug!("FAULT watch: status timed out"),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::testing::{ENDPOINT_TOKEN, MockAttestd, TempDir, owner_key, sample_request};
    use std::sync::Arc;
    use std::time::Duration;
    use vopenshell_protocol::{AccessMode, EventBody, FaultBody, Writer};

    async fn fixture(fault_poll: Duration) -> (TempDir, MockAttestd, Arc<super::EndpointState>) {
        let tmp = TempDir::new("ep-ledger");
        let mock = MockAttestd::start(tmp.path(), &owner_key(), AccessMode::Restricted);
        std::fs::write(tmp.path().join("endpoint.token"), ENDPOINT_TOKEN).unwrap();
        let mut config =
            crate::endpoint::tests::config(&tmp, &mock, "127.0.0.1:9".parse().unwrap());
        config.limits.fault_poll = fault_poll;
        let (state, _listener) = crate::endpoint::start(config).await.unwrap();
        (tmp, mock, state)
    }

    #[tokio::test]
    async fn status_is_shared_and_facts_follow_the_ledger() {
        let (_tmp, mock, state) = fixture(Duration::from_secs(3600)).await;
        let before = mock.state.lock().unwrap().status_calls;
        let tasks: Vec<_> = (0..16)
            .map(|_| {
                let state = state.clone();
                tokio::spawn(async move { state.status().await })
            })
            .collect();
        for t in tasks {
            t.await.unwrap().unwrap();
        }
        let after = mock.state.lock().unwrap().status_calls;
        // Concurrent callers share round trips: the first caller's, and
        // one that started after all the others asked.
        assert!(after - before <= 2, "{} status calls", after - before);
        let f1 = state.fresh_facts().await.unwrap();
        assert_eq!(f1.len, 3);
        // Unchanged ledger: the same Arc.
        let f2 = state.fresh_facts().await.unwrap();
        assert!(Arc::ptr_eq(&f1, &f2));
        mock.gateway_ready();
        mock.deploy(&sample_request(AccessMode::Restricted));
        let f3 = state.fresh_facts().await.unwrap();
        assert!(f3.len > f1.len);
        assert!(f3.tracker.is_serving("demo"));
        // Older facts never replace newer ones.
        let mut stale = (*f1).clone();
        stale.len = 1;
        assert!(Arc::ptr_eq(
            &state.update_facts(stale),
            &state.cached_facts()
        ));
        assert_eq!(state.cached_facts().len, f3.len);
    }

    #[tokio::test]
    async fn the_watcher_sees_a_fault() {
        let (_tmp, mock, state) = fixture(Duration::from_millis(50)).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!state.faulted());
        mock.push_body(&EventBody::Fault(FaultBody {
            writer: Writer::Endpoint,
            reason: "test".into(),
        }));
        tokio::time::timeout(Duration::from_secs(5), state.fault.cancelled())
            .await
            .unwrap();
        assert!(state.faulted());
    }

    #[tokio::test]
    async fn the_gate_bounds_waiting() {
        let (_tmp, _mock, state) = fixture(Duration::from_secs(3600)).await;
        // Hold every slot: the next call fails after the gate's wait.
        let held: Vec<_> = (0..super::super::ATTESTD_CONCURRENCY)
            .map(|_| state.attestd_gate.try_acquire().unwrap())
            .collect();
        let started = std::time::Instant::now();
        let e = state
            .attestd_call(async { anyhow::Ok(()) })
            .await
            .unwrap_err();
        assert!(e.to_string().contains("busy"), "{e}");
        assert!(started.elapsed() >= super::super::ATTESTD_WAIT);
        drop(held);
        state.attestd_call(async { anyhow::Ok(()) }).await.unwrap();
    }
}
