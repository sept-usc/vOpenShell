// SPDX-License-Identifier: Apache-2.0

//! Activity slots (design D.9): what an authorized call or session holds
//! from its authorization (public mode: its routing) until its response
//! or relay ends.
//!
//! Connection slots are taken at accept, before anyone is authenticated;
//! activity slots bound what authorized (or, in public mode, anonymous)
//! clients can keep busy in the boot's one sandbox, so that:
//! - at least `connections - total` connections stay free for TLS, request
//!   heads, `/v1/evidence` and `/v1/status`;
//! - the sandbox has at most `total` calls and sessions at once (streams
//!   count for their whole lifetime), because upstream relays every one of
//!   them over the sandbox's single supervisor connection, which carries a
//!   bounded number of relays at once and which the agent's egress and
//!   credential renewal share;
//! - no one caller takes them all: each caller key at most `per_key`, and
//!   unsigned public requests at most `public_per_ip` per client IP. Every
//!   caller is treated alike: the owner key, when the deployment lists it,
//!   is one caller key among the others, and public mode reads no
//!   signature at all;
//! - WebSocket sessions are bounded in all (`sessions`) and per route (the
//!   route's admitted `max_sessions`);
//! - at most `relay_opens` requests wait for the gateway's answer at once.
//!
//! A request that finds a cap full is refused at once (503), never queued.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

/// The caps; [`ActivityCaps::default`] is design D.9.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActivityCaps {
    /// Calls and sessions at once, all callers.
    pub total: usize,
    /// Calls and sessions at once of one caller key.
    pub per_key: usize,
    /// Unsigned public requests at once from one client IP.
    pub public_per_ip: usize,
    /// WebSocket sessions open at once.
    pub sessions: usize,
    /// Requests sent to the gateway and waiting for its answer, at once.
    pub relay_opens: usize,
}

impl Default for ActivityCaps {
    fn default() -> Self {
        Self {
            total: 24,
            per_key: 16,
            public_per_ip: 8,
            sessions: 12,
            relay_opens: 24,
        }
    }
}

/// Who a request counts for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Caller {
    /// Signed with a caller key the deployment lists (restricted mode), the
    /// owner key included when listed.
    Key([u8; 32]),
    /// An unsigned public request from this client IP.
    Public(IpAddr),
}

/// What a request asks for.
#[derive(Debug, Clone, Copy)]
pub struct ActivityRequest<'a> {
    /// Who.
    pub caller: Caller,
    /// The route's key: `<sandbox>--<route name>` (route name `""` for
    /// the default route), so that a route's sessions count per sandbox.
    pub route: &'a str,
    /// For a WebSocket session, the route's `max_sessions`.
    pub session: Option<u32>,
}

/// The cap a refused request found full.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivityFull {
    /// All activity slots.
    Endpoint,
    /// The caller's own share (its key, or its IP in public mode).
    Caller,
    /// All sessions.
    Sessions,
    /// The route's `max_sessions`.
    RouteSessions,
}

impl ActivityFull {
    /// The refusal text (503).
    pub fn reason(self) -> &'static str {
        match self {
            Self::Endpoint => "too many calls in progress; retry later",
            Self::Caller => "too many calls in progress for this caller; retry later",
            Self::Sessions => "too many WebSocket sessions are open; retry later",
            Self::RouteSessions => "this route's WebSocket sessions are all in use; retry later",
        }
    }
}

#[derive(Debug, Default)]
struct Counts {
    total: usize,
    per_key: HashMap<[u8; 32], usize>,
    per_ip: HashMap<IpAddr, usize>,
    sessions: usize,
    route_sessions: HashMap<String, usize>,
    relay_opens: usize,
}

fn dec<K: std::hash::Hash + Eq>(map: &mut HashMap<K, usize>, key: &K) {
    if let Some(n) = map.get_mut(key) {
        *n -= 1;
        if *n == 0 {
            map.remove(key);
        }
    }
}

/// The endpoint's activity counters.
#[derive(Debug, Clone)]
pub struct Activity {
    counts: Arc<Mutex<Counts>>,
    caps: ActivityCaps,
}

impl Activity {
    /// Counters with `caps`.
    pub fn new(caps: ActivityCaps) -> Self {
        Self {
            counts: Arc::default(),
            caps,
        }
    }

    /// The caps.
    pub fn caps(&self) -> ActivityCaps {
        self.caps
    }

    /// Takes every slot `r` needs, or none: the first full cap refuses.
    pub fn try_acquire(&self, r: &ActivityRequest<'_>) -> Result<ActivitySlot, ActivityFull> {
        let caps = self.caps;
        let mut c = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        if c.total >= caps.total {
            return Err(ActivityFull::Endpoint);
        }
        match r.caller {
            Caller::Key(k) => {
                if c.per_key.get(&k).copied().unwrap_or(0) >= caps.per_key {
                    return Err(ActivityFull::Caller);
                }
            }
            Caller::Public(ip) => {
                if c.per_ip.get(&ip).copied().unwrap_or(0) >= caps.public_per_ip {
                    return Err(ActivityFull::Caller);
                }
            }
        }
        if let Some(max) = r.session {
            if c.sessions >= caps.sessions {
                return Err(ActivityFull::Sessions);
            }
            if c.route_sessions.get(r.route).copied().unwrap_or(0) >= max as usize {
                return Err(ActivityFull::RouteSessions);
            }
        }
        // Everything fits: count it.
        c.total += 1;
        match r.caller {
            Caller::Key(k) => *c.per_key.entry(k).or_insert(0) += 1,
            Caller::Public(ip) => *c.per_ip.entry(ip).or_insert(0) += 1,
        }
        if r.session.is_some() {
            c.sessions += 1;
            *c.route_sessions.entry(r.route.to_string()).or_insert(0) += 1;
        }
        Ok(ActivitySlot {
            counts: self.counts.clone(),
            caller: r.caller,
            session_route: r.session.map(|_| r.route.to_string()),
        })
    }

    /// Counts a request waiting for the gateway's answer, or `None` if
    /// `relay_opens` already wait.
    pub fn try_relay_open(&self) -> Option<RelayOpen> {
        let mut c = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        if c.relay_opens >= self.caps.relay_opens {
            return None;
        }
        c.relay_opens += 1;
        Some(RelayOpen {
            counts: self.counts.clone(),
        })
    }

    /// Calls and sessions in progress: (all, sessions) (tests).
    pub fn in_use(&self) -> (usize, usize) {
        let c = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        (c.total, c.sessions)
    }
}

/// The slots of one call or session; released when dropped.
#[derive(Debug)]
pub struct ActivitySlot {
    counts: Arc<Mutex<Counts>>,
    caller: Caller,
    session_route: Option<String>,
}

impl Drop for ActivitySlot {
    fn drop(&mut self) {
        let mut c = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        c.total -= 1;
        match self.caller {
            Caller::Key(k) => dec(&mut c.per_key, &k),
            Caller::Public(ip) => dec(&mut c.per_ip, &ip),
        }
        if let Some(route) = &self.session_route {
            c.sessions -= 1;
            dec(&mut c.route_sessions, route);
        }
    }
}

/// One request waiting for the gateway's answer; released when dropped.
#[derive(Debug)]
pub struct RelayOpen {
    counts: Arc<Mutex<Counts>>,
}

impl Drop for RelayOpen {
    fn drop(&mut self) {
        let mut c = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        c.relay_opens -= 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(caller: Caller) -> ActivityRequest<'static> {
        ActivityRequest {
            caller,
            route: "",
            session: None,
        }
    }

    fn session<'a>(caller: Caller, route: &'a str, max: u32) -> ActivityRequest<'a> {
        ActivityRequest {
            caller,
            route,
            session: Some(max),
        }
    }

    #[test]
    fn design_caps() {
        let c = ActivityCaps::default();
        assert_eq!((c.total, c.per_key), (24, 16));
        assert_eq!(c.public_per_ip, 8);
        assert_eq!(c.sessions, 12);
        assert_eq!(c.relay_opens, 24);
        // At least 64 of the 256 connections stay free of activity.
        assert!(super::super::MAX_CONNECTIONS - c.total >= 64);
    }

    /// Every caller is treated alike: each key and each public client IP
    /// has its quota, and all share the total; no key (the owner's
    /// included) has a reserve.
    #[test]
    fn caller_quotas_and_the_total() {
        let a = Activity::new(ActivityCaps {
            total: 5,
            per_key: 2,
            public_per_ip: 1,
            ..ActivityCaps::default()
        });
        let k1 = Caller::Key([1; 32]);
        let k2 = Caller::Key([2; 32]);
        let s1 = a.try_acquire(&call(k1)).unwrap();
        let _s2 = a.try_acquire(&call(k1)).unwrap();
        // One key: at most its quota.
        assert_eq!(a.try_acquire(&call(k1)).unwrap_err(), ActivityFull::Caller);
        let _s3 = a.try_acquire(&call(k2)).unwrap();
        let _s4 = a.try_acquire(&call(k2)).unwrap();
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let _p = a.try_acquire(&call(Caller::Public(ip))).unwrap();
        // The total holds for every caller alike.
        assert_eq!(
            a.try_acquire(&call(Caller::Key([3; 32]))).unwrap_err(),
            ActivityFull::Endpoint
        );
        assert_eq!(a.in_use(), (5, 0));
        // A released slot is free again for anyone.
        drop(s1);
        let _k3 = a.try_acquire(&call(Caller::Key([3; 32]))).unwrap();
    }

    #[test]
    fn public_requests_per_ip() {
        let a = Activity::new(ActivityCaps {
            total: 3,
            public_per_ip: 2,
            ..ActivityCaps::default()
        });
        let ip1 = Caller::Public("192.0.2.1".parse().unwrap());
        let ip2 = Caller::Public("192.0.2.2".parse().unwrap());
        let ip3 = Caller::Public("192.0.2.3".parse().unwrap());
        let _a = a.try_acquire(&call(ip1)).unwrap();
        let _b = a.try_acquire(&call(ip1)).unwrap();
        assert_eq!(a.try_acquire(&call(ip1)).unwrap_err(), ActivityFull::Caller);
        let _c = a.try_acquire(&call(ip2)).unwrap();
        assert_eq!(
            a.try_acquire(&call(ip3)).unwrap_err(),
            ActivityFull::Endpoint
        );
    }

    #[test]
    fn session_caps() {
        let k = Caller::Key([1; 32]);
        let a = Activity::new(ActivityCaps {
            sessions: 2,
            ..ActivityCaps::default()
        });
        // max_sessions 0 never admits a session.
        assert_eq!(
            a.try_acquire(&session(k, "none", 0)).unwrap_err(),
            ActivityFull::RouteSessions
        );
        let t1 = a.try_acquire(&session(k, "term", 1)).unwrap();
        // The route's max_sessions.
        assert_eq!(
            a.try_acquire(&session(k, "term", 1)).unwrap_err(),
            ActivityFull::RouteSessions
        );
        let _w = a.try_acquire(&session(k, "ws", 4)).unwrap();
        // All sessions, whoever asks.
        assert_eq!(
            a.try_acquire(&session(Caller::Key([2; 32]), "ws", 4))
                .unwrap_err(),
            ActivityFull::Sessions
        );
        // Calls are not sessions.
        a.try_acquire(&call(k)).unwrap();
        assert_eq!(a.in_use(), (2, 2));
        drop(t1);
        a.try_acquire(&session(k, "term", 1)).unwrap();
    }

    #[test]
    fn relay_opens() {
        let a = Activity::new(ActivityCaps {
            relay_opens: 2,
            ..ActivityCaps::default()
        });
        let r1 = a.try_relay_open().unwrap();
        let _r2 = a.try_relay_open().unwrap();
        assert!(a.try_relay_open().is_none());
        drop(r1);
        assert!(a.try_relay_open().is_some());
    }
}
