// SPDX-License-Identifier: Apache-2.0

//! Bounds on the work of checking one policy.
//!
//! The guest controller runs these checks inside the CVM before ADMIT, and
//! the verifier runs them again, on a policy the owner signed, so they must
//! finish in bounded time and memory whatever the policy holds. The size
//! limits (`MAX_POLICY_YAML_BYTES`, [`super::MAX_POLICY_SIZE`] and the
//! parser's) do not bound the pattern overlap searches of endpoint
//! ambiguity and of the provider-rule checks ([`super::compose`]): their
//! work grows with the number of endpoint pairs and with the product of the
//! pattern lengths. So this crate:
//!
//! 1. refuses, before those checks, a policy with more than
//!    [`MAX_ENDPOINTS`] endpoints, an endpoint host longer than
//!    [`MAX_HOST_PATTERN_BYTES`], with more than
//!    [`MAX_HOST_PATTERN_LABELS`] labels or more than
//!    [`MAX_RECURSIVE_LABELS`] `**` labels, or an endpoint path longer than
//!    [`MAX_ENDPOINT_PATH_BYTES`] ([`check`]); real policies stay far below
//!    these (a DNS name has at most 127 labels and 253 bytes);
//! 2. gives every overlap search of one check a shared budget of
//!    [`MAX_SEARCH_STEPS`] steps ([`Budget`]); each search is a memoized
//!    search over pattern positions, so it visits each pair of positions at
//!    most once, and a policy whose checks would take more steps is
//!    refused.
//!
//! These refusals are this crate's, not upstream's, and fail closed: a
//! policy this crate cannot check within the bounds is not admitted.

use std::fmt;

use super::proto::Policy;
use crate::diag::Q;

/// Endpoints across every network policy, provider rules included.
pub const MAX_ENDPOINTS: usize = 1024;
/// Bytes of one endpoint host (a name or a pattern).
pub const MAX_HOST_PATTERN_BYTES: usize = 512;
/// Dot-separated labels of one endpoint host.
pub const MAX_HOST_PATTERN_LABELS: usize = 128;
/// `**` labels of one endpoint host.
pub const MAX_RECURSIVE_LABELS: usize = 8;
/// Bytes of one endpoint `path`.
pub const MAX_ENDPOINT_PATH_BYTES: usize = 1024;
/// Steps of every pattern overlap search of one check together: a visited
/// pair of pattern positions, a compared pair of labels or characters, or a
/// compared pair of endpoints.
pub const MAX_SEARCH_STEPS: u64 = 16 * 1024 * 1024;

/// The start of every refusal for exceeding these bounds.
const EXCEEDS: &str = "the policy exceeds the limits of vopenshell's policy checks";

/// The shared step budget of one check's overlap searches.
#[derive(Debug)]
pub(crate) struct Budget {
    left: u64,
}

/// A search ran out of steps: the policy is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Exhausted;

impl Budget {
    /// A full budget of [`MAX_SEARCH_STEPS`].
    pub(crate) fn new() -> Self {
        Self::with_steps(MAX_SEARCH_STEPS)
    }

    pub(crate) fn with_steps(steps: u64) -> Self {
        Self { left: steps }
    }

    /// The steps left.
    #[cfg(test)]
    pub(crate) fn left(&self) -> u64 {
        self.left
    }

    /// Spends `steps`, or fails (and spends everything) if fewer are left.
    pub(crate) fn spend(&mut self, steps: u64) -> Result<(), Exhausted> {
        match self.left.checked_sub(steps) {
            Some(left) => {
                self.left = left;
                Ok(())
            }
            None => {
                self.left = 0;
                Err(Exhausted)
            }
        }
    }

    /// Spends the cost of a visited table of `cells` cells (zeroed when it
    /// is allocated): one step per 64 cells, and at least one.
    pub(crate) fn spend_table(&mut self, cells: usize) -> Result<(), Exhausted> {
        self.spend(steps(cells / 64).saturating_add(1))
    }
}

/// `n` as a step count.
pub(crate) fn steps(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// The largest visited table of one search, in cells. The structural
/// bounds keep every table far below it (at most 1025 x 1025 cells, for
/// two paths).
const MAX_TABLE_CELLS: usize = 1 << 22;

/// A memoized search over the pairs `(left, right)` of positions in two
/// patterns, `left` in `0..=rows` and `right` in `0..=cols`: each pair is
/// visited at most once, and each visit costs a step.
pub(crate) struct Reach {
    visited: Vec<bool>,
    width: usize,
    pending: Vec<(usize, usize)>,
}

impl Reach {
    /// A search that starts at `(0, 0)`.
    pub(crate) fn new(rows: usize, cols: usize, budget: &mut Budget) -> Result<Self, Exhausted> {
        let width = cols.saturating_add(1);
        let cells = rows.saturating_add(1).saturating_mul(width);
        if cells > MAX_TABLE_CELLS {
            return Err(Exhausted);
        }
        budget.spend_table(cells)?;
        let mut reach = Self {
            visited: vec![false; cells],
            width,
            pending: Vec::new(),
        };
        reach.push(0, 0);
        Ok(reach)
    }

    /// Queues `(left, right)` unless it was queued before.
    pub(crate) fn push(&mut self, left: usize, right: usize) {
        let cell = left * self.width + right;
        if !self.visited[cell] {
            self.visited[cell] = true;
            self.pending.push((left, right));
        }
    }

    /// The next queued pair, for a step.
    pub(crate) fn next(
        &mut self,
        budget: &mut Budget,
    ) -> Result<Option<(usize, usize)>, Exhausted> {
        let Some(pair) = self.pending.pop() else {
            return Ok(None);
        };
        budget.spend(1)?;
        Ok(Some(pair))
    }
}

impl From<Exhausted> for String {
    fn from(_: Exhausted) -> Self {
        format!(
            "{EXCEEDS}: checking its host and path patterns for overlaps would take more than {MAX_SEARCH_STEPS} steps; use fewer endpoints or simpler patterns"
        )
    }
}

/// At most this many bytes of a pattern are quoted in a refusal.
const QUOTED_BYTES: usize = 64;

/// `value`, cut to [`QUOTED_BYTES`] at a character boundary.
fn quoted(value: &str) -> String {
    if value.len() <= QUOTED_BYTES {
        return format!("'{value}'");
    }
    let mut end = QUOTED_BYTES;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    format!("'{}...' ({} bytes)", &value[..end], value.len())
}

/// The bounds of one endpoint host; `what` names it in a refusal
/// (formatted only then).
fn host_pattern(what: &dyn fmt::Display, pattern: &str) -> Result<(), String> {
    if pattern.len() > MAX_HOST_PATTERN_BYTES {
        return Err(format!(
            "{EXCEEDS}: {what} {} is longer than {MAX_HOST_PATTERN_BYTES} bytes",
            quoted(pattern)
        ));
    }
    let labels = pattern.split('.').count();
    if labels > MAX_HOST_PATTERN_LABELS {
        return Err(format!(
            "{EXCEEDS}: {what} {} has {labels} labels, more than {MAX_HOST_PATTERN_LABELS}",
            quoted(pattern)
        ));
    }
    let recursive = pattern.split('.').filter(|label| *label == "**").count();
    if recursive > MAX_RECURSIVE_LABELS {
        return Err(format!(
            "{EXCEEDS}: {what} {} has {recursive} '**' labels, more than {MAX_RECURSIVE_LABELS}",
            quoted(pattern)
        ));
    }
    Ok(())
}

/// Refuses a policy beyond the structural bounds (see the module docs).
/// Linear in the size of the policy; run it before the overlap searches.
pub(crate) fn check(policy: &Policy) -> Result<(), String> {
    let endpoints: usize = policy
        .network_policies
        .values()
        .map(|rule| rule.endpoints.len())
        .sum();
    if endpoints > MAX_ENDPOINTS {
        return Err(format!(
            "{EXCEEDS}: it has {endpoints} endpoints, more than {MAX_ENDPOINTS}"
        ));
    }
    /// What a refusal names: `network_policies.<key>.endpoints[<i>] host`
    /// or `... path`.
    struct At<'a>(&'a str, usize, &'a str);
    impl fmt::Display for At<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(
                f,
                "network_policies.{}.endpoints[{}] {}",
                Q(self.0),
                self.1,
                self.2
            )
        }
    }
    for (key, rule) in &policy.network_policies {
        for (index, endpoint) in rule.endpoints.iter().enumerate() {
            host_pattern(&At(key, index, "host"), &endpoint.host)?;
            if endpoint.path.len() > MAX_ENDPOINT_PATH_BYTES {
                return Err(format!(
                    "{EXCEEDS}: {} {} is longer than {MAX_ENDPOINT_PATH_BYTES} bytes",
                    At(key, index, "path"),
                    quoted(&endpoint.path)
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget() {
        let mut b = Budget::with_steps(10);
        assert_eq!(b.spend(4), Ok(()));
        assert_eq!(b.spend(6), Ok(()));
        assert_eq!(b.spend(1), Err(Exhausted));
        let mut b = Budget::with_steps(10);
        assert_eq!(b.spend(11), Err(Exhausted));
        // Exhaustion spends everything.
        assert_eq!(b.spend(0), Ok(()));
        assert_eq!(b.spend(1), Err(Exhausted));
        let mut b = Budget::with_steps(2);
        assert_eq!(b.spend_table(64), Ok(()));
        assert_eq!(b.spend_table(0), Err(Exhausted));
        assert!(String::from(Exhausted).contains("more than 16777216 steps"));
    }

    #[test]
    fn quoting() {
        assert_eq!(quoted("api.example.com"), "'api.example.com'");
        let long = format!("{}é", "a".repeat(63));
        assert_eq!(quoted(&long), format!("'{}...' (65 bytes)", "a".repeat(63)));
    }

    #[test]
    fn host_patterns() {
        let at_limit = format!("{}.com", "a".repeat(MAX_HOST_PATTERN_BYTES - 4));
        host_pattern(&"host", &at_limit).unwrap();
        let e = host_pattern(&"host", &format!("a{at_limit}")).unwrap_err();
        assert!(e.contains("longer than 512 bytes"), "{e}");

        let labels = |n: usize| vec!["a"; n].join(".");
        host_pattern(&"host", &labels(MAX_HOST_PATTERN_LABELS)).unwrap();
        let e = host_pattern(&"host", &labels(MAX_HOST_PATTERN_LABELS + 1)).unwrap_err();
        assert!(e.contains("has 129 labels, more than 128"), "{e}");

        let recursive = |n: usize| format!("{}example.com", "**.".repeat(n));
        host_pattern(&"host", &recursive(MAX_RECURSIVE_LABELS)).unwrap();
        let e = host_pattern(&"host", &recursive(MAX_RECURSIVE_LABELS + 1)).unwrap_err();
        assert!(e.contains("has 9 '**' labels, more than 8"), "{e}");
    }
}
