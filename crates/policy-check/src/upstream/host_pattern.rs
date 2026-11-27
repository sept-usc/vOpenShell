// SPDX-License-Identifier: Apache-2.0

//! Upstream's DNS-label-aware host patterns, ported from `openshell-core`
//! `src/host_pattern.rs` at the pinned commit. Upstream validates the host
//! of an explicit-TCP endpoint with them (`HostSelector::new`,
//! `openshell-policy` `src/lib.rs:1716`), and the gateway's checks of a
//! policy with provider rules composed in compare hosts with
//! [`HostPattern::overlaps`] and [`HostPattern::matches`] (see
//! [`super::compose`]).
//!
//! The searches take a [`Budget`]: each is a memoized search over pairs of
//! label positions, as upstream's, that charges every visited pair and every
//! label comparison, and stops when the budget is spent (see
//! [`super::bounds`]).

use super::bounds::{Budget, Exhausted, Reach, steps};
use super::glob;

/// A validated, compiled host pattern (`host_pattern.rs:15-19`).
#[derive(Debug, Clone)]
pub(crate) struct HostPattern {
    labels: Vec<HostLabelPattern>,
}

#[derive(Debug, Clone)]
enum HostLabelPattern {
    Recursive,
    Label {
        source: String,
        pattern: glob::Pattern,
        literal: bool,
    },
}

impl HostPattern {
    /// `HostPattern::new` (`host_pattern.rs:91-128`).
    pub(crate) fn new(pattern: &str) -> Result<Self, String> {
        if pattern.is_empty() {
            return Err("host pattern must not be empty".to_string());
        }
        if pattern.chars().any(char::is_whitespace) {
            return Err("host pattern must not contain whitespace".to_string());
        }
        if pattern.chars().any(|ch| matches!(ch, '{' | '}')) {
            return Err(
                "host pattern must not contain brace alternates; list each host pattern separately"
                    .to_string(),
            );
        }
        let source = pattern.to_ascii_lowercase();
        if source.split('.').any(str::is_empty) {
            return Err("host pattern must not contain empty DNS labels".to_string());
        }
        let labels = source
            .split('.')
            .map(|label| {
                if label == "**" {
                    return Ok(HostLabelPattern::Recursive);
                }
                let pattern = glob::Pattern::new(label)
                    .map_err(|error| format!("invalid host pattern: {error}"))?;
                Ok(HostLabelPattern::Label {
                    source: label.to_string(),
                    pattern,
                    literal: !label.chars().any(|ch| matches!(ch, '*' | '?' | '[')),
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        Ok(Self { labels })
    }

    /// `HostPattern::matches` (`host_pattern.rs:131-168`).
    pub(crate) fn matches(&self, host: &str, budget: &mut Budget) -> Result<bool, Exhausted> {
        budget.spend(steps(host.len()))?;
        let host = host.to_ascii_lowercase();
        let host = host.split('.').collect::<Vec<_>>();
        if host.iter().any(|label| label.is_empty()) {
            return Ok(false);
        }
        let mut reach = Reach::new(self.labels.len(), host.len(), budget)?;
        while let Some((pattern_idx, host_idx)) = reach.next(budget)? {
            if pattern_idx == self.labels.len() && host_idx == host.len() {
                return Ok(true);
            }
            match self.labels.get(pattern_idx) {
                Some(HostLabelPattern::Recursive) if host_idx < host.len() => {
                    reach.push(pattern_idx + 1, host_idx + 1);
                    reach.push(pattern_idx, host_idx + 1);
                }
                Some(HostLabelPattern::Label {
                    pattern, source, ..
                }) if host_idx < host.len() => {
                    budget.spend(glob_cost(source, host[host_idx]))?;
                    if pattern.matches(host[host_idx]) {
                        reach.push(pattern_idx + 1, host_idx + 1);
                    }
                }
                Some(_) | None => {}
            }
        }
        Ok(false)
    }

    /// `HostPattern::overlaps` (`host_pattern.rs:181-222`).
    pub(crate) fn overlaps(&self, other: &Self, budget: &mut Budget) -> Result<bool, Exhausted> {
        let mut reach = Reach::new(self.labels.len(), other.labels.len(), budget)?;
        while let Some((left_idx, right_idx)) = reach.next(budget)? {
            if left_idx == self.labels.len() && right_idx == other.labels.len() {
                return Ok(true);
            }
            let (Some(left), Some(right)) =
                (self.labels.get(left_idx), other.labels.get(right_idx))
            else {
                continue;
            };
            match (left, right) {
                (HostLabelPattern::Recursive, HostLabelPattern::Recursive) => {
                    reach.push(left_idx + 1, right_idx + 1);
                    reach.push(left_idx, right_idx + 1);
                    reach.push(left_idx + 1, right_idx);
                }
                (HostLabelPattern::Recursive, HostLabelPattern::Label { .. }) => {
                    reach.push(left_idx + 1, right_idx + 1);
                    reach.push(left_idx, right_idx + 1);
                }
                (HostLabelPattern::Label { .. }, HostLabelPattern::Recursive) => {
                    reach.push(left_idx + 1, right_idx + 1);
                    reach.push(left_idx + 1, right_idx);
                }
                (left, right) => {
                    if label_patterns_may_overlap(left, right, budget)? {
                        reach.push(left_idx + 1, right_idx + 1);
                    }
                }
            }
        }
        Ok(false)
    }
}

/// The steps of matching the label glob `pattern` against `label`: glob
/// 0.3.3's matcher takes at most about one step per pair of their
/// characters.
fn glob_cost(pattern: &str, label: &str) -> u64 {
    steps(pattern.len().saturating_add(1)).saturating_mul(steps(label.len().saturating_add(1)))
}

/// `label_patterns_may_overlap` (`host_pattern.rs:258-281`).
fn label_patterns_may_overlap(
    left: &HostLabelPattern,
    right: &HostLabelPattern,
    budget: &mut Budget,
) -> Result<bool, Exhausted> {
    let (
        HostLabelPattern::Label {
            source: left_source,
            pattern: left_pattern,
            literal: left_literal,
        },
        HostLabelPattern::Label {
            source: right_source,
            pattern: right_pattern,
            literal: right_literal,
        },
    ) = (left, right)
    else {
        return Ok(true);
    };
    Ok(match (*left_literal, *right_literal) {
        (true, true) => {
            budget.spend(steps(left_source.len().min(right_source.len())).saturating_add(1))?;
            left_source == right_source
        }
        (true, false) => {
            budget.spend(glob_cost(right_source, left_source))?;
            right_pattern.matches(left_source)
        }
        (false, true) => {
            budget.spend(glob_cost(left_source, right_source))?;
            left_pattern.matches(right_source)
        }
        (false, false) => true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn matches(pattern: &str, host: &str) -> Result<bool, String> {
        Ok(HostPattern::new(pattern)?
            .matches(host, &mut Budget::new())
            .unwrap())
    }

    fn overlap(left: &str, right: &str) -> bool {
        HostPattern::new(left)
            .unwrap()
            .overlaps(&HostPattern::new(right).unwrap(), &mut Budget::new())
            .unwrap()
    }

    /// Upstream's own tests (`host_pattern.rs:287-352`).
    #[test]
    fn upstream_cases() {
        assert!(matches("*.Example.COM", "API.example.com").unwrap());
        assert!(!matches("*.example.com", "example.com").unwrap());
        assert!(!matches("*.example.com", "deep.api.example.com").unwrap());
        assert!(matches("**.example.com", "deep.api.example.com").unwrap());
        assert!(matches("*-api.example.com", "tenant-api.example.com").unwrap());
        assert!(!matches("*", "deep.api.example.com").unwrap());

        assert!(matches("", "api.example.com").is_err());
        assert!(matches("api .example.com", "api.example.com").is_err());
        assert!(matches("api[.example.com", "api.example.com").is_err());
        assert!(matches("*.{prod,staging}.example.com", "api.prod.example.com").is_err());
        assert!(matches("api**.example.com", "apix.example.com").is_err());

        assert!(matches("**.example.com", "api.example.com").unwrap());
        assert!(!matches("**.example.com", "example.com").unwrap());
        assert!(matches("api.**.com", "api.x.y.com").unwrap());
        assert!(!matches("api.**.com", "api.com").unwrap());

        for host in [
            "com",
            "localhost",
            "example.com",
            "deep.api.example.com",
            "xn--bcher-kva.example",
            "tenant-api.internal",
            "192.168.1.1",
            "[::1]",
        ] {
            assert!(matches("**", host).unwrap(), "** must match {host}");
        }
        assert!(!matches("**", "").unwrap());
        assert!(!matches("**", "api.example.com.").unwrap());
        assert!(!matches("**", "api..example.com").unwrap());

        assert!(overlap("*.example.com", "api.example.com"));
        assert!(overlap("**.example.com", "deep.api.example.com"));
        assert!(!overlap("*.example.com", "deep.api.example.com"));
        assert!(!overlap("*.example.com", "*.other.com"));
        assert!(overlap("**.example.com", "*.api.example.com"));
        assert!(!overlap("**.example.com", "example.com"));
    }

    /// The searches are memoized: at most one visit per pair of label
    /// positions, each charged to the budget, and a table too large for the
    /// bounds is refused before it is allocated.
    #[test]
    fn searches_are_bounded() {
        use crate::upstream::bounds::MAX_SEARCH_STEPS;

        // Patterns of 50,000 labels: refused at once.
        let huge_host = format!("{}example.com", "a.".repeat(50_000));
        let huge_pattern = HostPattern::new(&format!("{}example.com", "**.".repeat(50_000)));
        let huge_candidate = HostPattern::new(&huge_host);
        let (huge_pattern, huge_candidate) = (huge_pattern.unwrap(), huge_candidate.unwrap());
        let start = std::time::Instant::now();
        assert_eq!(
            huge_pattern.overlaps(&huge_candidate, &mut Budget::new()),
            Err(Exhausted)
        );
        assert_eq!(
            huge_pattern.matches(&huge_host, &mut Budget::new()),
            Err(Exhausted)
        );
        assert!(start.elapsed() < std::time::Duration::from_secs(1));

        // The worst shape within the bounds: 8 `**` labels and 128 labels in
        // all against a 128-label host that does not match.
        let pattern =
            HostPattern::new(&format!("{}{}x", "**.".repeat(8), "a.".repeat(119))).unwrap();
        let host = format!("{}y", "a.".repeat(127));
        let candidate = HostPattern::new(&host).unwrap();
        let cells = 129 * 129;
        for (result, budget) in [
            {
                let mut b = Budget::new();
                (pattern.overlaps(&candidate, &mut b), b)
            },
            {
                let mut b = Budget::new();
                (pattern.matches(&host, &mut b), b)
            },
        ] {
            assert_eq!(result, Ok(false));
            let used = MAX_SEARCH_STEPS - budget.left();
            // A visit and a comparison of two one-byte labels (at most 4
            // steps) per pair, the table and the lowercasing.
            assert!(used > 0 && used <= 5 * cells, "{used} steps");
        }
        // Without the steps, the search fails closed instead of answering.
        assert_eq!(
            pattern.overlaps(&candidate, &mut Budget::with_steps(1000)),
            Err(Exhausted)
        );
        assert_eq!(
            pattern.matches(&host, &mut Budget::with_steps(1000)),
            Err(Exhausted)
        );
    }

    #[test]
    fn pattern_rules() {
        for bad in [
            "", ".", "a..b", "a.", ".a", "a b", "a\tb", "{a}", "a***", "a[b",
        ] {
            assert!(HostPattern::new(bad).is_err(), "{bad:?} accepted");
        }
        // Disjoint patterns never overlap; `**` overlaps every pattern.
        assert!(!overlap("api.example.com", "other.example.com"));
        assert!(overlap("**", "*.example.com"));
        assert!(overlap("**", "api.example.com"));
    }
}
