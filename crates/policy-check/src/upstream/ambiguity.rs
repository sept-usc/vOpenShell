// SPDX-License-Identifier: Apache-2.0

//! Upstream's endpoint ambiguity validation, ported from `openshell-policy`
//! `src/ambiguity.rs:56-712` at the pinned commit. At `sandbox create` the
//! gateway refuses a policy whose endpoints can authorize the same request
//! while disagreeing on connection or request-pipeline metadata
//! (`openshell-server` `src/grpc/policy.rs:2049-2059`, called from
//! `validate_candidate_provider_attachments`), and the supervisor refuses it
//! again when it loads the policy (`openshell-supervisor-network`
//! `src/opa.rs:465-472`). [`super::check`] runs it on the policy as
//! authored, [`super::compose`] again on the policy with the attached
//! providers' rules composed in, as the gateway and the supervisor do.
//!
//! The pair loop and the overlap searches take a [`Budget`] (see
//! [`super::bounds`]): every compared endpoint pair, port and visited pair of
//! pattern positions is a step, and each endpoint's ports, host and path are
//! prepared once. Collection stops after [`super::MAX_COLLECTED`]
//! ambiguities: the policy is refused either way. Only the ambiguities a
//! refusal lists are described ([`crate::diag`]).

use std::collections::BTreeSet;
use std::fmt::Debug;

use super::bounds::{Budget, Exhausted, Reach, steps};
use super::proto::{
    ENFORCEMENT_AUDIT, ENFORCEMENT_ENFORCE, Endpoint, Policy, TLS_PASSTHROUGH, TLS_SKIP,
};
use crate::diag::{Q, Violations, bounded, joined};

/// An endpoint with what the pair loop compares prepared once.
struct Prepared<'a> {
    policy: &'a str,
    index: usize,
    endpoint: &'a Endpoint,
    /// `effective_ports`, ascending.
    ports: Vec<u32>,
    /// The lowercase host's glob tokens; `None` for an empty host, which
    /// overlaps every host.
    host: Option<Vec<Token>>,
    /// The path's glob tokens; `None` when it overlaps every path (empty,
    /// `**`, `/**` or not a valid runtime path glob).
    path: Option<Vec<Token>>,
    path_specificity: usize,
    pipeline: bool,
    allowed_ips: Vec<String>,
    request_protocol: String,
    websocket_graphql_policy: bool,
}

impl<'a> Prepared<'a> {
    fn new(policy: &'a str, index: usize, endpoint: &'a Endpoint) -> Self {
        Self {
            policy,
            index,
            endpoint,
            ports: effective_ports(endpoint).into_iter().collect(),
            host: (!endpoint.host.is_empty()).then(|| {
                prepare_tokens(
                    &tokenize_delimited_glob(&endpoint.host.to_ascii_lowercase()),
                    '.',
                )
            }),
            path: path_tokens(&endpoint.path).map(|tokens| prepare_tokens(&tokens, '/')),
            path_specificity: path_selector_specificity(&endpoint.path),
            pipeline: endpoint_contributes_request_pipeline_metadata(endpoint),
            allowed_ips: normalized_strings(&endpoint.allowed_ips),
            request_protocol: normalized_request_protocol(&endpoint.protocol),
            websocket_graphql_policy: websocket_graphql_policy(endpoint),
        }
    }
}

/// `find_endpoint_ambiguities` (`ambiguity.rs:56-117`): one violation per
/// conflicting endpoint pair; it stops after [`super::MAX_COLLECTED`].
pub(crate) fn find_endpoint_ambiguities(
    policy: &Policy,
    budget: &mut Budget,
) -> Result<Violations, Exhausted> {
    let endpoints = policy
        .network_policies
        .iter()
        .flat_map(|(key, rule)| {
            let policy_name = if rule.name.is_empty() {
                key.as_str()
            } else {
                rule.name.as_str()
            };
            rule.endpoints
                .iter()
                .enumerate()
                .map(move |(index, endpoint)| Prepared::new(policy_name, index, endpoint))
        })
        .collect::<Vec<_>>();

    let mut ambiguities = Violations::new();
    for left_index in 0..endpoints.len() {
        for right_index in (left_index + 1)..endpoints.len() {
            let left = &endpoints[left_index];
            let right = &endpoints[right_index];
            budget.spend(1)?;
            let overlapping_ports = overlapping_ports(&left.ports, &right.ports, budget)?;
            if overlapping_ports.is_empty() {
                continue;
            }
            // Upstream reports the pair when the hosts overlap and it has a
            // connection conflict or, for two request-pipeline endpoints
            // whose paths overlap with equal specificity, a pipeline
            // conflict. The fields are compared first, as they are cheap,
            // so the overlap searches run only for a pair that can conflict.
            budget.spend(steps(left.allowed_ips.len().min(right.allowed_ips.len())))?;
            let mut probe = Conflicts::probe();
            connection_conflicts(left, right, &mut probe);
            let connection = probe.any;
            let pipeline_candidate =
                left.pipeline && right.pipeline && left.path_specificity == right.path_specificity;
            let mut probe = Conflicts::probe();
            if pipeline_candidate {
                request_pipeline_conflicts(left, right, &mut probe);
            }
            let pipeline_fields = probe.any;
            if !connection && !pipeline_fields {
                continue;
            }
            if !host_patterns_overlap(left, right, budget)? {
                continue;
            }
            let pipeline = pipeline_fields && path_patterns_overlap(left, right, budget)?;
            if !connection && !pipeline {
                continue;
            }
            // Only a listed ambiguity is described.
            let mut conflicts = if ambiguities.lists_next() {
                Conflicts::describe()
            } else {
                Conflicts::probe()
            };
            connection_conflicts(left, right, &mut conflicts);
            if pipeline {
                request_pipeline_conflicts(left, right, &mut conflicts);
            }
            ambiguities.push(format_args!(
                "network policies '{}' endpoint[{}] and '{}' endpoint[{}] overlap on port(s) {} with conflicting metadata: {}",
                Q(left.policy),
                left.index,
                Q(right.policy),
                right.index,
                joined(&overlapping_ports, ","),
                joined(&conflicts.found, "; "),
            ));
            if ambiguities.len() >= super::MAX_COLLECTED {
                ambiguities.stop();
                return Ok(ambiguities);
            }
        }
    }
    Ok(ambiguities)
}

/// The conflicting fields of a pair: only whether there is one (a probe),
/// or each described.
struct Conflicts {
    describe: bool,
    any: bool,
    found: Vec<String>,
}

impl Conflicts {
    fn probe() -> Self {
        Self {
            describe: false,
            any: false,
            found: Vec::new(),
        }
    }

    fn describe() -> Self {
        Self {
            describe: true,
            ..Self::probe()
        }
    }

    /// `push_conflict` (`ambiguity.rs`), each description cut at
    /// [`crate::diag::MAX_MESSAGE_BYTES`].
    fn push<T: Debug + PartialEq>(&mut self, field: &str, left: &T, right: &T) {
        if left != right {
            self.any = true;
            if self.describe {
                self.found
                    .push(bounded(format_args!("{field}={left:?} vs {right:?}")));
            }
        }
    }
}

fn effective_ports(endpoint: &Endpoint) -> BTreeSet<u32> {
    if endpoint.ports.is_empty() {
        (endpoint.port > 0)
            .then_some(endpoint.port)
            .into_iter()
            .collect()
    } else {
        endpoint
            .ports
            .iter()
            .copied()
            .filter(|port| *port > 0)
            .collect()
    }
}

/// The intersection of two ascending port lists: the shorter is looked up
/// in the longer, one step per port.
fn overlapping_ports(
    left: &[u32],
    right: &[u32],
    budget: &mut Budget,
) -> Result<Vec<u32>, Exhausted> {
    let (short, long) = if left.len() <= right.len() {
        (left, right)
    } else {
        (right, left)
    };
    budget.spend(steps(short.len()))?;
    Ok(short
        .iter()
        .copied()
        .filter(|port| long.binary_search(port).is_ok())
        .collect())
}

fn connection_conflicts(left: &Prepared<'_>, right: &Prepared<'_>, conflicts: &mut Conflicts) {
    conflicts.push(
        "transparent_tcp_eligible",
        &is_explicit_tcp(&left.endpoint.protocol),
        &is_explicit_tcp(&right.endpoint.protocol),
    );
    conflicts.push(
        "tls",
        &normalized_tls(left.endpoint.tls),
        &normalized_tls(right.endpoint.tls),
    );
    conflicts.push("allowed_ips", &left.allowed_ips, &right.allowed_ips);
}

fn is_explicit_tcp(protocol: &str) -> bool {
    protocol.eq_ignore_ascii_case("tcp")
}

/// `ambiguity.rs:197-203` (no endpoint has a `credential_binding` here).
fn endpoint_contributes_request_pipeline_metadata(endpoint: &Endpoint) -> bool {
    (!endpoint.protocol.is_empty() && !endpoint.protocol.eq_ignore_ascii_case("tcp"))
        || !endpoint.allowed_ips.is_empty()
        || endpoint.tls != 0
}

/// `ambiguity.rs:205-300`. `credential_binding` and the MCP options are
/// unset on both sides here, so they never conflict; `credential_signing` is
/// set only by provider rules.
fn request_pipeline_conflicts(
    left: &Prepared<'_>,
    right: &Prepared<'_>,
    conflicts: &mut Conflicts,
) {
    conflicts.push("protocol", &left.request_protocol, &right.request_protocol);
    let (l, r) = (left.endpoint, right.endpoint);
    conflicts.push(
        "enforcement",
        &normalized_enforcement(l.enforcement),
        &normalized_enforcement(r.enforcement),
    );
    conflicts.push(
        "allow_encoded_slash",
        &l.allow_encoded_slash,
        &r.allow_encoded_slash,
    );
    conflicts.push(
        "websocket_credential_rewrite",
        &l.websocket_credential_rewrite,
        &r.websocket_credential_rewrite,
    );
    conflicts.push(
        "request_body_credential_rewrite",
        &l.request_body_credential_rewrite,
        &r.request_body_credential_rewrite,
    );
    if l.protocol.eq_ignore_ascii_case("websocket") && r.protocol.eq_ignore_ascii_case("websocket")
    {
        conflicts.push(
            "websocket_graphql_policy",
            &left.websocket_graphql_policy,
            &right.websocket_graphql_policy,
        );
    }
    conflicts.push(
        "credential_signing",
        &l.credential_signing,
        &r.credential_signing,
    );
    conflicts.push("signing_service", &l.signing_service, &r.signing_service);
    conflicts.push("signing_region", &l.signing_region, &r.signing_region);
    if l.protocol.eq_ignore_ascii_case("graphql") && r.protocol.eq_ignore_ascii_case("graphql") {
        conflicts.push(
            "graphql_max_body_bytes",
            &normalized_body_limit(l.graphql_max_body_bytes),
            &normalized_body_limit(r.graphql_max_body_bytes),
        );
    }
    if l.protocol.eq_ignore_ascii_case(&r.protocol) && is_json_rpc_family(&l.protocol) {
        conflicts.push(
            "json_rpc_max_body_bytes",
            &normalized_body_limit(l.json_rpc_max_body_bytes),
            &normalized_body_limit(r.json_rpc_max_body_bytes),
        );
    }
}

fn normalized_request_protocol(protocol: &str) -> String {
    if protocol.eq_ignore_ascii_case("tcp") {
        String::new()
    } else {
        protocol.to_ascii_lowercase()
    }
}

fn websocket_graphql_policy(endpoint: &Endpoint) -> bool {
    let allow_rule_has_graphql_fields = endpoint.rules.iter().any(|allow| {
        !allow.operation_type.is_empty()
            || !allow.operation_name.is_empty()
            || !allow.fields.is_empty()
    });
    let deny_rule_has_graphql_fields = endpoint.deny_rules.iter().any(|deny| {
        !deny.operation_type.is_empty()
            || !deny.operation_name.is_empty()
            || !deny.fields.is_empty()
    });
    !endpoint.graphql_persisted_queries.is_empty()
        || (!endpoint.persisted_queries.is_empty() && endpoint.persisted_queries != "deny")
        || allow_rule_has_graphql_fields
        || deny_rule_has_graphql_fields
}

/// `normalized_tls` (`ambiguity.rs:348-356`): every known mode other than
/// skip is unspecified; a value outside the enum stays as it is.
fn normalized_tls(value: i32) -> i32 {
    if value == TLS_SKIP {
        TLS_SKIP
    } else if (0..=TLS_PASSTHROUGH).contains(&value) {
        0
    } else {
        value
    }
}

/// `normalized_enforcement` (`ambiguity.rs:358-366`): an unspecified
/// enforcement mode is audit; a value outside the enum stays as it is.
fn normalized_enforcement(value: i32) -> i32 {
    if value == ENFORCEMENT_ENFORCE {
        ENFORCEMENT_ENFORCE
    } else if (0..=ENFORCEMENT_AUDIT).contains(&value) {
        ENFORCEMENT_AUDIT
    } else {
        value
    }
}

fn normalized_strings(values: &[String]) -> Vec<String> {
    values
        .iter()
        .map(|value| value.trim().to_ascii_lowercase())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

const DEFAULT_BODY_LIMIT: u32 = 65_536;

fn normalized_body_limit(value: u32) -> u32 {
    if value == 0 {
        DEFAULT_BODY_LIMIT
    } else {
        value
    }
}

fn is_json_rpc_family(protocol: &str) -> bool {
    protocol.eq_ignore_ascii_case("json-rpc") || protocol.eq_ignore_ascii_case("mcp")
}

/// `host_patterns_overlap` (`ambiguity.rs`): an empty host overlaps every
/// host; others are compared as lowercase globs with `.` as the delimiter.
fn host_patterns_overlap(
    left: &Prepared<'_>,
    right: &Prepared<'_>,
    budget: &mut Budget,
) -> Result<bool, Exhausted> {
    match (&left.host, &right.host) {
        (Some(left), Some(right)) => token_languages_overlap(left, right, budget),
        _ => Ok(true),
    }
}

/// `path_patterns_overlap` (`ambiguity.rs`): an empty path, `**`, `/**` and
/// an invalid runtime path glob overlap every path.
fn path_patterns_overlap(
    left: &Prepared<'_>,
    right: &Prepared<'_>,
    budget: &mut Budget,
) -> Result<bool, Exhausted> {
    match (&left.path, &right.path) {
        (Some(left), Some(right)) => token_languages_overlap(left, right, budget),
        _ => Ok(true),
    }
}

/// The runtime path glob tokens of `path`, or `None` when it overlaps every
/// path.
fn path_tokens(path: &str) -> Option<Vec<GlobToken>> {
    if path.is_empty() || matches!(path, "**" | "/**") {
        return None;
    }
    tokenize_runtime_path_glob(path)
}

fn path_selector_specificity(path: &str) -> usize {
    if path.is_empty() {
        0
    } else {
        path.chars().filter(|character| *character != '*').count()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CharacterRange {
    start: char,
    end: char,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum GlobToken {
    Literal(char),
    AnyChar,
    CharacterClass {
        ranges: Vec<CharacterRange>,
        negated: bool,
    },
    Star {
        crosses_delimiter: bool,
    },
}

fn tokenize_delimited_glob(pattern: &str) -> Vec<GlobToken> {
    let chars = pattern.chars().collect::<Vec<_>>();
    let mut tokens = Vec::new();
    let mut index = 0;
    while index < chars.len() {
        if chars[index] != '*' {
            tokens.push(GlobToken::Literal(chars[index]));
            index += 1;
            continue;
        }
        let start = index;
        while index < chars.len() && chars[index] == '*' {
            index += 1;
        }
        tokens.push(GlobToken::Star {
            crosses_delimiter: index - start >= 2,
        });
    }
    tokens
}

fn tokenize_runtime_path_glob(pattern: &str) -> Option<Vec<GlobToken>> {
    let chars = pattern.chars().collect::<Vec<_>>();
    let mut tokens = Vec::new();
    let mut index = 0;
    while index < chars.len() {
        match chars[index] {
            '?' => {
                tokens.push(GlobToken::AnyChar);
                index += 1;
            }
            '*' => {
                let start = index;
                while index < chars.len() && chars[index] == '*' {
                    index += 1;
                }
                let count = index - start;
                if count > 2 {
                    return None;
                }
                if count == 2 {
                    let starts_component = start == 0 || chars[start - 1] == '/';
                    let ends_component = index == chars.len() || chars[index] == '/';
                    if !starts_component || !ends_component {
                        return None;
                    }
                    if index < chars.len() && chars[index] == '/' {
                        index += 1;
                    }
                }
                tokens.push(GlobToken::Star {
                    crosses_delimiter: true,
                });
            }
            '[' => {
                let negated = chars.get(index + 1) == Some(&'!');
                let content_start = index + if negated { 2 } else { 1 };
                let close = chars
                    .get(content_start..)?
                    .iter()
                    .position(|character| *character == ']')
                    .map(|offset| content_start + offset)?;
                if close == content_start {
                    return None;
                }
                tokens.push(GlobToken::CharacterClass {
                    ranges: parse_character_ranges(&chars[content_start..close]),
                    negated,
                });
                index = close + 1;
            }
            literal => {
                tokens.push(GlobToken::Literal(literal));
                index += 1;
            }
        }
    }
    Some(tokens)
}

fn parse_character_ranges(characters: &[char]) -> Vec<CharacterRange> {
    let mut ranges = Vec::new();
    let mut index = 0;
    while index < characters.len() {
        if index + 2 < characters.len() && characters[index + 1] == '-' {
            ranges.push(CharacterRange {
                start: characters[index],
                end: characters[index + 2],
            });
            index += 3;
        } else {
            ranges.push(CharacterRange {
                start: characters[index],
                end: characters[index],
            });
            index += 1;
        }
    }
    ranges
}

/// A glob token with the characters it can match, as ascending, disjoint
/// ranges of scalar values.
struct Token {
    star: bool,
    ranges: Vec<(u32, u32)>,
}

fn prepare_tokens(tokens: &[GlobToken], delimiter: char) -> Vec<Token> {
    tokens
        .iter()
        .map(|token| Token {
            star: matches!(token, GlobToken::Star { .. }),
            ranges: token_character_ranges(token, delimiter),
        })
        .collect()
}

/// `token_languages_overlap` (`ambiguity.rs`): whether some string matches
/// both token sequences, by a memoized search over pairs of token
/// positions, after [`ends_compatible`].
fn token_languages_overlap(
    left: &[Token],
    right: &[Token],
    budget: &mut Budget,
) -> Result<bool, Exhausted> {
    if !ends_compatible(left, right, budget)? {
        return Ok(false);
    }
    let mut reach = Reach::new(left.len(), right.len(), budget)?;
    while let Some((left_index, right_index)) = reach.next(budget)? {
        if left_index == left.len() && right_index == right.len() {
            return Ok(true);
        }
        let left_token = left.get(left_index);
        let right_token = right.get(right_index);
        if left_token.is_some_and(|token| token.star) {
            reach.push(left_index + 1, right_index);
        }
        if right_token.is_some_and(|token| token.star) {
            reach.push(left_index, right_index + 1);
        }
        let (Some(left_token), Some(right_token)) = (left_token, right_token) else {
            continue;
        };
        budget.spend(steps(left_token.ranges.len() + right_token.ranges.len()))?;
        if ranges_intersect(&left_token.ranges, &right_token.ranges) {
            let next_left = if left_token.star {
                left_index
            } else {
                left_index + 1
            };
            let next_right = if right_token.star {
                right_index
            } else {
                right_index + 1
            };
            reach.push(next_left, next_right);
        }
    }
    Ok(false)
}

/// A necessary condition for the overlap, linear in the patterns. Every
/// token but a star matches exactly one character, so a string matching
/// both sequences starts with a character of each pair of tokens before
/// the first star of either side, ends with a character of each pair of
/// tokens after the last star of either side (aligned from the end), and,
/// when neither side has a star, has the length of both.
fn ends_compatible(
    left: &[Token],
    right: &[Token],
    budget: &mut Budget,
) -> Result<bool, Exhausted> {
    let first_star = |tokens: &[Token]| tokens.iter().position(|t| t.star);
    let tail = |tokens: &[Token]| {
        tokens
            .iter()
            .rev()
            .position(|t| t.star)
            .unwrap_or(tokens.len())
    };
    let (left_head, right_head) = (first_star(left), first_star(right));
    if left_head.is_none() && right_head.is_none() && left.len() != right.len() {
        return Ok(false);
    }
    let head = left_head
        .unwrap_or(left.len())
        .min(right_head.unwrap_or(right.len()));
    let pairs = left[..head].iter().zip(&right[..head]).chain(
        left.iter()
            .rev()
            .zip(right.iter().rev())
            .take(tail(left).min(tail(right))),
    );
    for (l, r) in pairs {
        budget.spend(steps(l.ranges.len() + r.ranges.len()))?;
        if !ranges_intersect(&l.ranges, &r.ranges) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// `tokens_share_character` (`ambiguity.rs`) on prepared ranges: whether
/// two ascending lists of disjoint ranges intersect.
fn ranges_intersect(left: &[(u32, u32)], right: &[(u32, u32)]) -> bool {
    let (mut i, mut j) = (0, 0);
    while let (Some(l), Some(r)) = (left.get(i), right.get(j)) {
        if l.1 < r.0 {
            i += 1;
        } else if r.1 < l.0 {
            j += 1;
        } else {
            return true;
        }
    }
    false
}

fn token_character_ranges(token: &GlobToken, delimiter: char) -> Vec<(u32, u32)> {
    match token {
        GlobToken::Literal(value) => vec![(u32::from(*value), u32::from(*value))],
        GlobToken::AnyChar
        | GlobToken::Star {
            crosses_delimiter: true,
        } => unicode_scalar_ranges(),
        GlobToken::Star {
            crosses_delimiter: false,
        } => complement_ranges(&[(u32::from(delimiter), u32::from(delimiter))]),
        GlobToken::CharacterClass { ranges, negated } => {
            let ranges = normalize_ranges(
                ranges
                    .iter()
                    .filter(|range| range.start <= range.end)
                    .map(|range| (u32::from(range.start), u32::from(range.end)))
                    .collect(),
            );
            if *negated {
                complement_ranges(&ranges)
            } else {
                ranges
            }
        }
    }
}

fn unicode_scalar_ranges() -> Vec<(u32, u32)> {
    vec![(0, 0xD7FF), (0xE000, 0x0010_FFFF)]
}

fn normalize_ranges(mut ranges: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    ranges.sort_unstable();
    let mut normalized: Vec<(u32, u32)> = Vec::new();
    for (start, end) in ranges {
        for (start, end) in intersect_with_unicode_scalars(start, end) {
            if let Some(last) = normalized.last_mut()
                && start <= last.1.saturating_add(1)
            {
                last.1 = last.1.max(end);
            } else {
                normalized.push((start, end));
            }
        }
    }
    normalized
}

fn intersect_with_unicode_scalars(start: u32, end: u32) -> Vec<(u32, u32)> {
    unicode_scalar_ranges()
        .into_iter()
        .filter_map(|(scalar_start, scalar_end)| {
            let start = start.max(scalar_start);
            let end = end.min(scalar_end);
            (start <= end).then_some((start, end))
        })
        .collect()
}

fn complement_ranges(ranges: &[(u32, u32)]) -> Vec<(u32, u32)> {
    let ranges = normalize_ranges(ranges.to_vec());
    let mut complement = Vec::new();
    for (universe_start, universe_end) in unicode_scalar_ranges() {
        let mut cursor = universe_start;
        for &(start, end) in &ranges {
            if end < universe_start || start > universe_end {
                continue;
            }
            let start = start.max(universe_start);
            let end = end.min(universe_end);
            if cursor < start {
                complement.push((cursor, start - 1));
            }
            cursor = end.saturating_add(1);
            if cursor > universe_end {
                break;
            }
        }
        if cursor <= universe_end {
            complement.push((cursor, universe_end));
        }
    }
    complement
}

#[cfg(test)]
mod tests {
    use super::*;

    fn endpoint(host: &str, path: &str) -> Endpoint {
        Endpoint {
            host: host.into(),
            path: path.into(),
            ..Endpoint::default()
        }
    }

    fn host_patterns_overlap(left: &str, right: &str) -> bool {
        let (l, r) = (endpoint(left, ""), endpoint(right, ""));
        super::host_patterns_overlap(
            &Prepared::new("l", 0, &l),
            &Prepared::new("r", 0, &r),
            &mut Budget::new(),
        )
        .unwrap()
    }

    fn path_patterns_overlap(left: &str, right: &str) -> bool {
        let (l, r) = (endpoint("", left), endpoint("", right));
        super::path_patterns_overlap(
            &Prepared::new("l", 0, &l),
            &Prepared::new("r", 0, &r),
            &mut Budget::new(),
        )
        .unwrap()
    }

    /// Upstream's overlap behavior (`ambiguity.rs` tests).
    #[test]
    fn overlaps() {
        assert!(host_patterns_overlap("*.example.com", "api.example.com"));
        assert!(!host_patterns_overlap("*.example.com", "a.b.example.com"));
        assert!(host_patterns_overlap("**.example.com", "a.b.example.com"));
        assert!(!host_patterns_overlap("api.example.com", "web.example.com"));
        assert!(host_patterns_overlap("", "web.example.com"));
        assert!(host_patterns_overlap("API.example.com", "api.EXAMPLE.com"));
        assert!(path_patterns_overlap("/api/**", "/api/v1/users"));
        assert!(!path_patterns_overlap("/api/*", "/web/x"));
        assert!(path_patterns_overlap("/a[bc]", "/ab"));
        assert!(!path_patterns_overlap("/a[!bc]", "/ab"));
        // An invalid path glob is treated as overlapping.
        assert!(path_patterns_overlap("/a***", "/x"));
        assert_eq!(path_selector_specificity("/api/**"), 5);
    }

    /// The port of upstream's `token_languages_overlap` and
    /// `tokens_share_character` as they were before the budget, the
    /// prepared ranges and [`ends_compatible`].
    fn reference_overlap(left: &[GlobToken], right: &[GlobToken], delimiter: char) -> bool {
        use std::collections::{HashSet, VecDeque};
        let mut queue = VecDeque::from([(0_usize, 0_usize)]);
        let mut seen = HashSet::new();
        while let Some((li, ri)) = queue.pop_front() {
            if !seen.insert((li, ri)) {
                continue;
            }
            if li == left.len() && ri == right.len() {
                return true;
            }
            if matches!(left.get(li), Some(GlobToken::Star { .. })) {
                queue.push_back((li + 1, ri));
            }
            if matches!(right.get(ri), Some(GlobToken::Star { .. })) {
                queue.push_back((li, ri + 1));
            }
            let (Some(lt), Some(rt)) = (left.get(li), right.get(ri)) else {
                continue;
            };
            let (lr, rr) = (
                token_character_ranges(lt, delimiter),
                token_character_ranges(rt, delimiter),
            );
            if lr
                .iter()
                .any(|l| rr.iter().any(|r| l.0 <= r.1 && r.0 <= l.1))
            {
                let nl = if matches!(lt, GlobToken::Star { .. }) {
                    li
                } else {
                    li + 1
                };
                let nr = if matches!(rt, GlobToken::Star { .. }) {
                    ri
                } else {
                    ri + 1
                };
                queue.push_back((nl, nr));
            }
        }
        false
    }

    /// Every string over `symbols` of at most `max` symbols.
    fn strings(symbols: &[&str], max: usize) -> Vec<String> {
        let mut out = vec![String::new()];
        let mut last = vec![String::new()];
        for _ in 0..max {
            last = last
                .iter()
                .flat_map(|prefix| symbols.iter().map(move |s| format!("{prefix}{s}")))
                .collect();
            out.extend(last.iter().cloned());
        }
        out
    }

    /// `count` pseudo-random strings over `symbols` of at most `max`
    /// symbols.
    fn random_strings(symbols: &[&str], max: usize, count: usize) -> Vec<String> {
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = |bound: usize| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            usize::try_from(state >> 33).unwrap() % bound
        };
        (0..count)
            .map(|_| {
                let len = next(max + 1);
                (0..len).map(|_| symbols[next(symbols.len())]).collect()
            })
            .collect()
    }

    /// The bounded search (prepared ranges, [`ends_compatible`], memoized)
    /// answers exactly as the reference for host and path patterns.
    #[test]
    fn bounded_search_matches_the_reference() {
        let check = |left: &[GlobToken], right: &[GlobToken], delimiter: char| {
            let want = reference_overlap(left, right, delimiter);
            let got = token_languages_overlap(
                &prepare_tokens(left, delimiter),
                &prepare_tokens(right, delimiter),
                &mut Budget::new(),
            );
            assert_eq!(got, Ok(want), "{left:?} {right:?}");
            want
        };
        let host_symbols = ["a", "b", ".", "*"];
        let mut hosts = strings(&host_symbols, 3);
        hosts.extend(random_strings(&host_symbols, 12, 250));
        let mut overlapping = 0;
        for left in &hosts {
            let left = tokenize_delimited_glob(left);
            for right in &hosts {
                overlapping += usize::from(check(&left, &tokenize_delimited_glob(right), '.'));
            }
        }
        assert!(overlapping > 5_000 && overlapping < hosts.len() * hosts.len() / 2);

        let path_symbols = ["a", "/", "*", "**", "?", "[ab]", "[!a]", "[b-a]"];
        let mut paths = strings(&path_symbols, 2);
        paths.extend(random_strings(&path_symbols, 8, 200));
        let paths: Vec<_> = paths
            .iter()
            .filter_map(|p| tokenize_runtime_path_glob(p))
            .collect();
        assert!(paths.len() > 150);
        for left in &paths {
            for right in &paths {
                check(left, right, '/');
            }
        }
    }
}
