// SPDX-License-Identifier: Apache-2.0

//! The `glob` crate's pattern syntax and matching, ported.
//!
//! Upstream compiles every label of a host pattern with `glob::Pattern::new`
//! (`openshell-core` `src/host_pattern.rs:118`), and a provider endpoint's
//! path pattern with it (`src/endpoint_path.rs:26-40`), and matches them
//! with `Pattern::matches`, whose default options are case-sensitive, let `*`,
//! `?` and `[...]` match `/`, and give a leading `.` no special meaning.
//! This module reproduces exactly that for the `glob` version upstream's
//! lock file pins (0.3.3): `Pattern::new` (`src/lib.rs:608-720`),
//! `matches_from` (`:796-882`), `parse_char_specifiers` (`:987-1000`),
//! `in_char_specifiers` (`:1002-1038`) and `chars_eq` (`:1040-1049`) with
//! `case_sensitive = true` on Unix, where `/` is the only path separator.

use std::cmp::Ordering;

const ERROR_WILDCARDS: &str = "wildcards are either regular `*` or recursive `**`";
const ERROR_RECURSIVE_WILDCARDS: &str = "recursive wildcards must form a single path component";
const ERROR_INVALID_RANGE: &str = "invalid range pattern";

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Char(char),
    AnyChar,
    AnySequence,
    AnyRecursiveSequence,
    AnyWithin(Vec<CharSpecifier>),
    AnyExcept(Vec<CharSpecifier>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CharSpecifier {
    SingleChar(char),
    CharRange(char, char),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MatchResult {
    Match,
    SubPatternDoesntMatch,
    EntirePatternDoesntMatch,
}

/// A compiled `glob::Pattern`.
#[derive(Debug, Clone)]
pub(crate) struct Pattern {
    tokens: Vec<Token>,
}

fn is_separator(c: char) -> bool {
    c == '/'
}

/// `glob::PatternError`'s `Display`.
fn pattern_error(pos: usize, msg: &str) -> String {
    format!("Pattern syntax error near position {pos}: {msg}")
}

impl Pattern {
    /// `glob::Pattern::new`.
    pub(crate) fn new(pattern: &str) -> Result<Self, String> {
        let chars = pattern.chars().collect::<Vec<_>>();
        let mut tokens = Vec::new();
        let mut i = 0;
        while i < chars.len() {
            match chars[i] {
                '?' => {
                    tokens.push(Token::AnyChar);
                    i += 1;
                }
                '*' => {
                    let old = i;
                    while i < chars.len() && chars[i] == '*' {
                        i += 1;
                    }
                    let count = i - old;
                    match count.cmp(&2) {
                        Ordering::Greater => return Err(pattern_error(old + 2, ERROR_WILDCARDS)),
                        Ordering::Equal => {
                            // `**` is valid only as a whole path component.
                            if i == 2 || is_separator(chars[i - count - 1]) {
                                if i < chars.len() && is_separator(chars[i]) {
                                    i += 1;
                                } else if i != chars.len() {
                                    return Err(pattern_error(i, ERROR_RECURSIVE_WILDCARDS));
                                }
                            } else {
                                return Err(pattern_error(old - 1, ERROR_RECURSIVE_WILDCARDS));
                            }
                            let n = tokens.len();
                            if !(n > 1 && tokens[n - 1] == Token::AnyRecursiveSequence) {
                                tokens.push(Token::AnyRecursiveSequence);
                            }
                        }
                        Ordering::Less => tokens.push(Token::AnySequence),
                    }
                }
                '[' => {
                    if i + 4 <= chars.len() && chars[i + 1] == '!' {
                        if let Some(j) = chars[i + 3..].iter().position(|x| *x == ']') {
                            let specifiers = parse_char_specifiers(&chars[i + 2..i + 3 + j]);
                            tokens.push(Token::AnyExcept(specifiers));
                            i += j + 4;
                            continue;
                        }
                    } else if i + 3 <= chars.len()
                        && chars[i + 1] != '!'
                        && let Some(j) = chars[i + 2..].iter().position(|x| *x == ']')
                    {
                        let specifiers = parse_char_specifiers(&chars[i + 1..i + 2 + j]);
                        tokens.push(Token::AnyWithin(specifiers));
                        i += j + 3;
                        continue;
                    }
                    return Err(pattern_error(i, ERROR_INVALID_RANGE));
                }
                c => {
                    tokens.push(Token::Char(c));
                    i += 1;
                }
            }
        }
        Ok(Self { tokens })
    }

    /// `glob::Pattern::matches` (default `MatchOptions`).
    pub(crate) fn matches(&self, s: &str) -> bool {
        self.matches_from(true, s.chars(), 0) == MatchResult::Match
    }

    fn matches_from(
        &self,
        mut follows_separator: bool,
        mut file: std::str::Chars<'_>,
        i: usize,
    ) -> MatchResult {
        for (ti, token) in self.tokens[i..].iter().enumerate() {
            match token {
                Token::AnySequence | Token::AnyRecursiveSequence => {
                    // The empty match first.
                    match self.matches_from(follows_separator, file.clone(), i + ti + 1) {
                        MatchResult::SubPatternDoesntMatch => {}
                        m => return m,
                    }
                    while let Some(c) = file.next() {
                        follows_separator = is_separator(c);
                        if *token == Token::AnyRecursiveSequence && !follows_separator {
                            continue;
                        }
                        match self.matches_from(follows_separator, file.clone(), i + ti + 1) {
                            MatchResult::SubPatternDoesntMatch => {}
                            m => return m,
                        }
                    }
                }
                _ => {
                    let Some(c) = file.next() else {
                        return MatchResult::EntirePatternDoesntMatch;
                    };
                    let matched = match token {
                        Token::AnyChar => true,
                        Token::AnyWithin(specifiers) => in_char_specifiers(specifiers, c),
                        Token::AnyExcept(specifiers) => !in_char_specifiers(specifiers, c),
                        Token::Char(c2) => c == *c2,
                        Token::AnySequence | Token::AnyRecursiveSequence => unreachable!(),
                    };
                    if !matched {
                        return MatchResult::SubPatternDoesntMatch;
                    }
                    follows_separator = is_separator(c);
                }
            }
        }
        if file.next().is_none() {
            MatchResult::Match
        } else {
            MatchResult::SubPatternDoesntMatch
        }
    }
}

fn parse_char_specifiers(s: &[char]) -> Vec<CharSpecifier> {
    let mut cs = Vec::new();
    let mut i = 0;
    while i < s.len() {
        if i + 3 <= s.len() && s[i + 1] == '-' {
            cs.push(CharSpecifier::CharRange(s[i], s[i + 2]));
            i += 3;
        } else {
            cs.push(CharSpecifier::SingleChar(s[i]));
            i += 1;
        }
    }
    cs
}

fn in_char_specifiers(specifiers: &[CharSpecifier], c: char) -> bool {
    specifiers.iter().any(|specifier| match *specifier {
        CharSpecifier::SingleChar(sc) => c == sc,
        CharSpecifier::CharRange(start, end) => c >= start && c <= end,
    })
}

#[cfg(test)]
mod tests {
    use super::Pattern;

    /// Cases from glob 0.3.3's own tests (`src/lib.rs`), restricted to what
    /// a DNS label can hold, plus the label shapes host patterns use.
    #[test]
    fn matches_like_glob() {
        let m = |p: &str, s: &str| Pattern::new(p).unwrap().matches(s);
        assert!(m("c?t", "cat"));
        assert!(m("k[!e]tteh", "kitteh"));
        assert!(m("d*g", "doog"));
        assert!(m("a*b", "a_b"));
        assert!(m("a*b*c", "abc"));
        assert!(!m("a*b*c", "abcd"));
        assert!(m("a*b*c", "a_b_c"));
        assert!(m("a*b*c", "a___b___c"));
        assert!(m("abc*abc*abc", "abcabcabcabcabcabcabc"));
        assert!(!m("abc*abc*abc", "abcabcabcabcabcabcabca"));
        assert!(m("*", ""));
        assert!(m("*", "*"));
        assert!(m("[a-z]", "q"));
        assert!(!m("[a-z]", "Q"));
        assert!(m("[]]", "]"));
        assert!(m("[!]]", "a"));
        assert!(!m("[!]]", "]"));
        assert!(m("[abc-]", "-"));
        assert!(m("[!a-z]", "1"));
        assert!(!m("api", "API"));
        assert!(m("*-api", "tenant-api"));
        assert!(!m("*-api", "tenant-api2"));
        // `*` and `?` cross `/` with the default options.
        assert!(m("a*", "a/b"));
        assert!(m("a?b", "a/b"));
        // A trailing recursive wildcard matches anything after its `/`.
        assert!(m("a/**", "a/bc"));
        assert!(m("**", "anything"));
    }

    #[test]
    fn rejects_like_glob() {
        for (p, msg) in [
            ("a***", "position 3: wildcards are either"),
            ("a**", "position 0: recursive wildcards"),
            ("**a", "position 2: recursive wildcards"),
            ("[", "position 0: invalid range"),
            ("[]", "position 0: invalid range"),
            ("[!]", "position 0: invalid range"),
            ("a[bc", "position 1: invalid range"),
        ] {
            let e = Pattern::new(p).unwrap_err();
            assert!(e.contains(msg), "{p}: {e}");
        }
        for ok in ["**", "a/**", "**/a", "a/**/b", "[!a]", "[a]", "*", "?", "x"] {
            Pattern::new(ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
    }
}
