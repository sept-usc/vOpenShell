// SPDX-License-Identifier: Apache-2.0

//! Bounded diagnostics.
//!
//! The guest runs this crate's checks inside the CVM before ADMIT, on
//! policies of up to `MAX_POLICY_YAML_BYTES` (256 KiB), so what a refusal
//! says must be bounded as well as the work of finding it. A policy can
//! hold thousands of violations and a name of many kilobytes that each of
//! them would quote: a rule name in the message of every endpoint of the
//! rule, a rule key in every endpoint ambiguity. Formatting all of them
//! before cutting the list would take hundreds of megabytes. So:
//!
//! - a check collects its violations in [`Violations`], which counts every
//!   violation but formats only the first [`MAX_LISTED`], each cut at
//!   [`MAX_MESSAGE_BYTES`] while it is written ([`bounded`]); a violation
//!   that is not listed is never formatted;
//! - every name or value a message quotes from the policy goes through
//!   [`Q`], which writes at most [`MAX_QUOTED_BYTES`] bytes of it, and lists
//!   go through [`joined`], which writes them lazily (so the cut stops
//!   them).
//!
//! A refusal is therefore at most [`MAX_LISTED`] times [`MAX_MESSAGE_BYTES`]
//! bytes plus its stage and count, whatever the policy holds.

use std::fmt::{self, Write as _};

/// Violations listed in a refusal; the others are only counted.
pub(crate) const MAX_LISTED: usize = 3;
/// Bytes of one listed violation (then `...`).
pub(crate) const MAX_MESSAGE_BYTES: usize = 1024;
/// Bytes of a name or value quoted from the policy (then `...` and its
/// length).
pub(crate) const MAX_QUOTED_BYTES: usize = 128;

/// The violations one check found: the first [`MAX_LISTED`], formatted,
/// and how many there are.
#[derive(Debug, Default)]
pub(crate) struct Violations {
    listed: Vec<String>,
    found: usize,
    /// The check stopped looking before the end, so there may be more.
    stopped: bool,
}

impl Violations {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Counts one violation, and formats `message` only if it is listed.
    pub(crate) fn push(&mut self, message: fmt::Arguments<'_>) {
        self.found = self.found.saturating_add(1);
        if self.listed.len() < MAX_LISTED {
            self.listed.push(bounded(message));
        }
    }

    /// Whether the next violation will be listed (so that a check prepares
    /// a description only for a listed one).
    pub(crate) fn lists_next(&self) -> bool {
        self.listed.len() < MAX_LISTED
    }

    /// How many violations were found.
    pub(crate) fn len(&self) -> usize {
        self.found
    }

    /// Records that the check stopped looking before the end.
    pub(crate) fn stop(&mut self) {
        self.stopped = true;
    }

    /// The listed violations, for tests.
    #[cfg(test)]
    pub(crate) fn listed(&self) -> &[String] {
        &self.listed
    }

    /// `Ok` without violations; otherwise the refusal: `stage`, the listed
    /// violations and how many more there are.
    pub(crate) fn refused(self, stage: &str) -> Result<(), String> {
        if self.found == 0 {
            return Ok(());
        }
        let mut msg = format!("{stage}: {}", self.listed.join("; "));
        let more = self.found - self.listed.len();
        if more > 0 {
            let at_least = if self.stopped { "at least " } else { "" };
            msg.push_str(&format!(" (and {at_least}{more} more)"));
        }
        Err(msg)
    }
}

/// A writer that keeps at most `cap` bytes, cut at a character boundary,
/// and fails once it has cut (which stops the formatting).
struct Capped {
    out: String,
    cap: usize,
}

impl fmt::Write for Capped {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let room = self.cap - self.out.len();
        if s.len() <= room {
            self.out.push_str(s);
            return Ok(());
        }
        self.out.push_str(&s[..s.floor_char_boundary(room)]);
        Err(fmt::Error)
    }
}

/// `message` formatted and cut at [`MAX_MESSAGE_BYTES`] (then `...`);
/// the formatting stops at the cut.
pub(crate) fn bounded(message: fmt::Arguments<'_>) -> String {
    let mut w = Capped {
        out: String::new(),
        cap: MAX_MESSAGE_BYTES,
    };
    if w.write_fmt(message).is_err() {
        w.out.push_str("...");
    }
    w.out
}

/// A name or value from the policy, quoted in a message: at most
/// [`MAX_QUOTED_BYTES`] bytes of it (cut at a character boundary), then
/// `...` and its length. `{:?}` writes the kept part as `str` does.
#[derive(Clone, Copy)]
pub(crate) struct Q<'a>(pub(crate) &'a str);

impl Q<'_> {
    /// The kept part, and whether it is all of it.
    fn kept(&self) -> (&str, bool) {
        let s = self.0;
        if s.len() <= MAX_QUOTED_BYTES {
            (s, true)
        } else {
            (&s[..s.floor_char_boundary(MAX_QUOTED_BYTES)], false)
        }
    }
}

impl fmt::Display for Q<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.kept() {
            (s, true) => f.write_str(s),
            (s, false) => write!(f, "{s}...({} bytes)", self.0.len()),
        }
    }
}

impl fmt::Debug for Q<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.kept() {
            (s, true) => write!(f, "{s:?}"),
            (s, false) => write!(f, "{s:?}...({} bytes)", self.0.len()),
        }
    }
}

/// The items of `items`, separated by `separator`, written lazily.
pub(crate) fn joined<'a, T: fmt::Display>(
    items: &'a [T],
    separator: &'a str,
) -> impl fmt::Display + 'a {
    struct Joined<'a, T>(&'a [T], &'a str);
    impl<T: fmt::Display> fmt::Display for Joined<'_, T> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            for (i, item) in self.0.iter().enumerate() {
                if i > 0 {
                    f.write_str(self.1)?;
                }
                write!(f, "{item}")?;
            }
            Ok(())
        }
    }
    Joined(items, separator)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn violations_are_counted_and_listed_within_bounds() {
        let v = Violations::new();
        assert!(v.lists_next());
        v.refused("stage").unwrap();
        let mut v = Violations::new();
        for i in 0..10 {
            v.push(format_args!("violation {i}"));
        }
        assert_eq!(v.len(), 10);
        assert!(!v.lists_next());
        assert_eq!(v.listed(), ["violation 0", "violation 1", "violation 2"]);
        assert_eq!(
            v.refused("stage").unwrap_err(),
            "stage: violation 0; violation 1; violation 2 (and 7 more)"
        );
        let mut v = Violations::new();
        v.push(format_args!("one"));
        v.stop();
        assert_eq!(v.refused("stage").unwrap_err(), "stage: one");
        let mut v = Violations::new();
        for _ in 0..4 {
            v.push(format_args!("x"));
        }
        v.stop();
        assert_eq!(
            v.refused("stage").unwrap_err(),
            "stage: x; x; x (and at least 1 more)"
        );
    }

    /// A violation that is not listed is not formatted.
    #[test]
    fn unlisted_violations_are_not_formatted() {
        struct Panics;
        impl fmt::Display for Panics {
            fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
                panic!("formatted")
            }
        }
        let mut v = Violations::new();
        for _ in 0..MAX_LISTED {
            v.push(format_args!("x"));
        }
        v.push(format_args!("{}", Panics));
        assert_eq!(v.len(), MAX_LISTED + 1);
    }

    /// Formatting stops at the cut: a value that would write forever is
    /// cut after [`MAX_MESSAGE_BYTES`].
    #[test]
    fn messages_are_cut_while_formatted() {
        struct Endless;
        impl fmt::Display for Endless {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                loop {
                    f.write_str("é")?;
                }
            }
        }
        let m = bounded(format_args!("{Endless}"));
        assert!(m.ends_with("..."), "{m}");
        assert!(m.len() <= MAX_MESSAGE_BYTES + 3, "{}", m.len());
        assert!(m.len() >= MAX_MESSAGE_BYTES - 1, "{}", m.len());
        assert_eq!(bounded(format_args!("short")), "short");
    }

    #[test]
    fn quoting() {
        assert_eq!(Q("api.example.com").to_string(), "api.example.com");
        assert_eq!(format!("{:?}", Q("a\"b")), r#""a\"b""#);
        let long = format!("{}é{}", "a".repeat(127), "b".repeat(1000));
        assert_eq!(
            Q(&long).to_string(),
            format!("{}...(1129 bytes)", "a".repeat(127))
        );
        assert_eq!(
            format!("{:?}", Q(&long)),
            format!("\"{}\"...(1129 bytes)", "a".repeat(127))
        );
        let exact = "x".repeat(MAX_QUOTED_BYTES);
        assert_eq!(Q(&exact).to_string(), exact);
        assert_eq!(joined(&[1, 2, 3], ",").to_string(), "1,2,3");
        assert_eq!(joined::<u32>(&[], ",").to_string(), "");
    }
}
