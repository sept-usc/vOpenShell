// SPDX-License-Identifier: Apache-2.0

//! Times as the collateral cache and `inspect-evidence --at` write them.

/// Days since 1970-01-01 to (year, month, day), proleptic Gregorian
/// (H. Hinnant's `civil_from_days`).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Unix seconds as `YYYY-MM-DDTHH:MM:SSZ` (UTC, no locale).
pub fn format_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem / 60) % 60,
        rem % 60
    )
}

/// Parses a time for `--at`: unix seconds, or RFC 3339
/// (`YYYY-MM-DDTHH:MM:SS[.fraction](Z|+HH:MM|-HH:MM)`; a fraction is
/// truncated). Refuses anything else, and times before 1970.
pub fn parse_time(s: &str) -> anyhow::Result<u64> {
    let s = s.trim();
    if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
        return s
            .parse()
            .map_err(|_| anyhow::anyhow!("time {s:?} is out of range"));
    }
    let bad = || anyhow::anyhow!("time must be unix seconds or RFC 3339 (got {s:?})");
    // RFC 3339 permits leap seconds; this interface has always refused
    // them. Keep that narrower grammar before using time's date parser.
    let seconds = s.as_bytes().get(17..19).ok_or_else(bad)?;
    anyhow::ensure!(
        seconds.iter().all(u8::is_ascii_digit) && seconds < b"60".as_slice(),
        bad()
    );
    let parsed = time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339)
        .map_err(|_| bad())?;
    u64::try_from(parsed.unix_timestamp()).map_err(|_| anyhow::anyhow!("time {s:?} is before 1970"))
}
