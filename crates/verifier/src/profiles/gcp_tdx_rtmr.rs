// SPDX-License-Identifier: Apache-2.0

//! The RTMR claims of the `gcp-tdx` profile, made only when the release
//! manifest carries RTMR references ([`crate::input::TdxMode::TdAndVtpm`]
//! and [`crate::input::TdxMode::Td`]):
//!
//! - `boot.tdx_rtmr0` (P4): RTMR0 equals one candidate of the RTMR0
//!   template ([`rtmr0_candidates`]: every host entry of the manifest and
//!   of the local policy, with each of its ACPI triples), and the quote's
//!   TD attributes and XFAM equal that host's. With a CC event log that
//!   replays to RTMR0, a FAIL locates the difference: in the release's
//!   events (the CFV, Secure Boot), or in the host's (printed as a host
//!   entry to review).
//! - `boot.tdx_rtmr1` and `boot.tdx_rtmr2` (S1): equal the manifest's
//!   predicted values. A mismatch lists that register's events of the CC
//!   event log, if one was sent.
//! - `boot.tdx_rtmr3` (S1): all zero, and the CC event log, if sent, has
//!   no RTMR3 event.
//! - `boot.tdx_ccel` (P4, never required): the CC event log replays to
//!   RTMR0..3; INFO without a log, FAIL with one that does not parse or
//!   does not replay.
//! - `platform.tdx.mrowner` (P3): MROWNER equals the value Google's host
//!   sets for the expected instance ([`GceInstance::mrowner`]): the local
//!   policy's, and the one a verified AK certificate names. Every
//!   expectation must hold; with none it is INFO.
//!
//! Status rules, those of `boot.tdx_mrtd`: a quote that does not parse
//! leaves a claim NOT CHECKED (`platform.tdx` FAILs then); a value that
//! differs (or an all-zero reference) FAILs whether or not the quote
//! verified, since an unverified quote that claims another value is no
//! pass either way; a match PASSes only with a verified quote, and is NOT
//! CHECKED otherwise.
//!
//! The CC event log is unauthenticated: only its digests and their
//! positions are used, and only after its replay equals the quoted
//! register. Its event data is shown, never decided on.

use subtle::ConstantTimeEq;
use vopenshell_protocol::canonical::to_canonical_vec;
use vopenshell_protocol::ccel::{Ccel, RTMR_COUNT, SHA384_LEN};
use vopenshell_protocol::claims::roots;
use vopenshell_protocol::manifest::{
    MAX_RTMR0_CANDIDATES, Rtmr0Reference, TdxHostReference, TdxRtmrReferences,
};
use vopenshell_protocol::{Claim, ClaimStatus, Digest48, GceInstance, sha384};

use crate::claim_ids::{self as ids, assumptions};
use crate::error::VerifyError;
use crate::evidence::gce::GceInstanceIdentity;
use crate::evidence::tdx::{TdQuoteBody, TdxClaims, td_attributes_text};

/// A SHA-384 register value or digest.
pub type Rtmr = [u8; SHA384_LEN];

/// The fewest RTMR0 events the template has: the TD HOB, the CFV, five
/// Secure Boot variables, the separator, three ACPI tables, one boot
/// variable and the db authority.
pub const MIN_RTMR0_EVENTS: usize = 13;

/// Most events of one register a claim detail lists.
const MAX_LISTED_EVENTS: usize = 64;

/// The Secure Boot variables of [`Rtmr0Reference::secure_boot`], in order.
const SECURE_BOOT_NAMES: [&str; 5] = ["SecureBoot", "PK", "KEK", "db", "dbx"];

/// Where an RTMR0 host entry comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HostSource {
    /// The release manifest (`tdx.rtmr0.hosts`).
    Manifest,
    /// The local policy (`--tdx-host-reference`).
    Local,
}

impl HostSource {
    /// `manifest` or `local`.
    pub fn as_str(self) -> &'static str {
        match self {
            HostSource::Manifest => "manifest",
            HostSource::Local => "local",
        }
    }
}

/// The digest of RTMR0's EV_SEPARATOR event: SHA-384 of four zero bytes.
pub fn separator_digest() -> Rtmr {
    sha384(&[0; 4]).0
}

/// A register extended with `digests` in order, from 48 zero bytes.
pub fn replay(digests: &[Rtmr]) -> Rtmr {
    digests.iter().fold([0u8; SHA384_LEN], |rtmr, d| {
        let mut buf = [0u8; 2 * SHA384_LEN];
        buf[..SHA384_LEN].copy_from_slice(&rtmr);
        buf[SHA384_LEN..].copy_from_slice(d);
        sha384(&buf).0
    })
}

/// The digests of RTMR0's events (EV_NO_ACTION excluded) for `host` with
/// its ACPI triple `acpi_index`, in log order: the TD HOB, the CFV, the
/// five Secure Boot variables, the separator, the ACPI triple, the boot
/// variables and the db authority. `None` if the host has no such triple.
pub fn rtmr0_template(
    rtmr0: &Rtmr0Reference,
    host: &TdxHostReference,
    acpi_index: usize,
) -> Option<Vec<Rtmr>> {
    let acpi = host.acpi.get(acpi_index)?;
    let mut t = Vec::with_capacity(MIN_RTMR0_EVENTS - 1 + host.boot_variables.len());
    t.push(host.td_hob.0);
    t.push(rtmr0.cfv.0);
    t.extend(rtmr0.secure_boot.iter().map(|d| d.0));
    t.push(separator_digest());
    t.extend(acpi.iter().map(|d| d.0));
    t.extend(host.boot_variables.iter().map(|d| d.0));
    t.push(rtmr0.db_authority.0);
    Some(t)
}

/// One RTMR0 candidate: a host entry with one of its ACPI triples.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rtmr0Candidate<'a> {
    /// The host entry.
    pub host: &'a TdxHostReference,
    /// Where it comes from.
    pub source: HostSource,
    /// The index of its ACPI triple.
    pub acpi_index: usize,
    /// The RTMR0 its template gives.
    pub rtmr0: Rtmr,
}

/// Every RTMR0 candidate: the manifest's hosts, then the local ones, each
/// with its ACPI triples in order. A set that passed
/// [`vopenshell_protocol::manifest::validate_tdx_hosts`] gives at most
/// [`MAX_RTMR0_CANDIDATES`]; a larger set (a report author's, read before
/// anything validates it) gives none, so no caller builds more templates
/// than a valid set has, and nothing matches.
pub fn rtmr0_candidates<'a>(
    rtmr0: &'a Rtmr0Reference,
    local: &'a [TdxHostReference],
) -> Vec<Rtmr0Candidate<'a>> {
    let count = rtmr0
        .hosts
        .iter()
        .chain(local.iter())
        .fold(0usize, |n, h| n.saturating_add(h.acpi.len()));
    if count > MAX_RTMR0_CANDIDATES {
        return Vec::new();
    }
    let hosts = rtmr0
        .hosts
        .iter()
        .map(|h| (h, HostSource::Manifest))
        .chain(local.iter().map(|h| (h, HostSource::Local)));
    let mut out = Vec::new();
    for (host, source) in hosts {
        for acpi_index in 0..host.acpi.len() {
            if let Some(t) = rtmr0_template(rtmr0, host, acpi_index) {
                out.push(Rtmr0Candidate {
                    host,
                    source,
                    acpi_index,
                    rtmr0: replay(&t),
                });
            }
        }
    }
    out
}

/// The first candidate that the quote's RTMR0, TD attributes and XFAM all
/// match (the host `boot.tdx_rtmr0` passes with), if any.
pub fn rtmr0_match<'a>(
    candidates: &[Rtmr0Candidate<'a>],
    rtmr0: &Rtmr,
    td_attributes: u64,
    xfam: u64,
) -> Option<Rtmr0Candidate<'a>> {
    candidates
        .iter()
        .find(|c| {
            bool::from(c.rtmr0.ct_eq(rtmr0))
                && c.host.td_attributes.0 == td_attributes
                && c.host.xfam.0 == xfam
        })
        .cloned()
}

/// What the RTMR claims read.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RtmrInput<'a> {
    /// The manifest's RTMR references.
    pub references: TdxRtmrReferences<'a>,
    /// The local policy's host entries (checked with the manifest's).
    pub local_hosts: &'a [TdxHostReference],
    /// The quote's TD report body, or why the quote does not parse.
    pub body: Result<&'a TdQuoteBody, &'a str>,
    /// The quote's verification.
    pub verified: &'a Result<TdxClaims, VerifyError>,
    /// The CC event log: `None` if the evidence has none, or why it does
    /// not parse.
    pub ccel: Option<Result<&'a Ccel, &'a str>>,
}

impl RtmrInput<'_> {
    /// `" (the quote itself was not verified: <why>)"`, or nothing.
    fn unverified(&self) -> String {
        match self.verified {
            Ok(_) => String::new(),
            Err(e) => format!(" (the quote itself was not verified: {e})"),
        }
    }

    /// The parsed log, if one was sent and parses.
    fn log(&self) -> Option<&Ccel> {
        self.ccel.and_then(|c| c.ok())
    }
}

fn eq(a: &Rtmr, b: &Rtmr) -> bool {
    bool::from(a.ct_eq(b))
}

fn hex48(v: &Rtmr) -> String {
    hex::encode(v)
}

fn quote_does_not_parse(id: &str, title: &str, why: &str) -> Claim {
    Claim::not_checked(id, title, format!("the TDX quote does not parse: {why}"))
}

/// The events of RTMR `rtmr` in `log`, for a claim detail: whether the log
/// replays to the quoted value, then each event (description and digest).
fn log_listing(log: &Ccel, rtmr: usize, quoted: &Rtmr) -> String {
    let events: Vec<_> = log
        .events()
        .iter()
        .filter(|e| e.rtmr() == Some(rtmr))
        .collect();
    let mut lines: Vec<String> = events
        .iter()
        .take(MAX_LISTED_EVENTS)
        .enumerate()
        .map(|(k, e)| format!("{}. {} {}", k + 1, log.describe(e), hex48(&e.digest)))
        .collect();
    if events.len() > MAX_LISTED_EVENTS {
        lines.push(format!("and {} more", events.len() - MAX_LISTED_EVENTS));
    }
    let head = if eq(&log.replay()[rtmr], quoted) {
        format!(
            "the CC event log replays to the quoted RTMR{rtmr} (its event data is unauthenticated, shown only); its {} RTMR{rtmr} event(s)",
            events.len()
        )
    } else {
        format!(
            "the CC event log does not replay to the quoted RTMR{rtmr}, so its {} RTMR{rtmr} event(s) prove nothing (shown only)",
            events.len()
        )
    };
    if lines.is_empty() {
        format!("; {head}")
    } else {
        format!("; {head}: {}", lines.join("; "))
    }
}

const RTMR1_TITLE: &str = "TDX RTMR1 (the boot path: the boot disk's GPT, the UKI and ExitBootServices) equals the release manifest";
const RTMR2_TITLE: &str = "TDX RTMR2 (the UKI sections systemd-stub measures, the kernel command line with the dm-verity root among them) equals the release manifest";
const RTMR3_TITLE: &str = "TDX RTMR3 is zero: nothing was extended into it";
const RTMR0_TITLE: &str = "TDX RTMR0 and the TD configuration match a recorded host";
const CCEL_TITLE: &str = "The CC event log replays to the quote's RTMR0 to RTMR3";
const MROWNER_TITLE: &str = "TDX MROWNER names the expected GCE instance";

/// `boot.tdx_rtmr1` (`rtmr` 1) or `boot.tdx_rtmr2` (`rtmr` 2): equality
/// with the manifest's predicted value.
pub(crate) fn rtmr12_claim(input: &RtmrInput<'_>, rtmr: usize) -> Claim {
    let (id, title, reference) = match rtmr {
        1 => (ids::BOOT_TDX_RTMR1, RTMR1_TITLE, input.references.rtmr1),
        _ => (ids::BOOT_TDX_RTMR2, RTMR2_TITLE, input.references.rtmr2),
    };
    let unverified = input.unverified();
    let claim = if reference == Digest48::ZERO {
        let quoted = match input.body {
            Ok(b) => format!("; the quote's RTMR{rtmr} is {}", hex48(&b.rtmr[rtmr])),
            Err(_) => String::new(),
        };
        Claim::fail(
            id,
            title,
            format!(
                "the release manifest's RTMR{rtmr} reference is all zero, which is no prediction{quoted}{unverified}"
            ),
        )
    } else {
        match input.body {
            Err(e) => quote_does_not_parse(id, title, e),
            Ok(b) if !eq(&b.rtmr[rtmr], &reference.0) => Claim::fail(
                id,
                title,
                format!(
                    "RTMR{rtmr} {} differs from the manifest's predicted {reference}{unverified}{}",
                    hex48(&b.rtmr[rtmr]),
                    input
                        .log()
                        .map(|log| log_listing(log, rtmr, &b.rtmr[rtmr]))
                        .unwrap_or_default()
                ),
            ),
            Ok(b) => match input.verified {
                Ok(_) => Claim::pass(
                    id,
                    title,
                    format!(
                        "RTMR{rtmr} {} equals the manifest's predicted value",
                        hex48(&b.rtmr[rtmr])
                    ),
                ),
                Err(e) => Claim::not_checked(
                    id,
                    title,
                    format!(
                        "RTMR{rtmr} equals the manifest's predicted value, but the TDX quote was not verified: {e}"
                    ),
                ),
            },
        }
    };
    claim
        .with_roots(&[roots::HW, roots::PUB])
        .with_assumptions(&[assumptions::RTMR_PREDICTED])
}

/// `boot.tdx_rtmr3`: all zero (Linux 6.12 cannot extend an RTMR), and no
/// RTMR3 event in the CC event log.
pub(crate) fn rtmr3_claim(input: &RtmrInput<'_>) -> Claim {
    let id = ids::BOOT_TDX_RTMR3;
    let title = RTMR3_TITLE;
    let unverified = input.unverified();
    let claim = match input.body {
        Err(e) => quote_does_not_parse(id, title, e),
        Ok(b) => {
            let zero = [0u8; SHA384_LEN];
            let logged = input
                .log()
                .map(|log| log.mr_digests(3).len())
                .unwrap_or_default();
            if !eq(&b.rtmr[3], &zero) {
                Claim::fail(
                    id,
                    title,
                    format!(
                        "RTMR3 is {}, not zero: something extended it after the firmware handed over{unverified}{}",
                        hex48(&b.rtmr[3]),
                        input
                            .log()
                            .map(|log| log_listing(log, 3, &b.rtmr[3]))
                            .unwrap_or_default()
                    ),
                )
            } else if logged > 0 {
                Claim::fail(
                    id,
                    title,
                    format!(
                        "RTMR3 is zero, but the CC event log has {logged} RTMR3 event(s), which no zero RTMR3 can hold{unverified}{}",
                        input
                            .log()
                            .map(|log| log_listing(log, 3, &b.rtmr[3]))
                            .unwrap_or_default()
                    ),
                )
            } else {
                let log_note = if input.log().is_some() {
                    "; the CC event log has no RTMR3 event"
                } else {
                    ""
                };
                match input.verified {
                    Ok(_) => Claim::pass(id, title, format!("RTMR3 is all zero{log_note}")),
                    Err(e) => Claim::not_checked(
                        id,
                        title,
                        format!("RTMR3 is all zero, but the TDX quote was not verified: {e}"),
                    ),
                }
            }
        }
    };
    claim
        .with_roots(&[roots::HW, roots::PUB])
        .with_assumptions(&[assumptions::RTMR_PREDICTED])
}

/// `boot.tdx_ccel`: the CC event log, if sent, parses and replays to the
/// quote's RTMR0 to RTMR3.
pub(crate) fn ccel_claim(input: &RtmrInput<'_>) -> Claim {
    let id = ids::BOOT_TDX_CCEL;
    let title = CCEL_TITLE;
    let claim = match input.ccel {
        None => Claim::new(
            id,
            title,
            ClaimStatus::Info,
            "no CC event log in the evidence (it is sent only when the client asks for it); the RTMRs are appraised from the quote alone",
        ),
        Some(Err(e)) => Claim::fail(id, title, format!("the CC event log does not parse: {e}")),
        Some(Ok(log)) => match input.body {
            Err(e) => Claim::not_checked(
                id,
                title,
                format!(
                    "the CC event log parses ({} events), but the TDX quote does not parse: {e}",
                    log.events().len()
                ),
            ),
            Ok(b) => {
                let replayed = log.replay();
                let differing: Vec<String> = (0..RTMR_COUNT)
                    .filter(|&i| !eq(&replayed[i], &b.rtmr[i]))
                    .map(|i| {
                        format!(
                            "RTMR{i} (log {}, quote {})",
                            hex48(&replayed[i]),
                            hex48(&b.rtmr[i])
                        )
                    })
                    .collect();
                let per_rtmr: Vec<String> = (0..RTMR_COUNT)
                    .map(|i| log.mr_digests(i).len().to_string())
                    .collect();
                if !differing.is_empty() {
                    Claim::fail(
                        id,
                        title,
                        format!(
                            "the CC event log's replay differs from the quote's {}{}",
                            differing.join(", "),
                            input.unverified()
                        ),
                    )
                } else {
                    match input.verified {
                        Ok(_) => Claim::pass(
                            id,
                            title,
                            format!(
                                "{} events ({} extending RTMR0 to RTMR3) replay to the quoted RTMR0 to RTMR3; the RTMR claims appraise the registers, the log only explains them",
                                log.events().len(),
                                per_rtmr.join(", ")
                            ),
                        ),
                        Err(e) => Claim::not_checked(
                            id,
                            title,
                            format!(
                                "the CC event log replays to the quote's RTMRs, but the TDX quote was not verified: {e}"
                            ),
                        ),
                    }
                }
            }
        },
    };
    claim.with_roots(&[roots::HW])
}

/// Where the RTMR0 events of `log` (which replays to the quoted RTMR0)
/// leave the template: the release's events (the CFV, Secure Boot, the
/// separator), else the host's, printed as a host entry to review.
fn locate_rtmr0_difference(
    log: &Ccel,
    refs: &TdxRtmrReferences<'_>,
    candidates: &[Rtmr0Candidate<'_>],
    body: &TdQuoteBody,
) -> String {
    let d = log.mr_digests(0);
    let n = d.len();
    if n < MIN_RTMR0_EVENTS {
        return format!(
            "the CC event log's RTMR0 has {n} event(s); the template has at least {MIN_RTMR0_EVENTS} (the TD HOB, the CFV, five Secure Boot variables, the separator, three ACPI tables, a boot variable and the db authority)"
        );
    }
    let r = refs.rtmr0;
    let mut release = Vec::new();
    if !eq(&d[1], &r.cfv.0) {
        release.push(format!(
            "the CFV (RTMR0 event 2) differs: not the TDVF {}",
            refs.firmware_sha384
        ));
    }
    let mut secure_boot: Vec<String> = (0..SECURE_BOOT_NAMES.len())
        .filter(|&i| !eq(&d[2 + i], &r.secure_boot[i].0))
        .map(|i| format!("{} (RTMR0 event {})", SECURE_BOOT_NAMES[i], 3 + i))
        .collect();
    if !eq(&d[n - 1], &r.db_authority.0) {
        secure_boot.push(format!("the db authority (RTMR0 event {n}, the last)"));
    }
    if !secure_boot.is_empty() {
        release.push(format!(
            "Secure Boot state or databases differ from the release: {}",
            secure_boot.join(", ")
        ));
    }
    if !eq(&d[7], &separator_digest()) {
        release.push("the separator (RTMR0 event 8) differs".into());
    }
    if !release.is_empty() {
        return format!(
            "the CC event log locates the difference in the release's events: {}",
            release.join("; ")
        );
    }
    let hob = d[0];
    let acpi = [d[8], d[9], d[10]];
    let variables = &d[11..n - 1];
    let mut hosts: Vec<(&TdxHostReference, HostSource)> = Vec::new();
    for c in candidates {
        if !hosts
            .iter()
            .any(|(h, s)| *s == c.source && h.label == c.host.label)
        {
            hosts.push((c.host, c.source));
        }
    }
    let per_host: Vec<String> = hosts
        .iter()
        .map(|(h, source)| {
            let mut differ = Vec::new();
            if !eq(&h.td_hob.0, &hob) {
                differ.push("the TD HOB");
            }
            if !h
                .acpi
                .iter()
                .any(|t| t.iter().zip(&acpi).all(|(a, b)| eq(&a.0, b)))
            {
                differ.push("the ACPI tables (no recorded variant)");
            }
            let same_variables = h.boot_variables.len() == variables.len()
                && h.boot_variables
                    .iter()
                    .zip(variables)
                    .all(|(a, b)| eq(&a.0, b));
            if !same_variables {
                differ.push("the boot variables");
            }
            let what = if differ.is_empty() {
                "no host-supplied event differs".to_string()
            } else {
                format!("{} differ", differ.join(", "))
            };
            format!("host {} ({}): {what}", h.label, source.as_str())
        })
        .collect();
    let entry = TdxHostReference {
        label: "unreviewed".into(),
        td_hob: Digest48(hob),
        acpi: vec![acpi.map(Digest48)],
        boot_variables: variables.iter().copied().map(Digest48).collect(),
        td_attributes: body.td_attributes.into(),
        xfam: body.xfam.into(),
    };
    let entry = to_canonical_vec(&entry)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_default();
    format!(
        "the release's events match, and the CC event log locates the difference in the host-supplied events: {}; as a host entry to review (unauthenticated beyond the replay): {entry}",
        per_host.join("; ")
    )
}

/// `boot.tdx_rtmr0`: RTMR0 is a candidate of the template, and the quote's
/// TD attributes and XFAM are that host's.
pub(crate) fn rtmr0_claim(input: &RtmrInput<'_>) -> Claim {
    let id = ids::BOOT_TDX_RTMR0;
    let title = RTMR0_TITLE;
    let refs = &input.references;
    let unverified = input.unverified();
    let claim = match input.body {
        Err(e) => quote_does_not_parse(id, title, e),
        Ok(b) => {
            let candidates = rtmr0_candidates(refs.rtmr0, input.local_hosts);
            let quoted = &b.rtmr[0];
            let hits: Vec<&Rtmr0Candidate<'_>> =
                candidates.iter().filter(|c| eq(&c.rtmr0, quoted)).collect();
            if hits.is_empty() {
                let mut labels: Vec<String> = Vec::new();
                for c in &candidates {
                    let l = format!("{} ({})", c.host.label, c.source.as_str());
                    if !labels.contains(&l) {
                        labels.push(l);
                    }
                }
                let located = match input.ccel {
                    None => "no CC event log in the evidence to locate the difference".to_string(),
                    Some(Err(_)) => {
                        "the CC event log does not parse, so it cannot locate the difference"
                            .to_string()
                    }
                    Some(Ok(log)) if !eq(&log.replay()[0], quoted) => {
                        "the CC event log does not replay to the quoted RTMR0, so it cannot locate the difference".to_string()
                    }
                    Some(Ok(log)) => locate_rtmr0_difference(log, refs, &candidates, b),
                };
                Claim::fail(
                    id,
                    title,
                    format!(
                        "RTMR0 {} matches none of the {} candidate(s) of the recorded hosts {}{unverified}; {located}",
                        hex48(quoted),
                        candidates.len(),
                        labels.join(", ")
                    ),
                )
            } else if let Some(c) = hits
                .iter()
                .find(|c| c.host.td_attributes.0 == b.td_attributes && c.host.xfam.0 == b.xfam)
            {
                let which = format!(
                    "host {} ({}), ACPI variant {}",
                    c.host.label,
                    c.source.as_str(),
                    c.acpi_index
                );
                match input.verified {
                    Ok(_) => Claim::pass(
                        id,
                        title,
                        format!(
                            "RTMR0 {} is the template of {which}: the host's TD HOB, ACPI tables and boot variables with the CFV of Google's TDVF {} and the release's Secure Boot events; TD attributes {} and XFAM 0x{:016x} are the host's",
                            hex48(quoted),
                            refs.firmware_sha384,
                            td_attributes_text(b.td_attributes),
                            b.xfam
                        ),
                    ),
                    Err(e) => Claim::not_checked(
                        id,
                        title,
                        format!(
                            "RTMR0 and the TD configuration match {which}, but the TDX quote was not verified: {e}"
                        ),
                    ),
                }
            } else {
                let c = hits[0];
                let mut differ = Vec::new();
                if c.host.td_attributes.0 != b.td_attributes {
                    differ.push(format!(
                        "TD attributes {} (the host's {})",
                        td_attributes_text(b.td_attributes),
                        td_attributes_text(c.host.td_attributes.0)
                    ));
                }
                if c.host.xfam.0 != b.xfam {
                    differ.push(format!(
                        "XFAM 0x{:016x} (the host's 0x{:016x})",
                        b.xfam, c.host.xfam.0
                    ));
                }
                Claim::fail(
                    id,
                    title,
                    format!(
                        "RTMR0 {} matches host {} ({}), ACPI variant {}, but the TD configuration the host chose is not the recorded one: {}{unverified}",
                        hex48(quoted),
                        c.host.label,
                        c.source.as_str(),
                        c.acpi_index,
                        differ.join("; ")
                    ),
                )
            }
        }
    };
    claim
        .with_roots(&[roots::HW, roots::PUB])
        .with_assumptions(&[
            assumptions::FIRMWARE_COMPUTED,
            assumptions::RTMR_PREDICTED,
            assumptions::RTMR0_HOSTS,
        ])
}

/// `platform.tdx.mrowner`: MROWNER names every expected instance (the
/// local policy's, and the one a verified AK certificate names); INFO with
/// no expectation.
pub(crate) fn mrowner_claim(
    body: Result<&TdQuoteBody, &str>,
    verified: &Result<TdxClaims, VerifyError>,
    expected: Option<&GceInstance>,
    ak: Option<&GceInstanceIdentity>,
) -> Claim {
    let id = ids::PLATFORM_TDX_MROWNER;
    let title = MROWNER_TITLE;
    let mut expectations: Vec<(&str, GceInstance)> = Vec::new();
    if let Some(e) = expected {
        expectations.push(("your expected instance", e.clone()));
    }
    if let Some(a) = ak {
        expectations.push((
            "the instance the AK certificate names",
            GceInstance {
                project_number: a.project_number,
                zone: a.zone.clone(),
                instance_id: a.instance_id,
            },
        ));
    }
    let claim = if expectations.is_empty() {
        let detail = match body {
            Ok(b) => format!(
                "MROWNER {} (set by the host) is not compared: no expected instance (--expect-gce-instance), and no verified AK certificate names one",
                hex48(&b.mr_owner)
            ),
            Err(e) => format!("no expected instance, and the TDX quote does not parse: {e}"),
        };
        Claim::new(id, title, ClaimStatus::Info, detail)
    } else {
        match body {
            Err(e) => quote_does_not_parse(id, title, e),
            Ok(b) => {
                let mut good = Vec::new();
                let mut bad = Vec::new();
                let mut json = String::new();
                for (source, instance) in &expectations {
                    match instance
                        .mrowner()
                        .and_then(|m| instance.mrowner_json().map(|j| (m, j)))
                    {
                        Err(e) => bad.push(format!("{source} {instance}, which is invalid: {e}")),
                        Ok((m, j)) if eq(&m.0, &b.mr_owner) => {
                            good.push(format!("{source} {instance}"));
                            json = j;
                        }
                        Ok((m, j)) => bad.push(format!(
                            "{source} {instance}, whose MROWNER is {m} (SHA-384 of {j})"
                        )),
                    }
                }
                let quoted = hex48(&b.mr_owner);
                if !bad.is_empty() {
                    let unverified = match verified {
                        Ok(_) => String::new(),
                        Err(e) => format!(" (the quote itself was not verified: {e})"),
                    };
                    Claim::fail(
                        id,
                        title,
                        format!(
                            "MROWNER {quoted} does not name {}{unverified}",
                            bad.join("; nor ")
                        ),
                    )
                } else {
                    match verified {
                        Ok(_) => Claim::pass(
                            id,
                            title,
                            format!(
                                "MROWNER {quoted} = SHA-384 of {json}: {}; Google's host sets it",
                                good.join(" and ")
                            ),
                        ),
                        Err(e) => Claim::not_checked(
                            id,
                            title,
                            format!(
                                "MROWNER names {}, but the TDX quote was not verified: {e}",
                                good.join(" and ")
                            ),
                        ),
                    }
                }
            }
        }
    };
    claim
        .with_roots(&[roots::HW, roots::PRB])
        .with_assumptions(&[assumptions::MROWNER_HOST])
}

#[cfg(test)]
mod tests {
    use super::*;
    use vopenshell_protocol::ccel::{
        EV_EFI_HANDOFF_TABLES2, EV_EFI_PLATFORM_FIRMWARE_BLOB2, EV_EFI_VARIABLE_AUTHORITY,
        EV_EFI_VARIABLE_BOOT, EV_EFI_VARIABLE_DRIVER_CONFIG, EV_PLATFORM_CONFIG_FLAGS,
        EV_SEPARATOR, LogEvent, encode, parse,
    };

    fn d(label: &str) -> Digest48 {
        sha384(label.as_bytes())
    }

    fn host(label: &str, acpi: usize) -> TdxHostReference {
        TdxHostReference {
            label: label.into(),
            td_hob: d(&format!("{label}.hob")),
            acpi: (0..acpi)
                .map(|k| [0, 1, 2].map(|j| d(&format!("{label}.acpi{k}.{j}"))))
                .collect(),
            boot_variables: (0..3).map(|i| d(&format!("{label}.var{i}"))).collect(),
            td_attributes: 0x1000_0000.into(),
            xfam: 0x6_02e7.into(),
        }
    }

    fn reference(hosts: Vec<TdxHostReference>) -> Rtmr0Reference {
        Rtmr0Reference {
            cfv: d("cfv"),
            secure_boot: [0, 1, 2, 3, 4].map(|i| d(&format!("sb{i}"))),
            db_authority: d("authority"),
            hosts,
        }
    }

    /// The template, the replay and the candidates agree with an
    /// independent chain; the separator is SHA-384 of four zero bytes.
    #[test]
    fn template_and_candidates() {
        assert_eq!(
            hex::encode(separator_digest()),
            "394341b7182cd227c5c6b07ef8000cdfd86136c4292b8e576573ad7ed9ae41019f5818b4b971c9effc60e1ad9f1289f0"
        );
        assert_eq!(replay(&[]), [0; 48]);
        let r = reference(vec![host("a", 2), host("b", 1)]);
        let t = rtmr0_template(&r, &r.hosts[0], 1).unwrap();
        assert_eq!(t.len(), 15);
        assert_eq!(t[0], r.hosts[0].td_hob.0);
        assert_eq!(t[1], r.cfv.0);
        assert_eq!(t[7], separator_digest());
        assert_eq!(t[8], r.hosts[0].acpi[1][0].0);
        assert_eq!(t[14], r.db_authority.0);
        assert!(rtmr0_template(&r, &r.hosts[0], 2).is_none());
        let mut chain = [0u8; 48];
        for x in &t {
            chain = sha384(&[chain.as_slice(), x.as_slice()].concat()).0;
        }
        assert_eq!(replay(&t), chain);
        let local = [host("c", 1)];
        let c = rtmr0_candidates(&r, &local);
        let got: Vec<(&str, HostSource, usize)> = c
            .iter()
            .map(|c| (c.host.label.as_str(), c.source, c.acpi_index))
            .collect();
        assert_eq!(
            got,
            [
                ("a", HostSource::Manifest, 0),
                ("a", HostSource::Manifest, 1),
                ("b", HostSource::Manifest, 0),
                ("c", HostSource::Local, 0)
            ]
        );
        assert_eq!(c[1].rtmr0, chain);
        // The match needs the TD configuration too.
        let m = rtmr0_match(&c, &chain, 0x1000_0000, 0x6_02e7).unwrap();
        assert_eq!((m.host.label.as_str(), m.acpi_index), ("a", 1));
        assert!(rtmr0_match(&c, &chain, 0x5000_0000, 0x6_02e7).is_none());
        assert!(rtmr0_match(&c, &chain, 0x1000_0000, 0x2e7).is_none());
        assert!(rtmr0_match(&c, &[1; 48], 0x1000_0000, 0x6_02e7).is_none());
    }

    /// More than MAX_RTMR0_CANDIDATES candidates (a report author's set,
    /// read before anything validates it) give none, at once: the work
    /// stays bounded by a valid set's size. Exactly the limit gives all.
    #[test]
    fn candidates_are_bounded() {
        let r = reference((0..32).map(|i| host(&format!("m{i}"), 2)).collect());
        assert_eq!(rtmr0_candidates(&r, &[]).len(), MAX_RTMR0_CANDIDATES);
        assert!(rtmr0_candidates(&r, &[host("extra", 1)]).is_empty());
        let big = reference((0..300).map(|i| host(&format!("h{i}"), 10)).collect());
        let local: Vec<TdxHostReference> = (0..300).map(|i| host(&format!("l{i}"), 10)).collect();
        let started = std::time::Instant::now();
        assert!(rtmr0_candidates(&big, &local).is_empty());
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "{:?}",
            started.elapsed()
        );
    }

    fn body(rtmrs: [Rtmr; 4]) -> TdQuoteBody {
        TdQuoteBody {
            tee_tcb_svn: [0; 16],
            mr_seam: [0; 48],
            mr_signer_seam: [0; 48],
            seam_attributes: [0; 8],
            td_attributes: 0x1000_0000,
            xfam: 0x6_02e7,
            mr_td: [0; 48],
            mr_config_id: [0; 48],
            mr_owner: [0; 48],
            mr_owner_config: [0; 48],
            rtmr: rtmrs,
            report_data: [0; 64],
        }
    }

    /// The claim rules on a parsed body without a verified quote: a
    /// difference and an all-zero reference FAIL, a match is NOT CHECKED,
    /// and a quote that does not parse leaves every claim NOT CHECKED.
    #[test]
    fn unverified_quote_and_zero_references() {
        let r = reference(vec![host("a", 1)]);
        let rtmr0 = replay(&rtmr0_template(&r, &r.hosts[0], 0).unwrap());
        let refs = TdxRtmrReferences {
            firmware_sha384: d("fw"),
            rtmr1: d("rtmr1"),
            rtmr2: Digest48::ZERO,
            rtmr0: &r,
        };
        let verified: Result<TdxClaims, VerifyError> =
            Err(VerifyError::MissingCollateral("TCB info".into()));
        let b = body([rtmr0, d("rtmr1").0, d("other").0, [0; 48]]);
        let input = RtmrInput {
            references: refs,
            local_hosts: &[],
            body: Ok(&b),
            verified: &verified,
            ccel: None,
        };
        assert_eq!(rtmr0_claim(&input).status, ClaimStatus::NotChecked);
        assert_eq!(rtmr12_claim(&input, 1).status, ClaimStatus::NotChecked);
        let c = rtmr12_claim(&input, 2);
        assert_eq!(c.status, ClaimStatus::Fail, "{c:?}");
        assert!(c.detail.contains("reference is all zero"), "{}", c.detail);
        assert!(
            c.detail.contains("not verified: missing collateral"),
            "{}",
            c.detail
        );
        assert_eq!(rtmr3_claim(&input).status, ClaimStatus::NotChecked);
        assert_eq!(ccel_claim(&input).status, ClaimStatus::Info);
        // A non-zero RTMR3 FAILs even unverified.
        let b3 = body([rtmr0, d("rtmr1").0, d("other").0, [1; 48]]);
        let c = rtmr3_claim(&RtmrInput {
            body: Ok(&b3),
            ..input
        });
        assert_eq!(c.status, ClaimStatus::Fail);
        // Another RTMR1 FAILs even unverified.
        let c = rtmr12_claim(
            &RtmrInput {
                references: TdxRtmrReferences {
                    rtmr1: d("x"),
                    ..refs
                },
                ..input
            },
            1,
        );
        assert_eq!(c.status, ClaimStatus::Fail);
        assert!(c.detail.contains("differs from the manifest's predicted"));
        // The quote does not parse.
        let p = RtmrInput {
            body: Err("TDX: too short"),
            ..input
        };
        for c in [
            rtmr0_claim(&p),
            rtmr12_claim(&p, 1),
            rtmr3_claim(&p),
            mrowner_claim(Err("TDX: too short"), &verified, Some(&instance()), None),
        ] {
            assert_eq!(c.status, ClaimStatus::NotChecked, "{c:?}");
            assert!(c.detail.contains("does not parse"), "{c:?}");
        }
        // ... unless the reference is all zero.
        assert_eq!(rtmr12_claim(&p, 2).status, ClaimStatus::Fail);
        // A log with a quote that does not parse: NOT CHECKED, unless the
        // log itself does not parse.
        let log = parse(&encode(&[])).unwrap();
        let c = ccel_claim(&RtmrInput {
            ccel: Some(Ok(&log)),
            ..p
        });
        assert_eq!(c.status, ClaimStatus::NotChecked);
        let c = ccel_claim(&RtmrInput {
            ccel: Some(Err("bad")),
            ..p
        });
        assert_eq!(c.status, ClaimStatus::Fail);
    }

    fn instance() -> GceInstance {
        GceInstance {
            project_number: 472_298_266_701,
            zone: "us-central1-a".into(),
            instance_id: 5_112_158_352_635_638_038,
        }
    }

    /// MROWNER: every expectation must hold, an invalid expectation FAILs,
    /// and no expectation is INFO.
    #[test]
    fn mrowner_expectations() {
        let ok: Result<TdxClaims, VerifyError> = Err(VerifyError::Tdx("x".into()));
        let mut b = body([[0; 48]; 4]);
        b.mr_owner = instance().mrowner().unwrap().0;
        let ak = GceInstanceIdentity {
            zone: "us-central1-a".into(),
            project_number: 472_298_266_701,
            project_id: "p".into(),
            instance_id: 5_112_158_352_635_638_038,
            instance_name: "vm".into(),
            security_version: None,
            is_production: Some(true),
        };
        let c = mrowner_claim(Ok(&b), &ok, None, None);
        assert_eq!(c.status, ClaimStatus::Info);
        assert!(c.detail.contains("is not compared"), "{}", c.detail);
        // Matches, quote unverified: NOT CHECKED.
        let c = mrowner_claim(Ok(&b), &ok, Some(&instance()), Some(&ak));
        assert_eq!(c.status, ClaimStatus::NotChecked, "{c:?}");
        // The AK names another instance: FAIL, even with the policy's
        // expectation met.
        let other = GceInstanceIdentity {
            instance_id: 1,
            ..ak.clone()
        };
        let c = mrowner_claim(Ok(&b), &ok, Some(&instance()), Some(&other));
        assert_eq!(c.status, ClaimStatus::Fail, "{c:?}");
        assert!(
            c.detail
                .contains("the instance the AK certificate names 472298266701/us-central1-a/1"),
            "{}",
            c.detail
        );
        assert!(
            c.detail.contains(r#"SHA-384 of {"instanceId":1,"#),
            "{}",
            c.detail
        );
        // An invalid expectation (built in code) FAILs.
        let bad = GceInstance {
            zone: "US".into(),
            ..instance()
        };
        let c = mrowner_claim(Ok(&b), &ok, Some(&bad), None);
        assert_eq!(c.status, ClaimStatus::Fail);
        assert!(c.detail.contains("which is invalid"), "{}", c.detail);
        // Roots and assumption.
        assert_eq!(c.roots, [roots::HW, roots::PRB]);
        assert_eq!(c.assumptions, [assumptions::MROWNER_HOST]);
    }

    /// The location of an RTMR0 difference from a log that replays: the
    /// CFV, the Secure Boot slots, and the host slots with a host entry.
    #[test]
    fn rtmr0_difference_is_located() {
        let r = reference(vec![host("a", 1)]);
        let refs = TdxRtmrReferences {
            firmware_sha384: d("fw"),
            rtmr1: d("rtmr1"),
            rtmr2: d("rtmr2"),
            rtmr0: &r,
        };
        let log_of = |t: &[Rtmr]| {
            let types = |i: usize, n: usize| match i {
                0 => EV_EFI_HANDOFF_TABLES2,
                1 => EV_EFI_PLATFORM_FIRMWARE_BLOB2,
                2..=6 => EV_EFI_VARIABLE_DRIVER_CONFIG,
                7 => EV_SEPARATOR,
                8..=10 => EV_PLATFORM_CONFIG_FLAGS,
                i if i == n - 1 => EV_EFI_VARIABLE_AUTHORITY,
                _ => EV_EFI_VARIABLE_BOOT,
            };
            let events: Vec<LogEvent<'_>> = t
                .iter()
                .enumerate()
                .map(|(i, digest)| LogEvent {
                    mr_index: 1,
                    event_type: types(i, t.len()),
                    digest: *digest,
                    data: b"x",
                })
                .collect();
            parse(&encode(&events)).unwrap()
        };
        let good = rtmr0_template(&r, &r.hosts[0], 0).unwrap();
        let verified: Result<TdxClaims, VerifyError> = Err(VerifyError::Tdx("x".into()));
        let claim = |t: &[Rtmr]| {
            let log = log_of(t);
            let b = body([replay(t), [0; 48], [0; 48], [0; 48]]);
            rtmr0_claim(&RtmrInput {
                references: refs,
                local_hosts: &[],
                body: Ok(&b),
                verified: &verified,
                ccel: Some(Ok(&log)),
            })
        };
        // The template itself: not FAIL (NOT CHECKED, unverified).
        assert_eq!(claim(&good).status, ClaimStatus::NotChecked);
        // Another CFV.
        let mut t = good.clone();
        t[1] = [9; 48];
        let c = claim(&t);
        assert_eq!(c.status, ClaimStatus::Fail);
        assert!(
            c.detail.contains(&format!(
                "the CFV (RTMR0 event 2) differs: not the TDVF {}",
                d("fw")
            )),
            "{}",
            c.detail
        );
        // Secure Boot off: SecureBoot differs and no authority event.
        let mut t = good.clone();
        t[2] = [8; 48];
        t.pop();
        let c = claim(&t);
        assert!(c.detail.contains("Secure Boot state or databases differ from the release: SecureBoot (RTMR0 event 3), the db authority (RTMR0 event 14, the last)"), "{}", c.detail);
        assert!(!c.detail.contains("host entry"), "{}", c.detail);
        // Another ACPI triple: a host entry for review.
        let mut t = good.clone();
        t[9] = [7; 48];
        let c = claim(&t);
        assert!(
            c.detail
                .contains("host a (manifest): the ACPI tables (no recorded variant) differ"),
            "{}",
            c.detail
        );
        assert!(c.detail.contains(r#"{"acpi":[[""#), "{}", c.detail);
        assert!(c.detail.contains(&format!(r#""label":"unreviewed","td_attributes":"0000000010000000","td_hob":"{}","xfam":"00000000000602e7"}}"#, r.hosts[0].td_hob)), "{}", c.detail);
        // An extra boot variable and another HOB.
        let mut t = good.clone();
        t.insert(12, [6; 48]);
        t[0] = [5; 48];
        let c = claim(&t);
        assert!(
            c.detail
                .contains("host a (manifest): the TD HOB, the boot variables differ"),
            "{}",
            c.detail
        );
        // Too few events.
        let c = claim(&good[..12]);
        assert!(
            c.detail
                .contains("has 12 event(s); the template has at least 13"),
            "{}",
            c.detail
        );
        // A log that does not replay to the quote locates nothing.
        let log = log_of(&good);
        let b = body([[3; 48], [0; 48], [0; 48], [0; 48]]);
        let c = rtmr0_claim(&RtmrInput {
            references: refs,
            local_hosts: &[],
            body: Ok(&b),
            verified: &verified,
            ccel: Some(Ok(&log)),
        });
        assert!(c.detail.ends_with("the CC event log does not replay to the quoted RTMR0, so it cannot locate the difference"), "{}", c.detail);
    }
}
