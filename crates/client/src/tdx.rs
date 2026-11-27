// SPDX-License-Identifier: Apache-2.0

//! gcp-tdx RTMR context for the client: whether an appraisal against a
//! release manifest appraises the RTMRs (and so asks the endpoint for the
//! CC event log), the TDX anchor it uses, the RTMR0 candidate a quote
//! matches, and a CC event log listed against the RTMR0 template.
//!
//! Nothing here decides anything. The verifier appraises (`boot.tdx_rtmr0`
//! to `boot.tdx_rtmr3`, `boot.tdx_ccel`, `platform.tdx.mrowner`); these
//! values only explain its result to a reader. The CC event log's data,
//! the quote's fields and the AK certificate's instance identity are
//! unauthenticated here.

use vopenshell_protocol::ccel::{Ccel, CcelEvent, RTMR_COUNT, SHA384_LEN};
use vopenshell_protocol::manifest::{TdxHostReference, TdxRtmrReferences, validate_tdx_hosts};
use vopenshell_protocol::{GceInstance, Platform, ReleaseManifest, sha384};
use vopenshell_verifier::evidence::gce::{GCE_INSTANCE_IDENTITY_OID, parse_instance_identity};
use vopenshell_verifier::profiles::gcp_tdx_rtmr::{
    HostSource, MIN_RTMR0_EVENTS, Rtmr0Candidate, rtmr0_candidates, separator_digest,
};
use vopenshell_verifier::{LocalPolicy, TdxAnchor, TdxMode};

/// The largest `--tdx-host-reference` file read (a JSON array of host
/// entries; the manifest's and the local entries together hold at most
/// 64 ACPI triples).
pub const MAX_HOST_REFERENCE_BYTES: u64 = 1024 * 1024;

/// The Secure Boot variables of the RTMR0 template, in log order.
const SECURE_BOOT_NAMES: [&str; 5] = ["SecureBoot", "PK", "KEK", "db", "dbx"];

/// True if an appraisal against `manifest` appraises the RTMRs: a gcp-tdx
/// manifest with RTMR references (any of them; a partial set is malformed,
/// never Legacy, as [`TdxMode::of`] reads it). Exactly then the client asks
/// the endpoint for the CC event log (`include_ccel`); an endpoint of an
/// earlier release answers 400 to that field, and its manifests carry no
/// references.
pub fn has_rtmr_references(manifest: &ReleaseManifest) -> bool {
    manifest.platform == Platform::GcpTdx
        && manifest
            .tdx
            .as_ref()
            .is_some_and(|t| t.has_rtmr_references())
}

/// The manifest's RTMR references, if it is gcp-tdx and gives all of them.
pub fn rtmr_references(manifest: &ReleaseManifest) -> Option<TdxRtmrReferences<'_>> {
    if manifest.platform != Platform::GcpTdx {
        return None;
    }
    manifest.tdx.as_ref()?.rtmr_references()
}

/// Whether the RTMR0 candidates of `manifest` (gcp-tdx with RTMR
/// references) and the `local` hosts number at most
/// [`MAX_RTMR0_CANDIDATES`](vopenshell_protocol::manifest::MAX_RTMR0_CANDIDATES),
/// so that [`rtmr0_match`] considers them; above it the manifest or the
/// policy fails validation and no candidate is built. True without
/// references.
pub fn rtmr0_candidates_bounded(manifest: &ReleaseManifest, local: &[TdxHostReference]) -> bool {
    let Some(refs) = rtmr_references(manifest) else {
        return true;
    };
    let count = refs
        .rtmr0
        .hosts
        .iter()
        .chain(local.iter())
        .fold(0usize, |n, h| n.saturating_add(h.acpi.len()));
    count <= vopenshell_protocol::manifest::MAX_RTMR0_CANDIDATES
}

/// The TDX mode of an appraisal of `platform` evidence against `manifest`
/// under `policy` ([`TdxMode::of`]).
pub fn mode(platform: Platform, manifest: &ReleaseManifest, policy: &LocalPolicy) -> TdxMode {
    TdxMode::of(platform, manifest, policy)
}

/// What an RTMR mode anchors on, in words, with its wire name: `TD quote
/// and vTPM (td+vtpm)`, or for td that the vTPM only corroborates and the
/// ledger's history is not extend-only; `None` in the Legacy mode.
pub fn anchor_text(mode: TdxMode) -> Option<&'static str> {
    match mode {
        TdxMode::Legacy => None,
        TdxMode::TdAndVtpm => Some("TD quote and vTPM (td+vtpm)"),
        TdxMode::Td => Some(
            "TD quote only (td: the vTPM only corroborates and is not required; ledger history \
             not extend-only)",
        ),
    }
}

/// The wire name of an RTMR mode's anchor (`td+vtpm`, `td`).
pub fn anchor_name(mode: TdxMode) -> Option<&'static str> {
    match mode {
        TdxMode::Legacy => None,
        TdxMode::TdAndVtpm => Some(TdxAnchor::TdAndVtpm.as_str()),
        TdxMode::Td => Some(TdxAnchor::Td.as_str()),
    }
}

/// Parses a `--tdx-host-reference` file: a JSON array of host entries in
/// the manifest's form (`label`, `td_hob`, `acpi`, `boot_variables`,
/// `td_attributes`, `xfam`; nothing else, so an entry of
/// `platforms/gcp-tdx/rtmr0-hosts.json` needs its `observed` member
/// dropped), in its own encoding only, with at least one entry. Together
/// with the manifest's hosts they must be a valid set
/// ([`validate_tdx_hosts`]: unique labels, at most 64 ACPI triples), and
/// the manifest must carry RTMR references.
pub fn parse_tdx_host_references(
    bytes: &[u8],
    manifest: &ReleaseManifest,
) -> anyhow::Result<Vec<TdxHostReference>> {
    let refs = rtmr_references(manifest).ok_or_else(|| {
        anyhow::anyhow!("the release manifest has no RTMR references to add hosts to")
    })?;
    let hosts: Vec<TdxHostReference> = vopenshell_protocol::canonical::from_typed_json_slice(bytes)
        .map_err(|e| {
            let hint = if e.to_string().contains("`observed`") {
                " (an entry of platforms/gcp-tdx/rtmr0-hosts.json needs its `observed` member dropped)"
            } else {
                ""
            };
            anyhow::anyhow!("not a JSON array of TDX host entries: {e}{hint}")
        })?;
    anyhow::ensure!(!hosts.is_empty(), "the array names no host entry");
    validate_tdx_hosts(refs.rtmr0.hosts.iter().chain(&hosts))
        .map_err(|e| anyhow::anyhow!("with the manifest's hosts: {e}"))?;
    Ok(hosts)
}

/// The RTMR0 candidate a quote matches, as `boot.tdx_rtmr0` picks it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rtmr0Match<'a> {
    /// The candidate.
    pub candidate: Rtmr0Candidate<'a>,
    /// True if the quote's TD attributes and XFAM are the host's.
    pub td_config_equal: bool,
}

/// The candidate whose RTMR0 is `rtmr0` (the manifest's hosts, then the
/// local ones, each with its ACPI triples in order): the first one whose
/// TD attributes and XFAM are also the quote's, else the first one. This
/// is the host `boot.tdx_rtmr0` names. `None` if no candidate gives
/// `rtmr0`.
pub fn rtmr0_match<'a>(
    refs: &TdxRtmrReferences<'a>,
    local: &'a [TdxHostReference],
    rtmr0: &[u8; SHA384_LEN],
    td_attributes: u64,
    xfam: u64,
) -> Option<Rtmr0Match<'a>> {
    let candidates = rtmr0_candidates(refs.rtmr0, local);
    let hits: Vec<&Rtmr0Candidate<'a>> = candidates.iter().filter(|c| &c.rtmr0 == rtmr0).collect();
    let config =
        |c: &Rtmr0Candidate<'_>| c.host.td_attributes.0 == td_attributes && c.host.xfam.0 == xfam;
    let best: &Rtmr0Candidate<'a> = hits
        .iter()
        .copied()
        .find(|c| config(c))
        .or_else(|| hits.first().copied())?;
    Some(Rtmr0Match {
        candidate: Rtmr0Candidate::clone(best),
        td_config_equal: config(best),
    })
}

/// The GCE instance an AK certificate (DER) names in its instance identity
/// extension, if it has one that parses and forms a valid instance.
/// Unauthenticated here: the appraisal verifies the certificate.
pub fn ak_cert_instance(der: &[u8]) -> Option<GceInstance> {
    use der::Decode as _;
    let c = x509_cert::Certificate::from_der(der).ok()?;
    let oid = der::oid::ObjectIdentifier::new(GCE_INSTANCE_IDENTITY_OID).ok()?;
    let ext = c
        .tbs_certificate
        .extensions
        .iter()
        .flatten()
        .find(|e| e.extn_id == oid)?;
    let id = parse_instance_identity(ext.extn_value.as_bytes()).ok()?;
    let instance = GceInstance {
        project_number: id.project_number,
        zone: id.zone,
        instance_id: id.instance_id,
    };
    instance.validate().ok()?;
    Some(instance)
}

/// How a quote's MROWNER compares with each known instance: `who` (for
/// example `expected instance`) and `instance`, as
/// `<who> P/Z/I: equal | DIFFERENT (its MROWNER is H)`, joined with `; `.
/// `None` if no instance is known.
pub fn mrowner_comparison(
    mrowner: &[u8; SHA384_LEN],
    instances: &[(&str, &GceInstance)],
) -> Option<String> {
    if instances.is_empty() {
        return None;
    }
    let parts: Vec<String> = instances
        .iter()
        .map(|(who, i)| match i.mrowner() {
            Ok(m) if &m.0 == mrowner => format!("{who} {i}: equal"),
            Ok(m) => format!("{who} {i}: DIFFERENT (its MROWNER is {m})"),
            Err(e) => format!("{who} {i}: not computable ({e})"),
        })
        .collect();
    Some(parts.join("; "))
}

/// The template slot of RTMR0 event `index` (0-based, `EV_NO_ACTION`
/// excluded) in a log with `n` RTMR0 events: the TD HOB, the CFV, the five
/// Secure Boot variables, the separator, three ACPI tables, the boot
/// variables and the db authority. `None` if the log has fewer events than
/// the template.
pub fn rtmr0_slot(index: usize, n: usize) -> Option<String> {
    if n < MIN_RTMR0_EVENTS || index >= n {
        return None;
    }
    Some(match index {
        0 => "TD HOB".into(),
        1 => "CFV".into(),
        2..=6 => SECURE_BOOT_NAMES[index - 2].into(),
        7 => "separator".into(),
        8..=10 => format!("ACPI table {}", index - 7),
        _ if index == n - 1 => "db authority".into(),
        _ => format!("boot variable {}", index - 10),
    })
}

/// How RTMR0 event `index` of `n` compares with the reference of its slot:
/// the release's (the CFV, Secure Boot, the separator, the db authority)
/// or the matched host's; without a matched host, the recorded hosts that
/// have it.
fn rtmr0_slot_text(
    index: usize,
    n: usize,
    digest: &[u8; SHA384_LEN],
    refs: &TdxRtmrReferences<'_>,
    local: &[TdxHostReference],
    matched: Option<&Rtmr0Match<'_>>,
) -> Option<String> {
    let slot = rtmr0_slot(index, n)?;
    let r = refs.rtmr0;
    let release = |want: &[u8; SHA384_LEN]| {
        if want == digest {
            "release: equal"
        } else {
            "release: DIFFERENT"
        }
    };
    // The host-supplied value of this slot in `host` with ACPI triple
    // `acpi` (any triple if `None`).
    let host_has = |h: &TdxHostReference, acpi: Option<usize>| -> bool {
        match index {
            0 => &h.td_hob.0 == digest,
            8..=10 => {
                let j = index - 8;
                match acpi {
                    Some(k) => h.acpi.get(k).is_some_and(|t| &t[j].0 == digest),
                    None => h.acpi.iter().any(|t| &t[j].0 == digest),
                }
            }
            _ => h
                .boot_variables
                .get(index - 11)
                .is_some_and(|v| &v.0 == digest),
        }
    };
    let text = match index {
        1 => release(&r.cfv.0).to_string(),
        2..=6 => release(&r.secure_boot[index - 2].0).to_string(),
        7 => release(&separator_digest()).to_string(),
        _ if index == n - 1 => release(&r.db_authority.0).to_string(),
        _ => match matched {
            Some(m) => {
                let c = &m.candidate;
                format!(
                    "host {} ({}): {}",
                    c.host.label,
                    c.source.as_str(),
                    if host_has(c.host, Some(c.acpi_index)) {
                        "equal"
                    } else {
                        "DIFFERENT"
                    }
                )
            }
            None => {
                let mut labels: Vec<String> = Vec::new();
                let hosts = r
                    .hosts
                    .iter()
                    .map(|h| (h, HostSource::Manifest))
                    .chain(local.iter().map(|h| (h, HostSource::Local)));
                for (h, source) in hosts {
                    if host_has(h, None) {
                        labels.push(format!("{} ({})", h.label, source.as_str()));
                    }
                }
                if labels.is_empty() {
                    "no recorded host has it".to_string()
                } else {
                    format!("recorded for {}", labels.join(", "))
                }
            }
        },
    };
    Some(format!("{slot}, {text}"))
}

/// What [`ccel_lines`] compares a CC event log with.
#[derive(Debug, Clone, Copy, Default)]
pub struct CcelContext<'a> {
    /// The quote's RTMR0 to RTMR3, if the quote parses.
    pub quote_rtmrs: Option<&'a [[u8; SHA384_LEN]; RTMR_COUNT]>,
    /// The manifest's RTMR references, for the RTMR0 template.
    pub references: Option<TdxRtmrReferences<'a>>,
    /// The local policy's host entries.
    pub local_hosts: &'a [TdxHostReference],
    /// The RTMR0 candidate the quote matches.
    pub matched: Option<&'a Rtmr0Match<'a>>,
}

/// A CC event log for display, one line per item, unindented: its size,
/// Spec ID PCR index and events per register; the replay of each register
/// against the quote; with RTMR references, the RTMR0 template the quote
/// matches; then each event: its MR index, register and position, the
/// first 8 bytes of its digest, its decoded description, whether the
/// digest is the SHA-384 of its data, and for an RTMR0 event its template
/// slot and how it compares. The event data is unauthenticated: shown,
/// never decided on.
pub fn ccel_lines(log: &Ccel, cx: &CcelContext<'_>) -> Vec<String> {
    let mut out = Vec::new();
    let per_rtmr: Vec<usize> = (0..RTMR_COUNT).map(|i| log.mr_digests(i).len()).collect();
    let extending: usize = per_rtmr.iter().sum();
    out.push(format!(
        "{} bytes, Spec ID PCR index {}, {} events ({}; {} not extended)",
        log.as_bytes().len(),
        log.spec_id_pcr_index(),
        log.events().len(),
        per_rtmr
            .iter()
            .enumerate()
            .map(|(i, n)| format!("RTMR{i} {n}"))
            .collect::<Vec<_>>()
            .join(", "),
        log.events().len() - extending
    ));
    let replay = log.replay();
    for (i, r) in replay.iter().enumerate() {
        out.push(match cx.quote_rtmrs {
            Some(q) if &q[i] == r => format!("replay RTMR{i}: equal to the quote"),
            Some(_) => format!(
                "replay RTMR{i}: DIFFERENT from the quote (the log gives {})",
                hex::encode(r)
            ),
            None => format!("replay RTMR{i}: {} (no quote to compare)", hex::encode(r)),
        });
    }
    let n0 = per_rtmr[0];
    if let Some(refs) = &cx.references {
        out.push(match (cx.matched, n0 >= MIN_RTMR0_EVENTS) {
            (_, false) => format!(
                "RTMR0 template: the log has {n0} RTMR0 event(s), fewer than the template's {MIN_RTMR0_EVENTS}"
            ),
            (Some(m), true) => format!(
                "RTMR0 template: the quote's RTMR0 is host {} ({}), ACPI variant {}",
                m.candidate.host.label,
                m.candidate.source.as_str(),
                m.candidate.acpi_index
            ),
            (None, true) => format!(
                "RTMR0 template: the quote's RTMR0 matches no recorded host ({} host(s))",
                refs.rtmr0.hosts.len() + cx.local_hosts.len()
            ),
        });
    }
    let mut position = [0usize; RTMR_COUNT];
    for e in log.events() {
        out.push(event_line(log, e, &mut position, n0, cx));
    }
    out
}

fn event_line(
    log: &Ccel,
    e: &CcelEvent,
    position: &mut [usize; RTMR_COUNT],
    n0: usize,
    cx: &CcelContext<'_>,
) -> String {
    let data = log.event_data(e);
    let place = match e.rtmr() {
        Some(i) => {
            position[i] += 1;
            format!("RTMR{i} {:>3}", position[i])
        }
        None => "not extended".to_string(),
    };
    let covers = if sha384(data).0 == e.digest {
        "covers data: yes"
    } else {
        "covers data: no"
    };
    let slot = match (e.rtmr(), &cx.references) {
        (Some(0), Some(refs)) => rtmr0_slot_text(
            position[0] - 1,
            n0,
            &e.digest,
            refs,
            cx.local_hosts,
            cx.matched,
        )
        .map(|s| format!("; slot {s}"))
        .unwrap_or_default(),
        _ => String::new(),
    };
    format!(
        "MR{} {place}  {}..  {}  ({covers}{slot})",
        e.mr_index,
        hex::encode(&e.digest[..8]),
        log.describe(e)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use vopenshell_protocol::ccel::{
        EV_EFI_HANDOFF_TABLES2, EV_EFI_PLATFORM_FIRMWARE_BLOB2, EV_EFI_VARIABLE_AUTHORITY,
        EV_EFI_VARIABLE_BOOT, EV_EFI_VARIABLE_DRIVER_CONFIG, EV_IPL, EV_NO_ACTION, EV_SEPARATOR,
        LogEvent, encode, parse,
    };
    use vopenshell_protocol::manifest::Rtmr0Reference;
    use vopenshell_protocol::{Digest48, TdxReference};
    use vopenshell_verifier::profiles::gcp_tdx_rtmr::replay;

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
            boot_variables: (0..2).map(|i| d(&format!("{label}.var{i}"))).collect(),
            td_attributes: 0x1000_0000.into(),
            xfam: 0x6_02e7.into(),
        }
    }

    fn manifest(hosts: Vec<TdxHostReference>) -> ReleaseManifest {
        ReleaseManifest {
            version: 1,
            platform: Platform::GcpTdx,
            release_id: "r".into(),
            image_name: "i".into(),
            openshell_commit: String::new(),
            golden_pcrs: Default::default(),
            recorded_pcrs: Default::default(),
            artifacts: Default::default(),
            tcb_floor: None,
            tdx: Some(TdxReference {
                mrtd: d("mrtd"),
                min_tcb_evaluation_data_number: 0,
                firmware_sha384: Some(d("fw")),
                rtmr1: Some(d("rtmr1")),
                rtmr2: Some(d("rtmr2")),
                rtmr0: Some(Rtmr0Reference {
                    cfv: d("cfv"),
                    secure_boot: [0, 1, 2, 3, 4].map(|i| d(&format!("sb{i}"))),
                    db_authority: d("auth"),
                    hosts,
                }),
            }),
        }
    }

    /// The RTMR0 events of `host` with ACPI triple `k`, as data whose
    /// SHA-384 is the template's digest where the template hashes data
    /// (the separator), and other data elsewhere.
    fn rtmr0_log(m: &ReleaseManifest, host: &TdxHostReference, k: usize) -> Vec<u8> {
        let refs = rtmr_references(m).unwrap();
        let t = vopenshell_verifier::profiles::gcp_tdx_rtmr::rtmr0_template(refs.rtmr0, host, k)
            .unwrap();
        let types = |i: usize| match i {
            0 => EV_EFI_HANDOFF_TABLES2,
            1 => EV_EFI_PLATFORM_FIRMWARE_BLOB2,
            2..=6 => EV_EFI_VARIABLE_DRIVER_CONFIG,
            7 => EV_SEPARATOR,
            8..=10 => EV_EFI_HANDOFF_TABLES2,
            _ if i == t.len() - 1 => EV_EFI_VARIABLE_AUTHORITY,
            _ => EV_EFI_VARIABLE_BOOT,
        };
        let sep = [0u8; 4];
        let mut events: Vec<LogEvent<'_>> = vec![LogEvent {
            mr_index: 0,
            event_type: EV_NO_ACTION,
            digest: [0; 48],
            data: b"SP800-155 Event3",
        }];
        for (i, digest) in t.iter().enumerate() {
            events.push(LogEvent {
                mr_index: 1,
                event_type: types(i),
                digest: *digest,
                data: if i == 7 { &sep } else { b"data" },
            });
        }
        events.push(LogEvent::measured(3, EV_IPL, b"linux"));
        encode(&events)
    }

    /// The candidate bound: 64 ACPI triples over the manifest's and the
    /// local hosts are considered, 65 are not; no references, no bound.
    #[test]
    fn rtmr0_candidates_bounded_counts_manifest_and_local_hosts() {
        let m = manifest((0..32).map(|i| host(&format!("m{i}"), 2)).collect());
        assert!(rtmr0_candidates_bounded(&m, &[]));
        assert!(!rtmr0_candidates_bounded(&m, &[host("extra", 1)]));
        let mut legacy = m.clone();
        legacy.tdx = None;
        assert!(rtmr0_candidates_bounded(&legacy, &[host("extra", 1)]));
    }

    #[test]
    fn rtmr_references_need_a_gcp_tdx_manifest() {
        let m = manifest(vec![host("a", 1)]);
        assert!(has_rtmr_references(&m) && rtmr_references(&m).is_some());
        let mut legacy = m.clone();
        let t = legacy.tdx.as_mut().unwrap();
        t.firmware_sha384 = None;
        t.rtmr1 = None;
        t.rtmr2 = None;
        t.rtmr0 = None;
        assert!(!has_rtmr_references(&legacy) && rtmr_references(&legacy).is_none());
        // A partial set is an RTMR manifest (malformed, never Legacy), but
        // has no complete references.
        let mut partial = m.clone();
        partial.tdx.as_mut().unwrap().rtmr1 = None;
        assert!(has_rtmr_references(&partial) && rtmr_references(&partial).is_none());
        // Another platform: never.
        let mut snp = m.clone();
        snp.platform = Platform::GcpSnp;
        assert!(!has_rtmr_references(&snp) && rtmr_references(&snp).is_none());
        let mut none = m;
        none.tdx = None;
        assert!(!has_rtmr_references(&none));

        let policy = |a: Option<TdxAnchor>| LocalPolicy {
            tdx_anchor: a,
            ..LocalPolicy::default()
        };
        let m = manifest(vec![host("a", 1)]);
        assert_eq!(
            anchor_text(mode(Platform::GcpTdx, &m, &policy(None))),
            Some("TD quote and vTPM (td+vtpm)")
        );
        assert_eq!(
            anchor_name(mode(Platform::GcpTdx, &m, &policy(Some(TdxAnchor::Td)))),
            Some("td")
        );
        assert!(
            anchor_text(mode(Platform::GcpTdx, &m, &policy(Some(TdxAnchor::Td))))
                .unwrap()
                .contains("only corroborates")
        );
        assert_eq!(
            anchor_text(mode(Platform::GcpTdx, &legacy, &policy(None))),
            None
        );
        assert_eq!(anchor_name(TdxMode::Legacy), None);
    }

    /// A local host file: the manifest's form only, at least one entry,
    /// labels that do not collide with the manifest's, and only with RTMR
    /// references.
    #[test]
    fn host_reference_files_are_checked_with_the_manifest() {
        let m = manifest(vec![host("c3-standard-4", 2)]);
        let ok = serde_json::to_vec(&[host("c3-standard-8", 1)]).unwrap();
        let hosts = parse_tdx_host_references(&ok, &m).unwrap();
        assert_eq!(hosts[0].label, "c3-standard-8");
        let refuse = |bytes: &[u8], m: &ReleaseManifest, want: &str| {
            let e = parse_tdx_host_references(bytes, m).unwrap_err().to_string();
            assert!(e.contains(want), "{want}: {e}");
        };
        refuse(
            &serde_json::to_vec(&[host("c3-standard-4", 1)]).unwrap(),
            &m,
            "with the manifest's hosts: ",
        );
        refuse(b"[]", &m, "the array names no host entry");
        refuse(b"{}", &m, "not a JSON array of TDX host entries");
        let mut observed = serde_json::to_value([host("x", 1)]).unwrap();
        observed[0]["observed"] = serde_json::json!(["run-1"]);
        refuse(
            &serde_json::to_vec(&observed).unwrap(),
            &m,
            "needs its `observed` member dropped",
        );
        // A second encoding of the same value (a duplicate member).
        let text = String::from_utf8(ok.clone()).unwrap();
        let dup = text.replacen("{\"label\":", "{\"label\":\"y\",\"label\":", 1);
        assert!(parse_tdx_host_references(dup.as_bytes(), &m).is_err());
        // No RTMR references.
        let mut legacy = m.clone();
        legacy.tdx.as_mut().unwrap().rtmr0 = None;
        refuse(&ok, &legacy, "has no RTMR references");
        // More than 64 candidates with the manifest's.
        let many: Vec<TdxHostReference> = (0..4).map(|i| host(&format!("h{i}"), 16)).collect();
        refuse(
            &serde_json::to_vec(&many).unwrap(),
            &m,
            "more than 64 RTMR0 candidates",
        );
    }

    /// The matched candidate is the one `boot.tdx_rtmr0` names: the first
    /// with RTMR0 and the TD configuration equal, else the first with RTMR0
    /// equal; none without an equal RTMR0.
    #[test]
    fn rtmr0_match_follows_the_claim() {
        let a = host("a", 2);
        let mut twin = a.clone();
        twin.label = "twin".into();
        twin.xfam = 0x2e7.into();
        let m = manifest(vec![twin.clone(), a.clone()]);
        let refs = rtmr_references(&m).unwrap();
        let local = [host("loc", 1)];
        let target = replay(
            &vopenshell_verifier::profiles::gcp_tdx_rtmr::rtmr0_template(refs.rtmr0, &a, 1)
                .unwrap(),
        );
        let hit = rtmr0_match(&refs, &[], &target, 0x1000_0000, 0x6_02e7).unwrap();
        assert_eq!(
            (hit.candidate.host.label.as_str(), hit.candidate.acpi_index),
            ("a", 1)
        );
        assert!(hit.td_config_equal);
        assert_eq!(hit.candidate.source, HostSource::Manifest);
        // Neither host has this XFAM: the first RTMR0 match, flagged.
        let miss = rtmr0_match(&refs, &[], &target, 0x1000_0000, 0x7).unwrap();
        assert_eq!(miss.candidate.host.label, "twin");
        assert!(!miss.td_config_equal);
        // A local host.
        let lt = replay(
            &vopenshell_verifier::profiles::gcp_tdx_rtmr::rtmr0_template(refs.rtmr0, &local[0], 0)
                .unwrap(),
        );
        let l = rtmr0_match(&refs, &local, &lt, 0x1000_0000, 0x6_02e7).unwrap();
        assert_eq!(l.candidate.source, HostSource::Local);
        assert!(rtmr0_match(&refs, &[], &lt, 0x1000_0000, 0x6_02e7).is_none());
        assert!(rtmr0_match(&refs, &local, &[7; 48], 0x1000_0000, 0x6_02e7).is_none());
    }

    #[test]
    fn mrowner_names_each_known_instance() {
        let a: GceInstance = "472298266701/us-central1-a/5112158352635638038"
            .parse()
            .unwrap();
        let b: GceInstance = "1/us-east1-b/2".parse().unwrap();
        let m = a.mrowner().unwrap();
        assert_eq!(
            m.to_hex(),
            "0d2acd33f6acb437d5622d4fc75471427fe8cb6cd1e4dae9b96f0fc9c1d886a198e96b5d4f9f7ad274ec9b2cf5938aa7"
        );
        assert_eq!(mrowner_comparison(&m.0, &[]), None);
        let text = mrowner_comparison(&m.0, &[("expected instance", &a), ("AK", &b)]).unwrap();
        assert!(
            text.starts_with(
                "expected instance 472298266701/us-central1-a/5112158352635638038: equal; AK 1/us-east1-b/2: DIFFERENT (its MROWNER is "
            ),
            "{text}"
        );
        let bad = GceInstance {
            project_number: 0,
            zone: "z".into(),
            instance_id: 1,
        };
        assert!(
            mrowner_comparison(&m.0, &[("x", &bad)])
                .unwrap()
                .contains("not computable")
        );
    }

    #[test]
    fn rtmr0_slots_follow_the_template() {
        let names: Vec<String> = (0..15).map(|i| rtmr0_slot(i, 15).unwrap()).collect();
        assert_eq!(
            names,
            [
                "TD HOB",
                "CFV",
                "SecureBoot",
                "PK",
                "KEK",
                "db",
                "dbx",
                "separator",
                "ACPI table 1",
                "ACPI table 2",
                "ACPI table 3",
                "boot variable 1",
                "boot variable 2",
                "boot variable 3",
                "db authority"
            ]
        );
        assert_eq!(rtmr0_slot(12, 13).as_deref(), Some("db authority"));
        assert_eq!(rtmr0_slot(0, 12), None);
        assert_eq!(rtmr0_slot(15, 15), None);
    }

    /// A log is listed with its replay against the quote, the template the
    /// quote matches, and each event's slot; a log of another host names
    /// the hosts that have each host slot.
    #[test]
    fn ccel_lines_explain_the_log() {
        let a = host("c3-a", 2);
        let b = host("c3-b", 1);
        let m = manifest(vec![a.clone(), b.clone()]);
        let refs = rtmr_references(&m).unwrap();
        let log = parse(&rtmr0_log(&m, &a, 1)).unwrap();
        let mut quote = log.replay();
        let matched = rtmr0_match(&refs, &[], &quote[0], 0x1000_0000, 0x6_02e7).unwrap();
        let cx = CcelContext {
            quote_rtmrs: Some(&quote),
            references: Some(refs),
            local_hosts: &[],
            matched: Some(&matched),
        };
        let lines = ccel_lines(&log, &cx);
        assert!(
            lines[0].ends_with(
                "Spec ID PCR index 1, 16 events (RTMR0 14, RTMR1 0, RTMR2 1, RTMR3 0; 1 not extended)"
            ),
            "{lines:?}"
        );
        for i in 0..4 {
            assert_eq!(lines[1 + i], format!("replay RTMR{i}: equal to the quote"));
        }
        assert_eq!(
            lines[5],
            "RTMR0 template: the quote's RTMR0 is host c3-a (manifest), ACPI variant 1"
        );
        assert!(lines[6].starts_with("MR0 not extended  "), "{}", lines[6]);
        assert!(
            lines[6].ends_with(
                "EV_NO_ACTION SP800-155 Event3 (firmware reference record)  (covers data: no)"
            ),
            "{}",
            lines[6]
        );
        assert!(
            lines[7].starts_with("MR1 RTMR0   1  ")
                && lines[7]
                    .ends_with("(covers data: no; slot TD HOB, host c3-a (manifest): equal)"),
            "{}",
            lines[7]
        );
        assert!(
            lines[8].ends_with("slot CFV, release: equal)"),
            "{}",
            lines[8]
        );
        assert!(
            lines[9].ends_with("slot SecureBoot, release: equal)"),
            "{}",
            lines[9]
        );
        assert!(
            lines[14].contains("(covers data: yes; slot separator, release: equal)"),
            "{}",
            lines[14]
        );
        assert!(
            lines[17].ends_with("slot ACPI table 3, host c3-a (manifest): equal)"),
            "{}",
            lines[17]
        );
        assert!(
            lines[19].ends_with("slot boot variable 2, host c3-a (manifest): equal)"),
            "{}",
            lines[19]
        );
        assert!(
            lines[20].ends_with("slot db authority, release: equal)"),
            "{}",
            lines[20]
        );
        assert!(
            lines[21].starts_with("MR3 RTMR2   1  ")
                && lines[21].ends_with("EV_IPL \"linux\"  (covers data: yes)"),
            "{}",
            lines[21]
        );
        assert_eq!(lines.len(), 22);

        // Another quote: the replay differs, and without a match each host
        // slot names the hosts that have it.
        quote[2] = [9; 48];
        let cx = CcelContext {
            quote_rtmrs: Some(&quote),
            references: Some(refs),
            local_hosts: &[],
            matched: None,
        };
        let lines = ccel_lines(&log, &cx);
        assert!(
            lines[3].starts_with("replay RTMR2: DIFFERENT from the quote (the log gives "),
            "{}",
            lines[3]
        );
        assert_eq!(
            lines[5],
            "RTMR0 template: the quote's RTMR0 matches no recorded host (2 host(s))"
        );
        assert!(
            lines[7].ends_with("slot TD HOB, recorded for c3-a (manifest))"),
            "{}",
            lines[7]
        );
        // A log of a host nobody recorded.
        let other = host("other", 1);
        let log = parse(&rtmr0_log(&m, &other, 0)).unwrap();
        let lines = ccel_lines(&log, &cx);
        assert!(
            lines[7].ends_with("slot TD HOB, no recorded host has it)"),
            "{}",
            lines[7]
        );
        // A matched host whose slot differs is named DIFFERENT.
        let b_match = Rtmr0Match {
            candidate: rtmr0_candidates(refs.rtmr0, &[])
                .into_iter()
                .find(|c| c.host.label == "c3-b")
                .unwrap(),
            td_config_equal: true,
        };
        let cx = CcelContext {
            matched: Some(&b_match),
            ..cx
        };
        let lines = ccel_lines(&log, &cx);
        assert!(
            lines[7].ends_with("slot TD HOB, host c3-b (manifest): DIFFERENT)"),
            "{}",
            lines[7]
        );
        // Without references or a quote: no slots, no comparison.
        let lines = ccel_lines(&log, &CcelContext::default());
        assert!(lines[1].ends_with("(no quote to compare)"), "{}", lines[1]);
        assert!(lines.iter().all(|l| !l.contains("slot")), "{lines:?}");
        assert!(lines.iter().all(|l| !l.starts_with("RTMR0 template")));
    }
}
