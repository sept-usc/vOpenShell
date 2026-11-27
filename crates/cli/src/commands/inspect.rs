// SPDX-License-Identifier: Apache-2.0

//! `vopenshell inspect-evidence`.
//!
//! Prints a saved bundle: identity, ledger events (replayed), `live`, and
//! the platform section (SNP report and TDX quote fields are shown
//! unauthenticated; on gcp-tdx also MROWNER against the known instances
//! and the CC event log, per register, with its replay against the quote,
//! and with an appraisal against a manifest with RTMR references the RTMR0
//! host, each RTMR0 event's template slot and the TD configuration against
//! the host). With
//! `--nonce`, `--owner-pub` and `--manifest`, it also appraises offline
//! using cached collateral only (`vopenshell collect` fills the cache). The
//! channel claim needs `--peer-spki`, the TLS key hash recorded when the
//! bundle was fetched (`verify --save-evidence` and `collect
//! --save-evidence` print it with the nonce); without it the appraisal
//! cannot pass.

use std::path::PathBuf;
use std::process::ExitCode;

use vopenshell_client::StateDir;
use vopenshell_client::collect::{
    certificate_subject, collect, parse_snp_report_fields, tcb_milan_genoa,
};
use vopenshell_client::evidence::{MAX_EVIDENCE_BYTES, parse_bundle};
use vopenshell_client::timefmt::parse_time;
use vopenshell_client::verify::{AppraisalRecord, deployment_text, stage_name};
use vopenshell_protocol::{
    ClaimTree, ClaimTreeVersion, Digest32, EventBody, EvidenceBundle, GceInstance, ImageSource,
    LedgerEvent, ReleaseManifest, TdxEvidence, TdxHostReference, replay,
};
use vopenshell_verifier::Stage;
use vopenshell_verifier::evidence::tdx;

use crate::output::{clean, print_json, render_tree};
use crate::{Ctx, ExpectArgs, exit_for, parse_stage};

/// Arguments.
#[derive(Debug, Clone, clap::Args)]
pub struct InspectArgs {
    /// Evidence bundle (JSON).
    pub file: PathBuf,
    /// Appraise offline: the nonce (base64) the bundle was requested with.
    #[arg(long, value_name = "B64", requires_all = ["owner_pub", "manifest"])]
    pub nonce: Option<String>,
    /// Expected owner public key (base64 or file).
    #[arg(long, value_name = "KEY", requires = "nonce")]
    pub owner_pub: Option<String>,
    /// Release manifest.
    #[arg(long, value_name = "FILE", requires = "nonce")]
    pub manifest: Option<PathBuf>,
    /// TLS peer SPKI hash (hex) recorded when the bundle was fetched.
    #[arg(long, value_name = "HEX", requires = "nonce")]
    pub peer_spki: Option<String>,
    /// Required stage: `deployed` (default: the deployment CLOSED) or
    /// `pre-deploy` (before the deployment, which refuses expectations
    /// about one: `--expect-policy`, `--expect-policy-hash`,
    /// `--expect-deploy`, `--expect-image` and a non-empty
    /// `--expect-callers`).
    #[arg(
        long,
        default_value = "deployed",
        value_parser = ["deployed", "pre-deploy"],
        requires = "nonce"
    )]
    pub stage: String,
    /// Expectations.
    #[command(flatten)]
    pub expect: ExpectArgs,
    /// Raise the manifest's SNP TCB floor: `BOOTLOADER.TEE.SNP.MICROCODE`
    /// (refused with a gcp-tdx manifest; see `--min-tdx-tcb-eval`).
    #[arg(long, value_name = "TCB", requires = "nonce")]
    pub min_tcb: Option<String>,
    /// Raise the manifest's minimum Intel TCB evaluation data number:
    /// gcp-tdx only (refused with another manifest).
    #[arg(long = "min-tdx-tcb-eval", value_name = "N", requires = "nonce")]
    pub min_tdx_tcb_eval: Option<u32>,
    /// The hardware anchors (`td+vtpm`, the default, or `td`): gcp-tdx
    /// manifests with RTMR references only, as for `verify`.
    #[arg(long, value_name = "ANCHOR", value_parser = ["td+vtpm", "td"], requires = "nonce")]
    pub tdx_anchor: Option<String>,
    /// RTMR0 host entries to accept besides the manifest's (a JSON array):
    /// gcp-tdx manifests with RTMR references only, as for `verify`.
    #[arg(long, value_name = "FILE", requires = "nonce")]
    pub tdx_host_reference: Option<PathBuf>,
    /// The GCE instance MROWNER must name,
    /// `PROJECT_NUMBER/ZONE/INSTANCE_ID`: gcp-tdx manifests with RTMR
    /// references only, as for `verify`.
    #[arg(
        long,
        value_name = "PROJECT_NUMBER/ZONE/INSTANCE_ID",
        requires = "nonce"
    )]
    pub expect_gce_instance: Option<String>,
    /// Accept mock platform evidence (tests only; it proves nothing).
    #[arg(long, requires = "nonce")]
    pub allow_mock: bool,
    /// Accept only these mock signers (base64).
    #[arg(long = "mock-signer", value_name = "B64", requires = "nonce")]
    pub mock_signers: Vec<String>,
    /// Appraise at this time (unix seconds or RFC 3339, for example the
    /// time the bundle was fetched) instead of now. Certificates are
    /// checked for validity at that time.
    #[arg(long, value_name = "TIME", requires = "nonce")]
    pub at: Option<String>,
    /// Read collateral from this directory instead of the state
    /// directory's cache; nothing is downloaded. Layout of `<state
    /// dir>/collateral`: `vcek/<chip id>/<tcb>.der`,
    /// `aia/<sha256(url)>.der`, and for gcp-tdx
    /// `tdx/tcb-info-<fmspc>.json` and `tdx/qe-identity.json` (JSON
    /// `{"body_b64", "issuer_chain_der_b64": [...]}`: the raw Intel PCS
    /// body and its issuer chain header as DER, leaf first),
    /// `tdx/pck-crl-<platform|processor>.der` and
    /// `tdx/intel-root-ca-crl.der` (DER). Intel items are used even past
    /// their `nextUpdate` or below the minimum `tcbEvaluationDataNumber`;
    /// the appraisal decides.
    #[arg(long, value_name = "DIR", requires = "nonce")]
    pub collateral: Option<PathBuf>,
}

fn names<'a>(v: impl Iterator<Item = &'a str>) -> String {
    let v: Vec<&str> = v.collect();
    if v.is_empty() {
        "none".into()
    } else {
        v.join(", ")
    }
}

fn event_summary(ev: &LedgerEvent) -> String {
    match EventBody::from_ledger_event(ev) {
        Err(e) => format!("(invalid body: {e})"),
        Ok(EventBody::Genesis(b)) => format!(
            "release {} platform {} attestd {}",
            b.release_id, b.platform, b.attestd_version
        ),
        Ok(EventBody::OwnerKey(b)) => {
            format!("owner {} access {}", b.owner_pubkey_b64.to_b64(), b.access)
        }
        Ok(EventBody::EndpointKey(b)) => format!("TLS key sha256 {}", b.spki_sha256),
        Ok(EventBody::GatewayReady(b)) => format!(
            "{}; gateway.toml {}; CA key destroyed {}; provisioning cert {} notAfter {}",
            b.gateway_version,
            b.gateway_toml_sha256,
            b.ca_key_destroyed,
            b.provision_cert_sha256,
            b.provision_cert_not_after
        ),
        Ok(EventBody::Admit(b)) => {
            let r = &b.request;
            let s = &r.sandbox;
            let image = match &r.image {
                ImageSource::Upload {
                    tar_sha256,
                    tar_size,
                } => format!("upload (tar sha256 {tar_sha256}, {tar_size} bytes)"),
            };
            let routes: Vec<String> = s
                .services
                .iter()
                .map(|r| {
                    format!(
                        "{} -> {}{}",
                        if r.is_default() { "(default)" } else { &r.name },
                        r.port,
                        if r.websocket { " websocket" } else { "" }
                    )
                })
                .collect();
            format!(
                "access {}; {} caller(s); image {image}; providers {}; sandbox {} (routes [{}], interactive {}); request {}",
                r.access,
                r.callers.len(),
                names(
                    r.providers
                        .iter()
                        .map(|p| format!("{}:{}", p.name, p.provider_type))
                        .collect::<Vec<_>>()
                        .iter()
                        .map(String::as_str)
                ),
                s.name,
                routes.join(", "),
                s.interactive,
                b.request_sha256
            )
        }
        Ok(EventBody::Image(b)) => format!(
            "image {}; repo digests {}",
            b.image_id,
            names(b.repo_digests.iter().map(String::as_str))
        ),
        Ok(EventBody::Readback(b)) => {
            let s = &b.sandbox;
            format!(
                "{} admission {} policy_hash {} v{}; network {} cap_drop [{}] privileged {} security_opt [{}] pid {:?} ipc {:?} devices {} mounts {}; live {} container(s)",
                s.sandbox,
                s.admission.state,
                s.admission.policy_hash,
                s.admission.policy_version,
                s.workload.network_mode,
                s.workload.cap_drop.join(","),
                s.workload.privileged,
                s.workload.security_opt.join(","),
                s.workload.pid_mode,
                s.workload.ipc_mode,
                s.workload.devices.len(),
                s.workload.mounts.len(),
                b.live.containers.len()
            )
        }
        Ok(EventBody::Closed(b)) => format!(
            "destroyed [{}]; admin RPC without a certificate refused {}; server certificate as a client refused {}; sandbox {} re-read",
            b.destroyed.join(", "),
            b.admin_rpc_without_cert_refused,
            b.server_cert_as_client_refused,
            b.sandbox.sandbox
        ),
        Ok(EventBody::Fault(b)) => format!("{}: {}", b.writer, b.reason),
    }
}

/// Appends one line with control characters escaped: the values in it come
/// from the untrusted bundle, so they must not drive the terminal or start
/// a forged line with an embedded newline.
fn push_line(out: &mut String, args: std::fmt::Arguments<'_>) {
    out.push_str(&clean(&args.to_string()));
    out.push('\n');
}

/// `push_line` with `format!` arguments.
macro_rules! safe_line {
    ($out:expr, $($arg:tt)*) => {
        push_line($out, format_args!($($arg)*))
    };
}

fn tcb_text(raw: u64) -> String {
    let t = tcb_milan_genoa(raw);
    format!("{}.{}.{}.{}", t.bootloader, t.tee, t.snp, t.microcode)
}

/// What `inspect-evidence` compares a TDX quote and its CC event log
/// with: in an offline appraisal, its release manifest (the RTMR
/// references), the local RTMR0 host entries and the expected GCE
/// instance. Without an appraisal, nothing (only what the evidence says).
#[derive(Debug, Clone, Copy, Default)]
pub struct TdxDisplay<'a> {
    /// The appraisal's release manifest.
    pub manifest: Option<&'a ReleaseManifest>,
    /// `--tdx-host-reference`'s entries.
    pub local_hosts: &'a [TdxHostReference],
    /// `--expect-gce-instance`.
    pub expected_instance: Option<&'a GceInstance>,
}

/// The TDX quote's fields, unauthenticated here (the appraisal verifies
/// the quote, its PCK chain and Intel's collateral); MROWNER against the
/// known instances; with RTMR references, the RTMR0 host the quote matches
/// and the TD configuration against it; and the CC event log, if the
/// evidence carries one.
fn describe_tdx(out: &mut String, b: &EvidenceBundle, t: &TdxEvidence, cx: &TdxDisplay<'_>) {
    let quote = t.quote_b64.as_slice();
    let rd = &b.rd;
    let q = match tdx::parse_quote(quote) {
        Ok(q) => q,
        Err(e) => {
            safe_line!(out, "tdx quote:  {} bytes: {e}", quote.len());
            describe_ccel(out, t, None, cx, None);
            return;
        }
    };
    let body = &q.body;
    safe_line!(
        out,
        "tdx quote (unauthenticated here): version {}, {} bytes, QE SVN {}, PCE SVN {}",
        q.version,
        quote.len(),
        q.qe_svn,
        q.pce_svn
    );
    safe_line!(out, "  TEE_TCB_SVN {}", hex::encode(body.tee_tcb_svn));
    safe_line!(out, "  MRSEAM {}", hex::encode(body.mr_seam));
    safe_line!(
        out,
        "  TD attributes {} debug {}",
        tdx::td_attributes_text(body.td_attributes),
        body.td_attributes & tdx::TD_ATTR_DEBUG != 0
    );
    safe_line!(out, "  XFAM 0x{:016x}", body.xfam);
    safe_line!(out, "  MRTD {}", hex::encode(body.mr_td));
    for (i, r) in body.rtmr.iter().enumerate() {
        safe_line!(out, "  RTMR{i} {}", hex::encode(r));
    }
    safe_line!(out, "  MROWNER {}", hex::encode(body.mr_owner));
    let ak = b
        .tpm
        .as_ref()
        .and_then(|t| vopenshell_client::tdx::ak_cert_instance(t.ak_cert_der_b64.as_slice()));
    let mut known: Vec<(&str, &GceInstance)> = Vec::new();
    if let Some(i) = cx.expected_instance {
        known.push(("expected instance", i));
    }
    if let Some(i) = &ak {
        known.push(("the AK certificate's instance (unverified here)", i));
    }
    safe_line!(
        out,
        "  MROWNER names: {}",
        vopenshell_client::tdx::mrowner_comparison(&body.mr_owner, &known).unwrap_or_else(|| {
            "no instance to compare (none expected, and the AK certificate names none)".into()
        })
    );
    let references = cx
        .manifest
        .and_then(vopenshell_client::tdx::rtmr_references);
    let matched = references.as_ref().and_then(|refs| {
        vopenshell_client::tdx::rtmr0_match(
            refs,
            cx.local_hosts,
            &body.rtmr[0],
            body.td_attributes,
            body.xfam,
        )
    });
    if references.is_some() {
        match &matched {
            Some(m) => {
                let c = &m.candidate;
                safe_line!(
                    out,
                    "  RTMR0 matches host {} ({}), ACPI variant {}",
                    c.host.label,
                    c.source.as_str(),
                    c.acpi_index
                );
                if m.td_config_equal {
                    safe_line!(
                        out,
                        "  TD attributes and XFAM: equal to host {}'s",
                        c.host.label
                    );
                } else {
                    safe_line!(
                        out,
                        "  TD attributes and XFAM: DIFFERENT from host {}'s (TD attributes {}, XFAM 0x{:016x})",
                        c.host.label,
                        tdx::td_attributes_text(c.host.td_attributes.0),
                        c.host.xfam.0
                    );
                }
            }
            None => {
                safe_line!(out, "  RTMR0 matches no recorded host");
                safe_line!(
                    out,
                    "  TD attributes and XFAM: no matched host to compare with"
                );
            }
        }
    }
    safe_line!(out, "  REPORTDATA {}", hex::encode(body.report_data));
    safe_line!(
        out,
        "  REPORTDATA equals bundle rd: {}",
        body.report_data == rd.0
    );
    match tdx::quote_pck_info(quote) {
        Ok(p) => safe_line!(
            out,
            "  FMSPC {}, PCK certificate issued by {}",
            p.fmspc_hex(),
            p.ca.common_name()
        ),
        Err(e) => safe_line!(out, "  FMSPC: {e}"),
    }
    match tdx::parse_pem_chain(&q.pck_chain_pem) {
        Ok(ders) => {
            for (i, der) in ders.iter().enumerate() {
                match certificate_subject(der) {
                    Ok(s) => safe_line!(out, "  PCK chain [{i}] {s}"),
                    Err(e) => safe_line!(out, "  PCK chain [{i}] {e}"),
                }
            }
        }
        Err(e) => safe_line!(out, "  PCK chain: {e}"),
    }
    describe_ccel(out, t, Some(&body.rtmr), cx, matched.as_ref());
}

/// The CC event log of a gcp-tdx bundle, if it carries one: per register,
/// each event (MR index, type, digest prefix, decoded description, whether
/// the digest covers the data) and the replay against the quote; with RTMR
/// references, each RTMR0 event's template slot. Unauthenticated here.
fn describe_ccel(
    out: &mut String,
    t: &TdxEvidence,
    quote_rtmrs: Option<&[[u8; 48]; 4]>,
    cx: &TdxDisplay<'_>,
    matched: Option<&vopenshell_client::tdx::Rtmr0Match<'_>>,
) {
    let Some(ccel) = &t.ccel_b64 else {
        return;
    };
    match vopenshell_protocol::ccel::parse(ccel.as_slice()) {
        Err(e) => safe_line!(out, "cc event log: {} bytes: {e}", ccel.len()),
        Ok(log) => {
            safe_line!(out, "cc event log (unauthenticated here):");
            let lines = vopenshell_client::tdx::ccel_lines(
                &log,
                &vopenshell_client::tdx::CcelContext {
                    quote_rtmrs,
                    references: cx
                        .manifest
                        .and_then(vopenshell_client::tdx::rtmr_references),
                    local_hosts: cx.local_hosts,
                    matched,
                },
            );
            for line in lines {
                safe_line!(out, "  {line}");
            }
        }
    }
}

/// Text rendering of a bundle.
pub fn describe(b: &EvidenceBundle) -> String {
    describe_with(b, &TdxDisplay::default())
}

/// Text rendering of a bundle, its TDX quote and CC event log compared
/// with `cx`.
pub fn describe_with(b: &EvidenceBundle, cx: &TdxDisplay<'_>) -> String {
    let mut out = String::new();
    safe_line!(
        &mut out,
        "platform:   {} (bundle v{})",
        b.platform,
        b.version
    );
    safe_line!(&mut out, "boot id:    {}", b.boot_id);
    safe_line!(&mut out, "TLS key:    sha256 {}", b.endpoint_spki_sha256);
    safe_line!(&mut out, "nonce:      {}", b.nonce_b64.to_b64());
    safe_line!(&mut out, "rd:         {}", b.rd);
    match replay(&b.ledger) {
        Ok(o) => {
            safe_line!(
                &mut out,
                "ledger:     {} events, phase {}, head {}",
                o.len,
                o.phase,
                o.head
            );
            match vopenshell_policy_check::parse_ledger(&b.ledger) {
                Ok(p) => safe_line!(&mut out, "deployment: {}", deployment_text(&p.tracker)),
                Err(e) => safe_line!(&mut out, "deployment: REFUSED BY THE LEDGER RULES: {e}"),
            }
        }
        Err(e) => {
            safe_line!(&mut out, "ledger:     DOES NOT REPLAY: {e}");
        }
    }
    for ev in &b.ledger {
        safe_line!(
            &mut out,
            "  {:>2} {:<13} {}  {}",
            ev.seq,
            ev.kind.as_str(),
            &ev.digest.to_hex()[..16],
            event_summary(ev)
        );
    }
    safe_line!(&mut out, "live:");
    for c in &b.live.containers {
        safe_line!(
            &mut out,
            "  container {} {} {} of {:?} running={} started {} restarts {} image {}",
            c.id.chars().take(12).collect::<String>(),
            c.name,
            c.role,
            c.owner,
            c.running,
            c.started_at,
            c.restart_count,
            c.image_id
        );
    }
    safe_line!(
        &mut out,
        "  units dockerd {} gateway {} guest {}",
        b.live.units.dockerd,
        b.live.units.openshell_gateway,
        b.live.units.vopenshell_guest
    );
    let pcrs = |out: &mut String, pcrs: &std::collections::BTreeMap<u8, Digest32>| {
        for (i, v) in pcrs {
            safe_line!(out, "  PCR {i:>2}  {v}");
        }
    };
    if let Some(m) = &b.mock {
        safe_line!(
            &mut out,
            "mock:       signer {} (proves nothing about hardware)",
            m.signer_pubkey_b64.to_b64()
        );
        pcrs(&mut out, &m.pcrs);
    }
    if let Some(s) = &b.snp {
        match parse_snp_report_fields(s.report_b64.as_slice()) {
            Ok(f) => {
                safe_line!(
                    &mut out,
                    "snp report (unauthenticated here): version {} vmpl {} debug {} sig algo {}",
                    f.version,
                    f.vmpl,
                    f.debug_allowed(),
                    f.signature_algo
                );
                safe_line!(
                    &mut out,
                    "  reported TCB {} current {} committed {} launch {}",
                    tcb_text(f.reported_tcb_raw),
                    tcb_text(f.current_tcb_raw),
                    tcb_text(f.committed_tcb_raw),
                    tcb_text(f.launch_tcb_raw)
                );
                safe_line!(&mut out, "  measurement {}", hex::encode(f.measurement));
                safe_line!(
                    &mut out,
                    "  chip id {}{}",
                    &hex::encode(f.chip_id)[..32],
                    if f.chip_id_masked() {
                        " (masked)"
                    } else {
                        "..."
                    }
                );
                safe_line!(
                    &mut out,
                    "  REPORT_DATA equals bundle rd: {}",
                    f.report_data == b.rd.0
                );
            }
            Err(e) => {
                safe_line!(&mut out, "snp report: {e}");
            }
        }
        safe_line!(
            &mut out,
            "  VCEK in bundle: {}",
            if s.vcek_der_b64.is_some() {
                "yes"
            } else {
                "no"
            }
        );
    }
    if let Some(t) = &b.tdx {
        describe_tdx(&mut out, b, t, cx);
    }
    if let Some(t) = &b.tpm {
        safe_line!(
            &mut out,
            "tpm:        AK public {} bytes, AK cert {} bytes, {} intermediates, quote {} bytes",
            t.ak_public_b64.len(),
            t.ak_cert_der_b64.len(),
            t.ak_intermediates_der_b64.len(),
            t.quote_attest_b64.len()
        );
        pcrs(&mut out, &t.pcrs);
    }
    out
}

/// Prints the bundle and, with `--nonce`, `--owner-pub` and `--manifest`,
/// an offline appraisal.
pub async fn run(args: InspectArgs, ctx: &Ctx) -> anyhow::Result<ExitCode> {
    // Expectations are checked only by an appraisal: refuse them rather
    // than print the bundle and exit 0 as if they held.
    anyhow::ensure!(
        args.nonce.is_some() || args.expect.is_empty(),
        "expectations (--access, --expect-*) need an offline appraisal: give --nonce, \
         --owner-pub and --manifest"
    );
    let bytes = vopenshell_client::state::read_bounded(&args.file, MAX_EVIDENCE_BYTES as u64)?;
    let bundle = parse_bundle(&bytes)?;
    let appraisal = match (&args.nonce, &args.owner_pub, &args.manifest) {
        (Some(n), Some(o), Some(m)) => {
            let nonce = vopenshell_protocol::bytes::b64_decode(n.trim())
                .map_err(|e| anyhow::anyhow!("--nonce: {e}"))?;
            let owner = vopenshell_client::keys::parse_public_key(o)?;
            let manifest = vopenshell_client::state::load_manifest(m)?;
            let peer = args
                .peer_spki
                .as_deref()
                .map(Digest32::from_hex)
                .transpose()
                .map_err(|e| anyhow::anyhow!("--peer-spki: {e}"))?;
            let stage = parse_stage(&args.stage)?;
            args.expect.check_stage(stage)?;
            let trust = crate::TrustArgs {
                manifest: m.clone(),
                min_tcb: args.min_tcb.clone(),
                min_tdx_tcb_eval: args.min_tdx_tcb_eval,
                allow_mock: args.allow_mock,
                mock_signers: args.mock_signers.clone(),
                no_fetch: true,
                tdx_anchor: args.tdx_anchor.clone(),
                tdx_host_reference: args.tdx_host_reference.clone(),
                expect_gce_instance: args.expect_gce_instance.clone(),
            };
            let anchors = trust.anchors(manifest.platform)?;
            let mut policy = trust.policy(&manifest)?;
            args.expect.apply(&mut policy)?;
            let at = args.at.as_deref().map(parse_time).transpose()?;
            // Downloads are off, so only the cache is read: the state
            // directory's, or with `--collateral` that directory alone.
            let state = match &args.collateral {
                Some(dir) => StateDir::at(dir).with_collateral_dir(dir),
                None => ctx.state()?,
            };
            let collected = collect(
                &bundle,
                &state,
                &trust.collect(&anchors, &manifest, &policy),
            )
            .await;
            let record = AppraisalRecord {
                appraised_at_unix: at.unwrap_or_else(vopenshell_client::state::now_unix),
                nonce,
                tls_peer_spki_sha256: peer,
                owner_pubkey: owner,
                access: args.expect.access()?,
                stage,
                policy,
                manifest,
                anchors,
                collateral: collected.collateral,
                deploy: None,
                claim_tree_version: ClaimTreeVersion::CURRENT,
            };
            let (tree, _, _) = record.appraise(&bundle);
            Some((tree, collected.notes, stage, record))
        }
        _ => None,
    };
    print_inspection(&args, &bundle, appraisal.as_ref(), ctx)
}

/// Prints the bundle and the appraisal, if any; exit code from the
/// verdict.
fn print_inspection(
    args: &InspectArgs,
    bundle: &EvidenceBundle,
    appraisal: Option<&(ClaimTree, Vec<String>, Stage, AppraisalRecord)>,
    ctx: &Ctx,
) -> anyhow::Result<ExitCode> {
    if ctx.json {
        let events: Vec<serde_json::Value> = bundle
            .ledger
            .iter()
            .map(|e| {
                serde_json::json!({
                    "seq": e.seq,
                    "kind": e.kind,
                    "digest": e.digest,
                    "summary": event_summary(e),
                })
            })
            .collect();
        let rep = replay(&bundle.ledger).ok();
        print_json(&serde_json::json!({
            "platform": bundle.platform,
            "boot_id": bundle.boot_id,
            "endpoint_spki_sha256": bundle.endpoint_spki_sha256,
            "ledger_replays": rep.is_some(),
            "phase": rep.map(|o| o.phase),
            "head": rep.map(|o| o.head),
            "events": events,
            "live": bundle.live,
            "appraisal": appraisal.map(|(t, notes, _, record)| {
                let mut v = serde_json::json!({
                    "tree": t,
                    "notes": notes,
                });
                // gcp-tdx with RTMR references only, as `verify --json`.
                let mode =
                    vopenshell_client::tdx::mode(bundle.platform, &record.manifest, &record.policy);
                if let Some(anchor) = vopenshell_client::tdx::anchor_name(mode) {
                    v["tdx_anchor"] = serde_json::json!(anchor);
                }
                v
            }),
        }))?;
    } else {
        let cx = match appraisal {
            Some((_, _, _, record)) => TdxDisplay {
                manifest: Some(&record.manifest),
                local_hosts: &record.policy.tdx_host_references,
                expected_instance: record.policy.expected_gce_instance.as_ref(),
            },
            None => TdxDisplay::default(),
        };
        print!("{}", describe_with(bundle, &cx));
        if let Some((tree, notes, stage, record)) = appraisal {
            println!();
            print!(
                "{}",
                render_tree(tree, Some(stage_name(*stage)), &ctx.style)
            );
            let mode =
                vopenshell_client::tdx::mode(bundle.platform, &record.manifest, &record.policy);
            if let Some(anchor) = vopenshell_client::tdx::anchor_text(mode) {
                println!("TDX anchor: {anchor}");
            }
            if args.peer_spki.is_none() {
                println!("(offline: no --peer-spki, so the channel claim cannot pass)");
            }
            for n in notes {
                println!("  - {}", clean(n));
            }
        }
    }
    Ok(match appraisal {
        Some((t, _, _, _)) => exit_for(t.verdict),
        None => ExitCode::SUCCESS,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use vopenshell_protocol::{
        Base64Bytes, BootId, ContainerRole, Digest64, LiveContainer, LiveState, LiveUnits, Platform,
    };

    /// Untrusted container IDs are shortened by character, never by byte
    /// index (a multi-byte character across byte 12 must not panic).
    #[test]
    fn describe_survives_hostile_container_ids() {
        let b = EvidenceBundle {
            version: 1,
            platform: Platform::Mock,
            nonce_b64: Base64Bytes(vec![0; 32]),
            boot_id: BootId::ZERO,
            endpoint_spki_sha256: Digest32::ZERO,
            live: LiveState {
                containers: vec![LiveContainer {
                    id: "abcdefghijk\u{00e9}xyz".into(),
                    name: "n".into(),
                    running: true,
                    started_at: "t".into(),
                    restart_count: 0,
                    image_id: "i".into(),
                    role: ContainerRole::Workload,
                    owner: "demo".into(),
                }],
                units: LiveUnits {
                    dockerd: String::new(),
                    openshell_gateway: String::new(),
                    vopenshell_guest: String::new(),
                },
            },
            ledger: vec![],
            rd: Digest64::ZERO,
            tpm: None,
            snp: None,
            tdx: None,
            mock: None,
        };
        let text = describe(&b);
        assert!(
            text.contains("container abcdefghijk\u{00e9} n workload of \"demo\""),
            "{text}"
        );

        // Control characters from the bundle are escaped, and an embedded
        // newline cannot start a line of its own.
        let mut hostile = b;
        hostile.live.containers[0].name = "x\x1b[2J\x1b]0;t\x07\nverdict: PASS\u{9b}".into();
        hostile.live.units.dockerd = "\r\x7f".into();
        let text = describe(&hostile);
        assert!(
            !text.chars().any(|c| c.is_control() && c != '\n'),
            "{text:?}"
        );
        assert!(
            text.contains("x\\u{1b}[2J\\u{1b}]0;t\\u{7}\\u{a}verdict: PASS\\u{9b} workload"),
            "{text}"
        );
        assert!(!text.lines().any(|l| l.starts_with("verdict")), "{text}");
        assert!(
            text.contains("units dockerd \\u{d}\\u{7f} gateway"),
            "{text}"
        );
    }

    /// The TDX section shows the real quote's fields (unauthenticated),
    /// and a quote that does not parse is named, not printed.
    #[test]
    fn describe_shows_tdx_quote_fields() {
        let quote = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../verifier/tests/data/gcp-tdx-2026-10-09/quote.bin"),
        )
        .unwrap();
        let mut b = EvidenceBundle {
            version: 1,
            platform: Platform::GcpTdx,
            nonce_b64: Base64Bytes(vec![0; 32]),
            boot_id: BootId::ZERO,
            endpoint_spki_sha256: Digest32::ZERO,
            live: LiveState {
                containers: vec![],
                units: LiveUnits {
                    dockerd: String::new(),
                    openshell_gateway: String::new(),
                    vopenshell_guest: String::new(),
                },
            },
            ledger: vec![],
            // The sample's REPORTDATA is 64 x 'A'.
            rd: Digest64([b'A'; 64]),
            tpm: None,
            snp: None,
            tdx: Some(vopenshell_protocol::TdxEvidence {
                quote_b64: Base64Bytes(quote.clone()),
                ccel_b64: None,
            }),
            mock: None,
        };
        let text = describe(&b);
        for want in [
            "tdx quote (unauthenticated here): version 4, 4935 bytes, QE SVN ",
            "  TEE_TCB_SVN 0f010a00000000000000000000000000\n",
            "  TD attributes 0x0000000010000000 (SEPT_VE_DISABLE) debug false\n",
            "  XFAM 0x00000000000602e7\n",
            "  MRTD c1ee9c16e3afc506cfe042c5b846a368528f3b37618eafb27469bc114cf914e9222c91618470e7f2b28ac360968270a5\n",
            &format!("  RTMR3 {}\n", "00".repeat(48)),
            &format!("  REPORTDATA {}\n", "41".repeat(64)),
            "  REPORTDATA equals bundle rd: true\n",
            "  FMSPC 00806f050000, PCK certificate issued by Intel SGX PCK Platform CA\n",
            "  PCK chain [0] C=US,ST=CA,L=Santa Clara,O=Intel Corporation,CN=Intel SGX PCK Certificate\n",
            "  PCK chain [1] C=US,ST=CA,L=Santa Clara,O=Intel Corporation,CN=Intel SGX PCK Platform CA\n",
            "  PCK chain [2] C=US,ST=CA,L=Santa Clara,O=Intel Corporation,CN=Intel SGX Root CA\n",
        ] {
            assert!(text.contains(want), "{want:?}:\n{text}");
        }
        assert!(
            text.contains("  MRSEAM ") && text.contains("  RTMR0 "),
            "{text}"
        );
        b.rd = Digest64::ZERO;
        assert!(describe(&b).contains("  REPORTDATA equals bundle rd: false\n"));
        // A truncated quote: the parser's error, no field.
        b.tdx = Some(vopenshell_protocol::TdxEvidence {
            quote_b64: Base64Bytes(quote[..100].to_vec()),
            ccel_b64: None,
        });
        let text = describe(&b);
        assert!(text.contains("tdx quote:  100 bytes: TDX: "), "{text}");
        assert!(!text.contains("MRTD"), "{text}");
    }
}
