// SPDX-License-Identifier: Apache-2.0

//! `vopenshell collect`: download collateral into the local cache so that
//! later appraisals (including `--no-fetch` and `inspect-evidence`) need
//! no network. Nothing is appraised here.
//!
//! Complete means: gcp-snp, a VCEK and the AK intermediates; gcp-tdx, the
//! AK intermediates and Intel's TCB info, QE identity, PCK CRL and root CA
//! CRL; mock, nothing. Exit 2 when incomplete.
//!
//! With `--endpoint`, the fetched bundle carries the TD's CC event log when
//! `--with-ccel` asks for it, or `--manifest` is gcp-tdx with RTMR
//! references (as the appraising commands ask), so `--save-evidence` keeps
//! it for `inspect-evidence`.
//!
//! gcp-tdx: a cached TCB info or QE identity is reused until its own
//! `nextUpdate`, unless its `tcbEvaluationDataNumber` is below the minimum
//! of the appraisal that will use the cache, which `--manifest` and
//! `--min-tdx-tcb-eval` give (the larger of the two, as the appraisal
//! computes it); then it is downloaded again. Without them the minimum is
//! 0, so after a TCB recovery raised the minimum, a copy before its
//! `nextUpdate` would be kept and a later `--no-fetch` or
//! `inspect-evidence` appraisal would FAIL platform.tdx on it.

use std::path::PathBuf;
use std::process::ExitCode;

use vopenshell_client::collect::{CollectOptions, collect, min_tdx_tcb_evaluation_data_number};
use vopenshell_client::evidence::{fetch_evidence, fresh_nonce, parse_bundle};
use vopenshell_client::{AttestedConnection, Endpoint};
use vopenshell_protocol::{EvidenceBundle, Platform, ReleaseManifest};
use vopenshell_verifier::{Collateral, LocalPolicy, TdxCollateral, TrustAnchors};

use crate::Ctx;
use crate::output::{clean, print_json};

/// Arguments.
#[derive(Debug, Clone, clap::Args)]
pub struct CollectArgs {
    /// A saved evidence bundle (JSON).
    #[arg(
        long,
        value_name = "FILE",
        conflicts_with = "endpoint",
        required_unless_present = "endpoint"
    )]
    pub evidence: Option<PathBuf>,
    /// Fetch fresh evidence from this endpoint first (not appraised).
    #[arg(long, value_name = "URL")]
    pub endpoint: Option<String>,
    /// With `--endpoint`: save the fetched bundle to this file, and print
    /// the nonce and TLS key hash `inspect-evidence` needs to appraise it.
    #[arg(long, value_name = "FILE", requires = "endpoint")]
    pub save_evidence: Option<PathBuf>,
    /// With `--endpoint`: ask a gcp-tdx endpoint for the TD's CC event log
    /// too (`tdx.ccel_b64`; the endpoint of a release before it answers
    /// 400). Also asked for, without this flag, when `--manifest` is
    /// gcp-tdx with RTMR references.
    #[arg(long, requires = "endpoint")]
    pub with_ccel: bool,
    /// The release manifest (JSON) of the appraisal that will use the
    /// cache, for its minimum Intel TCB evaluation data number (gcp-tdx):
    /// a cached TCB info or QE identity below it is downloaded again. The
    /// manifest's platform must be the evidence's.
    #[arg(long, value_name = "FILE")]
    pub manifest: Option<PathBuf>,
    /// The `--min-tdx-tcb-eval` of the appraisal that will use the cache
    /// (gcp-tdx only): a cached TCB info or QE identity below it, or below
    /// the manifest's minimum if that is larger, is downloaded again.
    /// After a TCB recovery raised the minimum, give the new manifest or
    /// this flag: without either, a cached copy is kept until its
    /// `nextUpdate`, and a later `--no-fetch` or `inspect-evidence`
    /// appraisal with the raised minimum FAILs on it.
    #[arg(long = "min-tdx-tcb-eval", value_name = "N")]
    pub min_tdx_tcb_eval: Option<u32>,
}

/// The minimum Intel `tcbEvaluationDataNumber` of the appraisal that will
/// use the cache, for evidence of `platform`: the larger of the manifest's
/// and `flag` (the appraisal's rule), else `flag`, else 0. A manifest of
/// another platform than the evidence's, and `flag` with evidence other
/// than gcp-tdx, are refused.
pub fn tdx_minimum(
    platform: Platform,
    manifest: Option<&ReleaseManifest>,
    flag: Option<u32>,
) -> anyhow::Result<u32> {
    let Some(m) = manifest else {
        match platform {
            Platform::GcpTdx => {}
            Platform::GcpSnp | Platform::Mock => anyhow::ensure!(
                flag.is_none(),
                "--min-tdx-tcb-eval applies to gcp-tdx evidence only, not to the evidence's \
                 platform {platform}"
            ),
        }
        return Ok(flag.unwrap_or(0));
    };
    crate::check_tcb_flags(m.platform, false, flag)?;
    anyhow::ensure!(
        m.platform == platform,
        "the manifest is for {}, but the evidence is {platform}",
        m.platform
    );
    let policy = LocalPolicy {
        min_tdx_tcb_evaluation_data_number: flag,
        ..LocalPolicy::default()
    };
    Ok(min_tdx_tcb_evaluation_data_number(m, &policy))
}

/// The collection options: downloads allowed, the AMD products of
/// `anchors` (the built-in anchors of the evidence's platform), and the
/// TDX minimum.
fn options(anchors: &TrustAnchors, min_tdx: u32) -> CollectOptions {
    let mut opts = CollectOptions {
        min_tdx_tcb_evaluation_data_number: min_tdx,
        ..CollectOptions::default()
    };
    if !anchors.amd_products.is_empty() {
        opts.products = anchors.amd_products.clone();
    }
    opts
}

/// Collects and prints what was found.
pub async fn run(args: CollectArgs, ctx: &Ctx) -> anyhow::Result<ExitCode> {
    let state = ctx.state()?;
    // The manifest, and a TCB flag of another platform, are checked
    // before anything is fetched.
    let manifest = args
        .manifest
        .as_deref()
        .map(vopenshell_client::state::load_manifest)
        .transpose()?;
    // clap drops `requires = "endpoint"` while `--evidence`, which
    // conflicts with it, is given: refuse here instead.
    anyhow::ensure!(
        !args.with_ccel || args.endpoint.is_some(),
        "--with-ccel needs --endpoint: a saved bundle is used as it is"
    );
    if let Some(m) = &manifest {
        crate::check_tcb_flags(m.platform, false, args.min_tdx_tcb_eval)?;
        anyhow::ensure!(
            !args.with_ccel || m.platform == Platform::GcpTdx,
            "--with-ccel applies to gcp-tdx only, not to the manifest's platform {}",
            m.platform
        );
    }
    let include_ccel = asks_for_ccel(args.endpoint.is_some(), args.with_ccel, manifest.as_ref());
    let mut saved = None;
    let bundle = match (&args.evidence, &args.endpoint) {
        (Some(p), _) => parse_bundle(&vopenshell_client::state::read_bounded(
            p,
            vopenshell_client::evidence::MAX_EVIDENCE_BYTES as u64,
        )?)?,
        (None, Some(e)) => {
            let endpoint = Endpoint::parse(e)?;
            let mut conn = AttestedConnection::connect(&endpoint).await?;
            let nonce = fresh_nonce()?;
            let b = fetch_evidence(&mut conn, &nonce, include_ccel).await?;
            if let Some(p) = &args.save_evidence {
                std::fs::write(p, serde_json::to_vec_pretty(&b)?)
                    .map_err(|e| anyhow::anyhow!("cannot write {}: {e}", p.display()))?;
                // What `inspect-evidence --nonce --peer-spki` needs to
                // appraise the saved bundle offline (as `verify` prints).
                saved = Some((
                    p.clone(),
                    vopenshell_protocol::bytes::b64_encode(&nonce),
                    conn.peer_spki_sha256,
                ));
            }
            b
        }
        (None, None) => anyhow::bail!("give --evidence FILE or --endpoint URL"),
    };
    let min_tdx = tdx_minimum(bundle.platform, manifest.as_ref(), args.min_tdx_tcb_eval)?;
    let anchors = TrustAnchors::builtin_for(bundle.platform)
        .map_err(|e| anyhow::anyhow!("built-in trust anchors failed their pin check: {e}"))?;
    let opts = options(&anchors, min_tdx);
    state.ensure()?;
    let mut out = collect(&bundle, &state, &opts).await;
    let ccel_bytes = bundle
        .tdx
        .as_ref()
        .and_then(|t| t.ccel_b64.as_ref())
        .map(|c| c.len());
    if let Some(note) = missing_ccel_note(include_ccel, bundle.platform, ccel_bytes) {
        out.notes.push(note.into());
    }
    let complete = is_complete(&bundle, &anchors, &out.collateral);
    if ctx.json {
        let mut doc = serde_json::json!({
            "platform": bundle.platform,
            "vcek": out.collateral.vcek_der.is_some(),
            "ak_intermediates": out.collateral.ak_intermediates_der.len(),
            "complete": complete,
            "cache": state.collateral_dir(),
            "notes": out.notes,
            "saved_evidence": saved.as_ref().map(|(p, nonce, spki)| serde_json::json!({
                "path": p,
                "nonce_b64": nonce,
                "tls_peer_spki_sha256": spki,
            })),
        });
        // gcp-tdx only, so the other platforms' output is unchanged.
        match bundle.platform {
            vopenshell_protocol::Platform::GcpTdx => {
                doc["tdx"] = tdx_json(out.collateral.tdx.as_ref(), min_tdx, ccel_bytes);
            }
            vopenshell_protocol::Platform::GcpSnp | vopenshell_protocol::Platform::Mock => {}
        }
        print_json(&doc)?;
    } else {
        if let Some((p, nonce, spki)) = &saved {
            eprintln!(
                "evidence saved to {} (nonce {nonce}, TLS key sha256 {spki})",
                p.display()
            );
        }
        println!("platform:  {}", bundle.platform);
        println!("cache:     {}", state.collateral_dir().display());
        match bundle.platform {
            vopenshell_protocol::Platform::Mock => {
                println!("mock evidence needs no collateral");
            }
            vopenshell_protocol::Platform::GcpTdx => {
                println!("minimum:   Intel tcbEvaluationDataNumber {min_tdx}");
                println!("{}", ccel_line(ccel_bytes));
            }
            vopenshell_protocol::Platform::GcpSnp => {}
        }
        for n in &out.notes {
            println!("  - {}", clean(n));
        }
        if !complete {
            println!(
                "collateral is incomplete; appraisal will report NOT_READY for the missing parts"
            );
        }
    }
    Ok(if complete {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    })
}

/// True if the collateral `bundle`'s platform needs is all there (from the
/// collection, the bundle or the built-in anchors).
fn is_complete(bundle: &EvidenceBundle, anchors: &TrustAnchors, c: &Collateral) -> bool {
    let ak = || {
        !c.ak_intermediates_der.is_empty()
            || !anchors.google_ak_intermediates_der.is_empty()
            || bundle
                .tpm
                .as_ref()
                .is_some_and(|t| !t.ak_intermediates_der_b64.is_empty())
    };
    match bundle.platform {
        vopenshell_protocol::Platform::Mock => true,
        vopenshell_protocol::Platform::GcpSnp => {
            let vcek = c.vcek_der.is_some()
                || bundle
                    .snp
                    .as_ref()
                    .is_some_and(|s| s.vcek_der_b64.is_some());
            vcek && ak()
        }
        vopenshell_protocol::Platform::GcpTdx => {
            let intel = c.tdx.as_ref().is_some_and(|t| {
                t.tcb_info.is_some()
                    && t.qe_identity.is_some()
                    && t.pck_crl_der.is_some()
                    && t.root_ca_crl_der.is_some()
            });
            intel && ak()
        }
    }
}

/// The `tdx` key of the JSON output: which Intel items were collected, the
/// minimum `tcbEvaluationDataNumber` they were collected for, and the size
/// of the bundle's CC event log (`ccel_bytes`, null without one).
fn tdx_json(c: Option<&TdxCollateral>, min: u32, ccel_bytes: Option<usize>) -> serde_json::Value {
    let d = TdxCollateral::default();
    let c = c.unwrap_or(&d);
    serde_json::json!({
        "tcb_info": c.tcb_info.is_some(),
        "qe_identity": c.qe_identity.is_some(),
        "pck_crl": c.pck_crl_der.is_some(),
        "root_ca_crl": c.root_ca_crl_der.is_some(),
        "min_tcb_evaluation_data_number": min,
        "ccel_bytes": ccel_bytes,
    })
}

/// True if the TD's CC event log is asked of the endpoint: only with
/// `--endpoint` (a saved bundle is used as it is), when `--with-ccel` asks
/// for it, or, as the appraisals ask, when the manifest is gcp-tdx with
/// RTMR references.
fn asks_for_ccel(endpoint: bool, with_ccel: bool, manifest: Option<&ReleaseManifest>) -> bool {
    endpoint && (with_ccel || manifest.is_some_and(vopenshell_client::tdx::has_rtmr_references))
}

/// The note when the log was asked of the endpoint (`asked`, from
/// [`asks_for_ccel`]) and its gcp-tdx bundle has none.
fn missing_ccel_note(
    asked: bool,
    platform: Platform,
    ccel_bytes: Option<usize>,
) -> Option<&'static str> {
    (asked && platform == Platform::GcpTdx && ccel_bytes.is_none()).then_some(
        "the endpoint sent no CC event log (attestd could not read the TD's, or the release has \
         none); the RTMRs are still appraised from the quote",
    )
}

/// The text output's line on the bundle's CC event log (gcp-tdx).
fn ccel_line(ccel_bytes: Option<usize>) -> String {
    match ccel_bytes {
        Some(n) => format!("CC log:    {n} bytes, in the evidence"),
        None => "CC log:    none in the evidence".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vopenshell_protocol::{
        Base64Bytes, BootId, Digest32, Digest64, LiveState, LiveUnits, Platform, TdxEvidence,
        TpmEvidence,
    };
    use vopenshell_verifier::SignedJson;

    fn bundle(platform: Platform) -> EvidenceBundle {
        EvidenceBundle {
            version: 1,
            platform,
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
            rd: Digest64::ZERO,
            tpm: Some(TpmEvidence {
                ak_public_b64: Base64Bytes(vec![]),
                ak_cert_der_b64: Base64Bytes(vec![]),
                ak_intermediates_der_b64: vec![],
                quote_attest_b64: Base64Bytes(vec![]),
                quote_signature_b64: Base64Bytes(vec![]),
                pcr_bank: vopenshell_protocol::HashAlg::Sha256,
                pcrs: Default::default(),
                event_log_b64: None,
            }),
            snp: None,
            tdx: Some(TdxEvidence {
                quote_b64: Base64Bytes(vec![1]),
                ccel_b64: None,
            }),
            mock: None,
        }
    }

    /// gcp-tdx is complete with the four Intel items and AK
    /// intermediates, and incomplete without any one of them.
    #[test]
    fn gcp_tdx_completeness() {
        let b = bundle(Platform::GcpTdx);
        let anchors = TrustAnchors::builtin_for(Platform::GcpTdx).unwrap();
        let no_inter = TrustAnchors {
            google_ak_intermediates_der: vec![],
            ..anchors.clone()
        };
        let sj = || {
            Some(SignedJson {
                body: b"{}".to_vec(),
                issuer_chain_der: vec![vec![1]],
            })
        };
        let full = TdxCollateral {
            tcb_info: sj(),
            qe_identity: sj(),
            pck_crl_der: Some(vec![1]),
            root_ca_crl_der: Some(vec![2]),
        };
        let with = |t: Option<TdxCollateral>, ak: bool| Collateral {
            ak_intermediates_der: if ak { vec![vec![3]] } else { vec![] },
            tdx: t,
            ..Collateral::default()
        };
        assert!(is_complete(&b, &no_inter, &with(Some(full.clone()), true)));
        // The built-in anchors carry Google's AK intermediates.
        assert!(is_complete(&b, &anchors, &with(Some(full.clone()), false)));
        assert!(!is_complete(
            &b,
            &no_inter,
            &with(Some(full.clone()), false)
        ));
        assert!(!is_complete(&b, &no_inter, &with(None, true)));
        for missing in [
            TdxCollateral {
                tcb_info: None,
                ..full.clone()
            },
            TdxCollateral {
                qe_identity: None,
                ..full.clone()
            },
            TdxCollateral {
                pck_crl_der: None,
                ..full.clone()
            },
            TdxCollateral {
                root_ca_crl_der: None,
                ..full.clone()
            },
        ] {
            assert!(!is_complete(&b, &no_inter, &with(Some(missing), true)));
        }
        // A VCEK does not complete a gcp-tdx bundle.
        let vcek = Collateral {
            vcek_der: Some(vec![1]),
            ak_intermediates_der: vec![vec![3]],
            ..Collateral::default()
        };
        assert!(!is_complete(&b, &no_inter, &vcek));
        // ... nor Intel collateral a gcp-snp bundle.
        let mut snp = bundle(Platform::GcpSnp);
        snp.tdx = None;
        assert!(!is_complete(
            &snp,
            &no_inter,
            &with(Some(full.clone()), true)
        ));
        assert!(is_complete(&snp, &no_inter, &vcek));
        assert!(is_complete(
            &bundle(Platform::Mock),
            &no_inter,
            &Collateral::default()
        ));

        assert_eq!(
            tdx_json(
                Some(&TdxCollateral {
                    qe_identity: None,
                    ..full
                }),
                21,
                Some(2892)
            ),
            serde_json::json!({
                "tcb_info": true,
                "qe_identity": false,
                "pck_crl": true,
                "root_ca_crl": true,
                "min_tcb_evaluation_data_number": 21,
                "ccel_bytes": 2892,
            })
        );
        // Without a CC event log, `ccel_bytes` is null, not absent.
        assert_eq!(
            tdx_json(None, 0, None),
            serde_json::json!({
                "tcb_info": false,
                "qe_identity": false,
                "pck_crl": false,
                "root_ca_crl": false,
                "min_tcb_evaluation_data_number": 0,
                "ccel_bytes": null,
            })
        );
    }

    /// The manifest of the committed vector `name`.
    fn vector_manifest(name: &str) -> ReleaseManifest {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../verifier/tests/fixtures/mock")
            .join(format!("{name}.json"));
        let f: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        serde_json::from_value(f["manifest"].clone()).unwrap()
    }

    /// The CC event log is asked of an endpoint only (a saved bundle is
    /// used as it is), with `--with-ccel` or a gcp-tdx manifest with RTMR
    /// references; the note that none came is printed only when it was
    /// asked of an endpoint and a gcp-tdx bundle has none; the text line
    /// and `tdx.ccel_bytes` give the log's size.
    #[test]
    fn the_cc_event_log_is_asked_for_and_reported() {
        let rtmr = vector_manifest("gcp-tdx-testpki-td-restricted");
        let legacy = vector_manifest("gcp-tdx-testpki-restricted-deployed");
        assert!(vopenshell_client::tdx::has_rtmr_references(&rtmr));
        assert!(!vopenshell_client::tdx::has_rtmr_references(&legacy));
        for (endpoint, with_ccel, m, want) in [
            (true, false, Some(&rtmr), true),
            (true, true, None, true),
            (true, true, Some(&legacy), true),
            (true, false, Some(&legacy), false),
            (true, false, None, false),
            // A saved bundle: nothing is asked, whatever the manifest.
            (false, false, Some(&rtmr), false),
            (false, false, None, false),
        ] {
            assert_eq!(
                asks_for_ccel(endpoint, with_ccel, m),
                want,
                "{endpoint} {with_ccel} {:?}",
                m.map(|m| m.platform)
            );
        }

        let note = "the endpoint sent no CC event log (attestd could not read the TD's, or the \
                    release has none); the RTMRs are still appraised from the quote";
        assert_eq!(missing_ccel_note(true, Platform::GcpTdx, None), Some(note));
        // `collect --evidence saved.json --manifest <RTMR manifest>`
        // contacted no endpoint: no note.
        let saved = asks_for_ccel(false, false, Some(&rtmr));
        assert_eq!(missing_ccel_note(saved, Platform::GcpTdx, None), None);
        assert_eq!(missing_ccel_note(true, Platform::GcpTdx, Some(1)), None);
        for p in [Platform::GcpSnp, Platform::Mock] {
            assert_eq!(missing_ccel_note(true, p, None), None);
        }

        assert_eq!(
            ccel_line(Some(2892)),
            "CC log:    2892 bytes, in the evidence"
        );
        assert_eq!(ccel_line(None), "CC log:    none in the evidence");
    }

    fn manifest(platform: Platform, min: Option<u32>) -> ReleaseManifest {
        ReleaseManifest {
            version: 1,
            platform,
            release_id: String::new(),
            image_name: String::new(),
            openshell_commit: String::new(),
            golden_pcrs: Default::default(),
            recorded_pcrs: Default::default(),
            artifacts: Default::default(),
            tcb_floor: None,
            tdx: min.map(|n| vopenshell_protocol::TdxReference {
                mrtd: vopenshell_protocol::Digest48([1; 48]),
                min_tcb_evaluation_data_number: n,
                firmware_sha384: None,
                rtmr1: None,
                rtmr2: None,
                rtmr0: None,
            }),
        }
    }

    /// `collect` refreshes the cache for the minimum the later appraisal
    /// requires: the larger of the manifest's and `--min-tdx-tcb-eval`
    /// (the appraisal's rule), so that a TCB info or QE identity cached
    /// below a raised minimum is downloaded again rather than kept until
    /// its `nextUpdate` (the client's collection tests show that it then
    /// is). Without either the minimum is 0, as before.
    #[test]
    fn the_tdx_minimum_is_the_appraisals() {
        let tdx = Platform::GcpTdx;
        for (manifest_min, flag, want) in [
            (None, None, 0),
            (None, Some(21), 21),
            (Some(20), None, 20),
            (Some(21), None, 21),
            (Some(20), Some(22), 22),
            (Some(22), Some(20), 22),
        ] {
            let m = manifest_min.map(|n| manifest(tdx, Some(n)));
            assert_eq!(
                tdx_minimum(tdx, m.as_ref(), flag).unwrap(),
                want,
                "{manifest_min:?} {flag:?}"
            );
            // The minimum reaches the collection options.
            let anchors = TrustAnchors::builtin_for(tdx).unwrap();
            let opts = options(&anchors, want);
            assert_eq!(opts.min_tdx_tcb_evaluation_data_number, want);
            assert!(opts.fetch);
        }
        // The appraisal's own function gives the same.
        let m = manifest(tdx, Some(20));
        let policy = LocalPolicy {
            min_tdx_tcb_evaluation_data_number: Some(23),
            ..LocalPolicy::default()
        };
        assert_eq!(
            tdx_minimum(tdx, Some(&m), Some(23)).unwrap(),
            min_tdx_tcb_evaluation_data_number(&m, &policy)
        );

        // gcp-snp and mock: nothing to raise; the flag is refused, with or
        // without a manifest.
        for p in [Platform::GcpSnp, Platform::Mock] {
            assert_eq!(tdx_minimum(p, None, None).unwrap(), 0);
            assert_eq!(tdx_minimum(p, Some(&manifest(p, None)), None).unwrap(), 0);
            let e = tdx_minimum(p, None, Some(20)).unwrap_err().to_string();
            assert!(
                e.starts_with("--min-tdx-tcb-eval applies to gcp-tdx evidence only")
                    && e.contains(&p.to_string()),
                "{e}"
            );
            let e = tdx_minimum(p, Some(&manifest(p, None)), Some(20))
                .unwrap_err()
                .to_string();
            assert!(
                e.starts_with("--min-tdx-tcb-eval applies to gcp-tdx manifests only"),
                "{e}"
            );
            let opts = options(&TrustAnchors::builtin_for(p).unwrap(), 0);
            assert_eq!(opts.min_tdx_tcb_evaluation_data_number, 0);
        }
        // gcp-snp keeps the AMD products of its anchors.
        let snp = TrustAnchors::builtin_for(Platform::GcpSnp).unwrap();
        assert_eq!(options(&snp, 0).products, snp.amd_products);

        // A manifest of another platform than the evidence's.
        let e = tdx_minimum(tdx, Some(&manifest(Platform::GcpSnp, None)), None)
            .unwrap_err()
            .to_string();
        assert_eq!(
            e,
            "the manifest is for gcp-snp, but the evidence is gcp-tdx"
        );
        let e = tdx_minimum(Platform::GcpSnp, Some(&manifest(tdx, Some(20))), None)
            .unwrap_err()
            .to_string();
        assert_eq!(
            e,
            "the manifest is for gcp-tdx, but the evidence is gcp-snp"
        );
    }
}
