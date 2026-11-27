// SPDX-License-Identifier: Apache-2.0

//! Collateral collection (`collect`), kept apart from appraisal so that
//! appraisal stays offline and pure:
//!
//! - **VCEK** for the report's chip and reported TCB: from the bundle's
//!   certificate table if present (then nothing is fetched), else from the
//!   local cache, else from AMD KDS over HTTPS (Mozilla roots). The VCEK
//!   itself is authenticated by the verifier (VCEK -> ASK -> ARK).
//! - **Google AK intermediates**: if the bundle carries none, the AK
//!   certificate's AIA `caIssuers` URLs are followed (at most
//!   [`MAX_AIA_DEPTH`] levels), with caching. A certificate, cached or
//!   downloaded, is kept only if it is the issuer of the one before it
//!   (strict parse and signature), so a corrupted plain-HTTP download is
//!   neither cached nor collected; a cached copy outside its validity
//!   period is downloaded again. The verifier authenticates them against
//!   the pinned Google root.
//! - **Intel TDX collateral** (gcp-tdx): the TCB info for the PCK
//!   certificate's FMSPC, the TDX QE identity (each the raw JSON body with
//!   the issuer chain from its response header), the CRL of the PCK
//!   intermediate CA (`ca=platform` or `ca=processor`) and the Intel SGX
//!   Root CA CRL, from Intel PCS over HTTPS only. Every URL comes from a
//!   fixed template ([`intel_tcb_info_url`], [`INTEL_QE_IDENTITY_URL`],
//!   [`intel_pck_crl_url`], [`INTEL_ROOT_CA_CRL_URL`]); FMSPC and CA type
//!   are read from the quote with the verifier's parser, and no URL in a
//!   certificate or quote is ever followed. A cached item is reused only
//!   while its own `nextUpdate` is in the future (by more than
//!   [`INTEL_CACHE_MARGIN_SECS`], so the appraisal that follows still finds
//!   it valid) and, for the TCB info and QE identity, while its own
//!   `tcbEvaluationDataNumber` is at least the appraisal's minimum
//!   ([`CollectOptions::min_tdx_tcb_evaluation_data_number`], so a TCB
//!   recovery that raises the manifest's minimum is picked up at once);
//!   else it is downloaded again (from the same fixed URL), and with
//!   downloads disabled the cached copy is used as is and the appraisal
//!   decides. The verifier authenticates everything against the pinned
//!   Intel SGX Root CA.
//!
//! What is collected depends on the platform: gcp-snp needs the VCEK and
//! the AK intermediates, gcp-tdx the AK intermediates and Intel's
//! collateral, mock nothing.
//!
//! Every failure becomes a note and missing collateral, which the verifier
//! reports as NOT CHECKED (verdict NOT_READY), never PASS. Report and quote
//! fields parsed here are unauthenticated and used only to build URLs and
//! for display.

use std::future::Future;
use std::path::Path;
use std::time::{Duration, Instant};

use bytes::Bytes;
use der::{Decode as _, Encode as _};
use vopenshell_protocol::{Base64Bytes, EvidenceBundle, Platform, ReleaseManifest, TcbVersion};
use vopenshell_verifier::evidence::tdx::{PckCa, quote_pck_info};
use vopenshell_verifier::input::SignedJsonRecord;
use vopenshell_verifier::{AmdProduct, Collateral, LocalPolicy, SignedJson, TdxCollateral};

use crate::state::StateDir;
use crate::timefmt::format_utc;
use crate::tls::webpki_client_config;

/// AMD Key Distribution Service base URL.
pub const KDS_BASE: &str = "https://kdsintf.amd.com";
/// Intel Provisioning Certification Service (PCS) base URL.
pub const INTEL_PCS_BASE: &str = "https://api.trustedservices.intel.com";
/// Intel PCS: the TDX quoting enclave identity (response header
/// [`QE_IDENTITY_ISSUER_CHAIN_HEADER`]).
pub const INTEL_QE_IDENTITY_URL: &str =
    "https://api.trustedservices.intel.com/tdx/certification/v4/qe/identity";
/// The Intel SGX Root CA CRL (DER).
pub const INTEL_ROOT_CA_CRL_URL: &str =
    "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der";
/// Response header with the TCB info's issuer chain (URL-encoded PEM).
pub const TCB_INFO_ISSUER_CHAIN_HEADER: &str = "TCB-Info-Issuer-Chain";
/// Response header with the QE identity's issuer chain (URL-encoded PEM).
pub const QE_IDENTITY_ISSUER_CHAIN_HEADER: &str = "SGX-Enclave-Identity-Issuer-Chain";
/// Maximum size of a downloaded TCB info or QE identity body.
pub const MAX_INTEL_JSON_BYTES: usize = 256 * 1024;
/// Maximum size of a downloaded CRL.
pub const MAX_CRL_BYTES: usize = 64 * 1024;
/// Maximum size of an issuer chain header value (before decoding).
pub const MAX_ISSUER_CHAIN_HEADER_BYTES: usize = 16 * 1024;
/// Maximum number of certificates in an issuer chain header.
pub const MAX_ISSUER_CHAIN_CERTS: usize = 3;
/// A cached Intel item is reused only while its own `nextUpdate` is more
/// than this many seconds ahead, so that the appraisal right after the
/// collection still finds it valid.
pub const INTEL_CACHE_MARGIN_SECS: u64 = 300;
/// Maximum size of a downloaded certificate.
pub const MAX_CERT_BYTES: usize = 64 * 1024;
/// Maximum AIA chain depth followed.
pub const MAX_AIA_DEPTH: usize = 3;
/// Per-request timeout for collateral downloads.
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(15);
/// Attempts per URL (AMD KDS throttles and often answers 503 when cold).
pub const FETCH_ATTEMPTS: u32 = 4;
/// Maximum redirects followed.
pub const MAX_REDIRECTS: usize = 3;

/// SNP report size.
#[cfg(test)]
const SNP_REPORT_LEN: usize = vopenshell_protocol::evidence::SNP_REPORT_LEN;

/// Options for [`collect`].
#[derive(Debug, Clone)]
pub struct CollectOptions {
    /// Download missing collateral (else use the cache only).
    pub fetch: bool,
    /// AMD product lines to try for the VCEK, in order (the report's CPUID
    /// guess is tried first if it is in this list).
    pub products: Vec<AmdProduct>,
    /// Overall time budget.
    pub budget: Duration,
    /// gcp-tdx: the minimum Intel `tcbEvaluationDataNumber` the appraisal
    /// requires of the TCB info and QE identity
    /// ([`min_tdx_tcb_evaluation_data_number`] of its manifest and local
    /// policy). With downloads allowed, a cached TCB info or QE identity
    /// below it (or without a readable one) is downloaded again even
    /// before its `nextUpdate`; with downloads disabled it is used as is
    /// and the appraisal decides. 0 (the default) requires nothing beyond
    /// a readable number.
    pub min_tdx_tcb_evaluation_data_number: u32,
}

impl Default for CollectOptions {
    fn default() -> Self {
        Self {
            fetch: true,
            products: vec![AmdProduct::Milan],
            budget: Duration::from_secs(60),
            min_tdx_tcb_evaluation_data_number: 0,
        }
    }
}

/// The minimum Intel `tcbEvaluationDataNumber` an appraisal with this
/// manifest and local policy requires (the verifier's rule): the larger of
/// the manifest's TDX reference's and the policy's; 0 for a manifest
/// without a TDX reference.
pub fn min_tdx_tcb_evaluation_data_number(manifest: &ReleaseManifest, policy: &LocalPolicy) -> u32 {
    manifest
        .tdx
        .as_ref()
        .map_or(0, |t| t.min_tcb_evaluation_data_number)
        .max(policy.min_tdx_tcb_evaluation_data_number.unwrap_or(0))
}

/// What [`collect`] found.
#[derive(Debug, Clone, Default)]
pub struct CollectOutcome {
    /// Collateral for the verifier.
    pub collateral: Collateral,
    /// One line per source used or failure.
    pub notes: Vec<String>,
    /// Where each collected certificate came from, without local paths or
    /// error text (an attestation report records these): `VCEK: cache
    /// (<KDS URL>)`, `VCEK: downloaded <KDS URL>`, `AK intermediates:
    /// evidence`, `AK intermediate: cache (<URL>)`, `AK intermediate:
    /// downloaded <URL>`, and for gcp-tdx `TDX TCB info: cache (<URL>)` or
    /// `TDX TCB info: downloaded <URL>`, likewise `TDX QE identity`, `TDX
    /// PCK CRL` and `Intel root CA CRL` (always the Intel PCS URL).
    pub sources: Vec<String>,
}

/// Unauthenticated SNP report fields (ABI spec, report versions 2 to 5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnpReportFields {
    /// Report version.
    pub version: u32,
    /// Guest SVN.
    pub guest_svn: u32,
    /// Guest policy.
    pub policy: u64,
    /// VMPL of the report.
    pub vmpl: u32,
    /// Signature algorithm (1 = ECDSA P-384 with SHA-384).
    pub signature_algo: u32,
    /// CURRENT_TCB (raw).
    pub current_tcb_raw: u64,
    /// REPORT_DATA.
    pub report_data: [u8; 64],
    /// MEASUREMENT.
    pub measurement: [u8; 48],
    /// REPORTED_TCB (raw); the VCEK is derived for this TCB.
    pub reported_tcb_raw: u64,
    /// CPUID family, model, stepping (report version 3 and later).
    pub cpuid: Option<(u8, u8, u8)>,
    /// CHIP_ID (all zero if masked).
    pub chip_id: [u8; 64],
    /// COMMITTED_TCB (raw).
    pub committed_tcb_raw: u64,
    /// LAUNCH_TCB (raw).
    pub launch_tcb_raw: u64,
}

/// Decodes a raw TCB value with the Milan/Genoa layout (bootloader, TEE,
/// 4 reserved bytes, SNP, microcode).
pub fn tcb_milan_genoa(raw: u64) -> TcbVersion {
    vopenshell_verifier::evidence::snp::tcb_from_raw(&raw.to_le_bytes())
}

/// Parses the fields of a raw SNP report. Does not check the signature.
pub fn parse_snp_report_fields(report: &[u8]) -> anyhow::Result<SnpReportFields> {
    let report = vopenshell_verifier::evidence::snp::parse_report(report)?;
    Ok(SnpReportFields {
        version: report.version,
        guest_svn: report.guest_svn,
        policy: report.policy,
        vmpl: report.vmpl,
        signature_algo: report.signature_algo,
        current_tcb_raw: u64::from_le_bytes(report.current_tcb),
        report_data: report.report_data,
        measurement: report.measurement,
        reported_tcb_raw: u64::from_le_bytes(report.reported_tcb),
        cpuid: report.cpuid_fms,
        chip_id: report.chip_id,
        committed_tcb_raw: u64::from_le_bytes(report.committed_tcb),
        launch_tcb_raw: u64::from_le_bytes(report.launch_tcb),
    })
}

impl SnpReportFields {
    /// Policy bit 19: debugging allowed.
    pub fn debug_allowed(&self) -> bool {
        self.policy & (1 << 19) != 0
    }

    /// REPORTED_TCB in the Milan/Genoa layout.
    pub fn reported_tcb(&self) -> TcbVersion {
        tcb_milan_genoa(self.reported_tcb_raw)
    }

    /// True if CHIP_ID is masked (all zero).
    pub fn chip_id_masked(&self) -> bool {
        self.chip_id.iter().all(|&b| b == 0)
    }

    /// The product line suggested by the CPUID fields, if any (the
    /// verifier's table, so the guess and the appraisal agree).
    pub fn product_guess(&self) -> Option<AmdProduct> {
        let (fam, model, _) = self.cpuid?;
        vopenshell_verifier::evidence::snp::product_from_cpuid(fam, model)
    }
}

/// The AMD KDS VCEK URL for a chip and reported TCB. Milan and Genoa only
/// (Turin uses a different TCB layout and chip ID length).
pub fn kds_vcek_url(
    product: AmdProduct,
    chip_id: &[u8; 64],
    tcb: &TcbVersion,
) -> anyhow::Result<String> {
    anyhow::ensure!(
        matches!(product, AmdProduct::Milan | AmdProduct::Genoa),
        "VCEK download for {} is not supported",
        product.kds_name()
    );
    Ok(format!(
        "{KDS_BASE}/vcek/v1/{}/{}?blSPL={:02}&teeSPL={:02}&snpSPL={:02}&ucodeSPL={:02}",
        product.kds_name(),
        hex::encode(chip_id),
        tcb.bootloader,
        tcb.tee,
        tcb.snp,
        tcb.microcode
    ))
}

/// The Intel PCS TCB info URL for a PCK certificate's FMSPC (12 lowercase
/// hex digits). Response header [`TCB_INFO_ISSUER_CHAIN_HEADER`].
pub fn intel_tcb_info_url(fmspc: &[u8; 6]) -> String {
    format!(
        "{INTEL_PCS_BASE}/tdx/certification/v4/tcb?fmspc={}",
        hex::encode(fmspc)
    )
}

/// The Intel PCS URL of the CRL (DER) of the PCK intermediate CA that
/// issued a PCK certificate: `ca=platform` or `ca=processor`.
pub fn intel_pck_crl_url(ca: PckCa) -> String {
    format!(
        "{INTEL_PCS_BASE}/sgx/certification/v4/pckcrl?ca={}&encoding=der",
        ca.pcs_name()
    )
}

/// Decodes `%XX` escapes (RFC 3986). Every `%` must start an escape of two
/// hex digits; anything else is refused. Other bytes are kept as they are
/// (`+` is not a space).
fn percent_decode_strict(s: &[u8]) -> anyhow::Result<Vec<u8>> {
    let hex = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'%' {
            let (Some(hi), Some(lo)) = (
                s.get(i + 1).copied().and_then(hex),
                s.get(i + 2).copied().and_then(hex),
            ) else {
                anyhow::bail!("invalid percent escape at byte {i}");
            };
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(s[i]);
            i += 1;
        }
    }
    Ok(out)
}

/// Parses one to `max` PEM `CERTIFICATE` blocks strictly: a `-----BEGIN
/// CERTIFICATE-----` line, non-empty base64 lines (canonical padding), an
/// `-----END CERTIFICATE-----` line, with nothing but line breaks (LF or
/// CRLF) between and around blocks. Each block must parse as X.509.
/// Returns the DER of each block in order.
fn parse_pem_certificates(text: &[u8], max: usize) -> anyhow::Result<Vec<Vec<u8>>> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    anyhow::ensure!(
        text.iter()
            .all(|&b| b == b'\n' || b == b'\r' || (0x20..0x7f).contains(&b)),
        "not PEM text (control or non-ASCII byte)"
    );
    let text = std::str::from_utf8(text).map_err(|_| anyhow::anyhow!("not PEM text"))?;
    let mut certs = Vec::new();
    let mut body: Option<String> = None;
    // `lines` splits at LF and drops one CR before it.
    for line in text.lines() {
        match body.as_mut() {
            None if line.is_empty() => {}
            None if line == BEGIN => {
                anyhow::ensure!(certs.len() < max, "more than {max} certificates");
                body = Some(String::new());
            }
            None => anyhow::bail!("not a PEM certificate chain"),
            Some(b64) if line == END => {
                let der = vopenshell_protocol::bytes::b64_decode(b64).map_err(|e| {
                    anyhow::anyhow!("certificate {}: bad base64: {e}", certs.len() + 1)
                })?;
                x509_cert::Certificate::from_der(&der).map_err(|e| {
                    anyhow::anyhow!("certificate {} is not X.509: {e}", certs.len() + 1)
                })?;
                certs.push(der);
                body = None;
            }
            Some(b64) => {
                anyhow::ensure!(
                    !line.is_empty()
                        && line
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=')),
                    "certificate {}: invalid base64 line",
                    certs.len() + 1
                );
                b64.push_str(line);
            }
        }
    }
    anyhow::ensure!(body.is_none(), "missing -----END CERTIFICATE-----");
    anyhow::ensure!(!certs.is_empty(), "no certificate");
    Ok(certs)
}

/// Decodes an Intel PCS issuer chain header value (URL-encoded PEM, leaf
/// first): at most [`MAX_ISSUER_CHAIN_HEADER_BYTES`] bytes, strict percent
/// decoding, then one to [`MAX_ISSUER_CHAIN_CERTS`] strict PEM
/// certificates. Returns the DER of each. Nothing is authenticated here.
pub fn decode_issuer_chain(value: &[u8]) -> anyhow::Result<Vec<Vec<u8>>> {
    anyhow::ensure!(
        value.len() <= MAX_ISSUER_CHAIN_HEADER_BYTES,
        "issuer chain header of {} bytes exceeds {MAX_ISSUER_CHAIN_HEADER_BYTES} bytes",
        value.len()
    );
    let pem = percent_decode_strict(value).map_err(|e| anyhow::anyhow!("issuer chain: {e}"))?;
    parse_pem_certificates(&pem, MAX_ISSUER_CHAIN_CERTS)
        .map_err(|e| anyhow::anyhow!("issuer chain: {e}"))
}

/// The issuer chain in response header `name`, which must be present
/// exactly once ([`decode_issuer_chain`]).
pub fn issuer_chain_from_headers(
    headers: &http::HeaderMap,
    name: &str,
) -> anyhow::Result<Vec<Vec<u8>>> {
    let mut values = headers.get_all(name).iter();
    let value = values
        .next()
        .ok_or_else(|| anyhow::anyhow!("no {name} header"))?;
    anyhow::ensure!(values.next().is_none(), "more than one {name} header");
    decode_issuer_chain(value.as_bytes())
}

/// Accepts a certificate as DER or as a single PEM block; returns DER after
/// checking that it parses as X.509.
pub fn normalize_cert(bytes: &[u8]) -> anyhow::Result<Vec<u8>> {
    let der = if bytes.starts_with(b"-----BEGIN CERTIFICATE-----") {
        let text = std::str::from_utf8(bytes)
            .map_err(|_| anyhow::anyhow!("PEM certificate is not text"))?;
        let body: String = text
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .map(str::trim)
            .collect();
        vopenshell_protocol::bytes::b64_decode(&body)
            .map_err(|e| anyhow::anyhow!("bad PEM certificate: {e}"))?
    } else {
        bytes.to_vec()
    };
    x509_cert::Certificate::from_der(&der)
        .map_err(|e| anyhow::anyhow!("not an X.509 certificate: {e}"))?;
    Ok(der)
}

/// A certificate's subject as RFC 4514 text, for display only (for
/// example the PCK chain of a TDX quote in `inspect-evidence`).
pub fn certificate_subject(cert_der: &[u8]) -> anyhow::Result<String> {
    let cert = x509_cert::Certificate::from_der(cert_der)
        .map_err(|e| anyhow::anyhow!("not an X.509 certificate: {e}"))?;
    Ok(cert.tbs_certificate.subject.to_string())
}

/// `caIssuers` URLs from a certificate's Authority Information Access
/// extension.
pub fn aia_ca_issuer_urls(cert_der: &[u8]) -> anyhow::Result<Vec<String>> {
    use x509_cert::ext::pkix::AuthorityInfoAccessSyntax;
    use x509_cert::ext::pkix::name::GeneralName;
    let aia_oid = der::oid::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.1.1");
    let ca_issuers = der::oid::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.2");
    let cert = x509_cert::Certificate::from_der(cert_der)
        .map_err(|e| anyhow::anyhow!("cannot parse certificate: {e}"))?;
    let mut urls = Vec::new();
    for ext in cert.tbs_certificate.extensions.iter().flatten() {
        if ext.extn_id != aia_oid {
            continue;
        }
        let aia = AuthorityInfoAccessSyntax::from_der(ext.extn_value.as_bytes())
            .map_err(|e| anyhow::anyhow!("bad AIA extension: {e}"))?;
        for ad in aia.0 {
            if ad.access_method == ca_issuers
                && let GeneralName::UniformResourceIdentifier(uri) = ad.access_location
            {
                urls.push(uri.to_string());
            }
        }
    }
    Ok(urls)
}

/// Checks that a certificate is within its validity period at `now_unix`,
/// with the verifier's bounds (both inclusive).
fn valid_at(cert_der: &[u8], now_unix: u64) -> anyhow::Result<()> {
    let cert = x509_cert::Certificate::from_der(cert_der)
        .map_err(|e| anyhow::anyhow!("not an X.509 certificate: {e}"))?;
    let v = &cert.tbs_certificate.validity;
    let not_before = v.not_before.to_unix_duration().as_secs();
    let not_after = v.not_after.to_unix_duration().as_secs();
    anyhow::ensure!(
        now_unix >= not_before,
        "not valid before {}",
        format_utc(not_before)
    );
    anyhow::ensure!(
        now_unix <= not_after,
        "expired at {}",
        format_utc(not_after)
    );
    Ok(())
}

fn self_issued(cert_der: &[u8]) -> bool {
    match x509_cert::Certificate::from_der(cert_der) {
        Ok(c) => {
            let s = c.tbs_certificate.subject.to_der().ok();
            let i = c.tbs_certificate.issuer.to_der().ok();
            s.is_some() && s == i
        }
        Err(_) => false,
    }
}

/// Collects collateral for a bundle. Never fails: problems become notes
/// and missing collateral.
pub async fn collect(
    bundle: &EvidenceBundle,
    state: &StateDir,
    opts: &CollectOptions,
) -> CollectOutcome {
    let mut out = CollectOutcome::default();
    let deadline = Instant::now() + opts.budget;
    match bundle.platform {
        Platform::Mock => {}
        Platform::GcpSnp => {
            collect_vcek(bundle, state, opts, deadline, &mut out).await;
            let now_unix = crate::state::now_unix();
            collect_ak_intermediates(bundle, state, opts, deadline, now_unix, &live_get, &mut out)
                .await;
        }
        Platform::GcpTdx => {
            let now_unix = crate::state::now_unix();
            collect_ak_intermediates(bundle, state, opts, deadline, now_unix, &live_get, &mut out)
                .await;
            let env = IntelFetch {
                state,
                fetch: opts.fetch,
                deadline,
                now_unix,
                min_evaluation_data_number: opts.min_tdx_tcb_evaluation_data_number,
                get: &live_get,
            };
            collect_tdx(bundle, &env, &mut out).await;
        }
    }
    out
}

/// One HTTP response: status, headers, body.
type RawResponse = (http::StatusCode, http::HeaderMap, Bytes);

/// One GET over the network ([`get_once`]).
async fn live_get(uri: http::Uri, max_body: usize) -> anyhow::Result<RawResponse> {
    get_once(&uri, max_body).await
}

/// How Intel collateral is collected: the cache, whether downloads are
/// allowed, the time budget, the collection time (for `nextUpdate`), the
/// appraisal's minimum `tcbEvaluationDataNumber` and the transport (tests
/// substitute a fake one).
struct IntelFetch<'a, G> {
    state: &'a StateDir,
    fetch: bool,
    deadline: Instant,
    now_unix: u64,
    min_evaluation_data_number: u32,
    get: &'a G,
}

/// One kind of Intel collateral: how a download and a cache file are
/// checked (shape only; the verifier authenticates), stored, and dated.
trait IntelItem {
    /// The collected value.
    type Value;
    /// Maximum download size.
    const MAX_BODY: usize;
    /// The value of a download.
    fn parse_download(
        &self,
        headers: &http::HeaderMap,
        body: Vec<u8>,
    ) -> anyhow::Result<Self::Value>;
    /// The value of a cache file.
    fn parse_cache(&self, bytes: &[u8]) -> anyhow::Result<Self::Value>;
    /// The cache file of a value.
    fn cache_bytes(&self, value: &Self::Value) -> anyhow::Result<Vec<u8>>;
    /// The value's own `nextUpdate` (unix seconds), if readable.
    fn next_update(&self, value: &Self::Value) -> Option<u64>;
    /// Why the value does not meet the appraisal's minimum
    /// `tcbEvaluationDataNumber` `min`, if it carries one and it is below
    /// `min` or unreadable; `None` otherwise.
    fn below_minimum(&self, value: &Self::Value, min: u32) -> Option<String>;
}

/// A signed Intel JSON document (`{"<key>": {...}, "signature": ...}`)
/// with the issuer chain from response header `header`. Cached as a
/// [`SignedJsonRecord`] (the raw body and the chain DER in base64, the form
/// an attestation report records).
struct SignedJsonItem {
    key: &'static str,
    header: &'static str,
}

const TCB_INFO: SignedJsonItem = SignedJsonItem {
    key: "tcbInfo",
    header: TCB_INFO_ISSUER_CHAIN_HEADER,
};

const QE_IDENTITY: SignedJsonItem = SignedJsonItem {
    key: "enclaveIdentity",
    header: QE_IDENTITY_ISSUER_CHAIN_HEADER,
};

impl SignedJsonItem {
    /// The body must be a JSON object with an object under `key` (an error
    /// page is not cached); the signature is the verifier's business.
    fn check_body(&self, body: &[u8]) -> anyhow::Result<()> {
        anyhow::ensure!(
            body.len() <= MAX_INTEL_JSON_BYTES,
            "body of {} bytes exceeds {MAX_INTEL_JSON_BYTES} bytes",
            body.len()
        );
        let v: serde_json::Value =
            serde_json::from_slice(body).map_err(|e| anyhow::anyhow!("not JSON: {e}"))?;
        anyhow::ensure!(
            v.get(self.key).is_some_and(serde_json::Value::is_object),
            "not an Intel {} document",
            self.key
        );
        Ok(())
    }
}

impl IntelItem for SignedJsonItem {
    type Value = SignedJson;
    const MAX_BODY: usize = MAX_INTEL_JSON_BYTES;

    fn parse_download(
        &self,
        headers: &http::HeaderMap,
        body: Vec<u8>,
    ) -> anyhow::Result<SignedJson> {
        self.check_body(&body)?;
        let issuer_chain_der = issuer_chain_from_headers(headers, self.header)?;
        Ok(SignedJson {
            body,
            issuer_chain_der,
        })
    }

    fn parse_cache(&self, bytes: &[u8]) -> anyhow::Result<SignedJson> {
        let r: SignedJsonRecord = serde_json::from_slice(bytes)
            .map_err(|e| anyhow::anyhow!("not a cached signed document: {e}"))?;
        self.check_body(r.body_b64.as_slice())?;
        anyhow::ensure!(
            (1..=MAX_ISSUER_CHAIN_CERTS).contains(&r.issuer_chain_der_b64.len()),
            "the issuer chain must hold 1 to {MAX_ISSUER_CHAIN_CERTS} certificates"
        );
        for c in &r.issuer_chain_der_b64 {
            x509_cert::Certificate::from_der(c.as_slice())
                .map_err(|e| anyhow::anyhow!("an issuer chain certificate is not X.509: {e}"))?;
        }
        Ok(SignedJson {
            body: r.body_b64.0,
            issuer_chain_der: r.issuer_chain_der_b64.into_iter().map(|c| c.0).collect(),
        })
    }

    fn cache_bytes(&self, value: &SignedJson) -> anyhow::Result<Vec<u8>> {
        let r = SignedJsonRecord {
            body_b64: Base64Bytes(value.body.clone()),
            issuer_chain_der_b64: value
                .issuer_chain_der
                .iter()
                .map(|c| Base64Bytes(c.clone()))
                .collect(),
        };
        Ok(serde_json::to_vec_pretty(&r)?)
    }

    fn next_update(&self, value: &SignedJson) -> Option<u64> {
        let v: serde_json::Value = serde_json::from_slice(&value.body).ok()?;
        let s = v.get(self.key)?.get("nextUpdate")?.as_str()?;
        // RFC 3339 only (parse_time also takes unix seconds).
        s.contains('T')
            .then(|| crate::timefmt::parse_time(s).ok())
            .flatten()
    }

    fn below_minimum(&self, value: &SignedJson, min: u32) -> Option<String> {
        match evaluation_data_number(&value.body, self.key) {
            Some(n) if n >= min => None,
            Some(n) => Some(format!(
                "has tcbEvaluationDataNumber {n}, below the minimum {min}"
            )),
            None => Some("has no readable tcbEvaluationDataNumber".into()),
        }
    }
}

/// The `tcbEvaluationDataNumber` of the signed member `key` of an Intel
/// JSON body (`{"<key>": {..., "tcbEvaluationDataNumber": N, ...}, ...}`),
/// read from the raw body as strictly as the verifier reads it: a JSON
/// object (nothing after it but whitespace) with member `key` exactly once,
/// whose value is an object with member `tcbEvaluationDataNumber` exactly
/// once, a JSON integer from 0 to 2^32-1 (not a string, a fraction or an
/// exponent). Other members are skipped. `None` for anything else.
fn evaluation_data_number(body: &[u8], key: &str) -> Option<u32> {
    use serde::de::{self, DeserializeSeed, Error as _};

    /// Member `key` of a JSON object, exactly once, read with `seed`.
    struct Member<'k, S> {
        key: &'k str,
        seed: S,
    }

    impl<'de, S: DeserializeSeed<'de>> de::Visitor<'de> for Member<'_, S> {
        type Value = S::Value;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "a JSON object with member {:?}", self.key)
        }

        fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<S::Value, A::Error> {
            let Member { key, seed } = self;
            let mut seed = Some(seed);
            let mut value = None;
            while let Some(k) = map.next_key::<String>()? {
                if k != key {
                    map.next_value::<de::IgnoredAny>()?;
                } else if let Some(s) = seed.take() {
                    value = Some(map.next_value_seed(s)?);
                } else {
                    return Err(A::Error::custom(format_args!("duplicate field `{key}`")));
                }
            }
            value.ok_or_else(|| A::Error::custom(format_args!("missing field `{key}`")))
        }
    }

    impl<'de, S: DeserializeSeed<'de>> DeserializeSeed<'de> for Member<'_, S> {
        type Value = S::Value;

        fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<S::Value, D::Error> {
            d.deserialize_map(self)
        }
    }

    let mut de = serde_json::Deserializer::from_slice(body);
    let n = Member {
        key,
        seed: Member {
            key: "tcbEvaluationDataNumber",
            seed: std::marker::PhantomData::<u32>,
        },
    }
    .deserialize(&mut de)
    .ok()?;
    de.end().ok()?;
    Some(n)
}

/// A CRL (DER), cached as downloaded.
struct CrlItem;

/// A CRL's `nextUpdate`, if it parses and has one.
fn crl_next_update(der: &[u8]) -> anyhow::Result<Option<u64>> {
    let crl = x509_cert::crl::CertificateList::from_der(der)
        .map_err(|e| anyhow::anyhow!("not a DER CRL: {e}"))?;
    Ok(crl
        .tbs_cert_list
        .next_update
        .map(|t| t.to_unix_duration().as_secs()))
}

impl IntelItem for CrlItem {
    type Value = Vec<u8>;
    const MAX_BODY: usize = MAX_CRL_BYTES;

    fn parse_download(&self, _headers: &http::HeaderMap, body: Vec<u8>) -> anyhow::Result<Vec<u8>> {
        crl_next_update(&body)?;
        Ok(body)
    }

    fn parse_cache(&self, bytes: &[u8]) -> anyhow::Result<Vec<u8>> {
        anyhow::ensure!(
            bytes.len() <= MAX_CRL_BYTES,
            "CRL of {} bytes exceeds {MAX_CRL_BYTES} bytes",
            bytes.len()
        );
        crl_next_update(bytes)?;
        Ok(bytes.to_vec())
    }

    fn cache_bytes(&self, value: &Vec<u8>) -> anyhow::Result<Vec<u8>> {
        Ok(value.clone())
    }

    fn next_update(&self, value: &Vec<u8>) -> Option<u64> {
        crl_next_update(value).ok().flatten()
    }

    /// A CRL has no evaluation data number.
    fn below_minimum(&self, _value: &Vec<u8>, _min: u32) -> Option<String> {
        None
    }
}

/// True if a value with this `nextUpdate` may be reused at `now_unix`.
fn fresh_enough(next_update: Option<u64>, now_unix: u64) -> bool {
    next_update.is_some_and(|n| now_unix.saturating_add(INTEL_CACHE_MARGIN_SECS) < n)
}

/// Why a value is not [`fresh_enough`] at `now_unix`.
fn staleness(next_update: Option<u64>, now_unix: u64) -> String {
    match next_update {
        Some(n) if n <= now_unix => format!("is past its nextUpdate {}", format_utc(n)),
        Some(n) => format!(
            "expires at its nextUpdate {} (in less than {INTEL_CACHE_MARGIN_SECS} seconds)",
            format_utc(n)
        ),
        None => "has no readable nextUpdate".into(),
    }
}

/// Collects one Intel item: the cache while the cached copy's own
/// `nextUpdate` is in the future (by more than [`INTEL_CACHE_MARGIN_SECS`])
/// and it meets the appraisal's minimum `tcbEvaluationDataNumber` (if it
/// carries one), else a download from `url` (a fixed template); with
/// downloads disabled, any cached copy (the appraisal decides). A failed
/// download leaves the item missing (a stale cached copy is not used then:
/// NOT_READY rather than a FAIL on collateral the source may have
/// replaced).
async fn collect_intel_item<I, G, Fut>(
    item: &I,
    label: &str,
    url: &str,
    cache: &Path,
    env: &IntelFetch<'_, G>,
    out: &mut CollectOutcome,
) -> Option<I::Value>
where
    I: IntelItem,
    G: Fn(http::Uri, usize) -> Fut,
    Fut: Future<Output = anyhow::Result<RawResponse>>,
{
    let cached = env
        .state
        .read_cache(cache)
        .and_then(|bytes| match item.parse_cache(&bytes) {
            Ok(v) => Some(v),
            Err(e) => {
                out.notes.push(format!(
                    "{label}: ignoring the unreadable cache file {}: {e}",
                    cache.display()
                ));
                None
            }
        });
    match cached {
        Some(v) => {
            let next = item.next_update(&v);
            let mut stale = Vec::new();
            if !fresh_enough(next, env.now_unix) {
                stale.push(staleness(next, env.now_unix));
            }
            stale.extend(item.below_minimum(&v, env.min_evaluation_data_number));
            match next {
                Some(n) if stale.is_empty() => {
                    out.notes.push(format!(
                        "{label}: from cache {} (nextUpdate {})",
                        cache.display(),
                        format_utc(n)
                    ));
                    out.sources.push(format!("{label}: cache ({url})"));
                    return Some(v);
                }
                _ if !env.fetch => {
                    out.notes.push(format!(
                        "{label}: from cache {}, which {}; downloads are disabled, so it is used as is and the appraisal decides",
                        cache.display(),
                        stale.join(" and ")
                    ));
                    out.sources.push(format!("{label}: cache ({url})"));
                    return Some(v);
                }
                _ => out.notes.push(format!(
                    "{label}: the cached copy {}; downloading it again",
                    stale.join(" and ")
                )),
            }
        }
        None if !env.fetch => {
            out.notes
                .push(format!("{label}: not cached and downloads are disabled"));
            return None;
        }
        None => {}
    }
    let downloaded = fetch_via(url, I::MAX_BODY, env.deadline, env.get)
        .await
        .and_then(|(_, headers, body)| item.parse_download(&headers, body));
    match downloaded {
        Ok(v) => {
            if let Err(e) = item
                .cache_bytes(&v)
                .and_then(|bytes| env.state.write_cache(cache, &bytes))
            {
                out.notes.push(format!("{label}: cache write failed: {e}"));
            }
            out.notes.push(format!("{label}: downloaded {url}"));
            // Used even when stale: Intel PCS (the fixed URL, its standard
            // update) may not serve a newer copy yet; the appraisal decides.
            let next = item.next_update(&v);
            let mut stale = Vec::new();
            if next.is_none_or(|n| n <= env.now_unix) {
                stale.push(staleness(next, env.now_unix));
            }
            stale.extend(item.below_minimum(&v, env.min_evaluation_data_number));
            if !stale.is_empty() {
                out.notes.push(format!(
                    "{label}: the downloaded copy {}; the appraisal decides",
                    stale.join(" and ")
                ));
            }
            out.sources.push(format!("{label}: downloaded {url}"));
            Some(v)
        }
        Err(e) => {
            out.notes.push(format!("{label}: {url} failed: {e}"));
            None
        }
    }
}

/// Collects Intel's collateral for the bundle's TDX quote. The FMSPC and
/// the PCK intermediate CA come from the quote's PCK certificate (the
/// verifier's parser, unauthenticated here); without them only the QE
/// identity and the root CA CRL are collected.
async fn collect_tdx<G, Fut>(
    bundle: &EvidenceBundle,
    env: &IntelFetch<'_, G>,
    out: &mut CollectOutcome,
) where
    G: Fn(http::Uri, usize) -> Fut,
    Fut: Future<Output = anyhow::Result<RawResponse>>,
{
    let Some(tdx) = &bundle.tdx else {
        out.notes
            .push("no TDX section; no Intel collateral collected".into());
        return;
    };
    let pck = match quote_pck_info(tdx.quote_b64.as_slice()) {
        Ok(p) => Some(p),
        Err(e) => {
            out.notes.push(format!(
                "TDX: cannot read the PCK certificate of the quote ({e}); TCB info and PCK CRL not collected"
            ));
            None
        }
    };
    let mut c = TdxCollateral::default();
    if let Some(p) = &pck {
        c.tcb_info = collect_intel_item(
            &TCB_INFO,
            "TDX TCB info",
            &intel_tcb_info_url(&p.fmspc),
            &env.state.tdx_tcb_info_cache_path(&p.fmspc),
            env,
            out,
        )
        .await;
    }
    c.qe_identity = collect_intel_item(
        &QE_IDENTITY,
        "TDX QE identity",
        INTEL_QE_IDENTITY_URL,
        &env.state.tdx_qe_identity_cache_path(),
        env,
        out,
    )
    .await;
    if let Some(p) = &pck {
        c.pck_crl_der = collect_intel_item(
            &CrlItem,
            "TDX PCK CRL",
            &intel_pck_crl_url(p.ca),
            &env.state.tdx_pck_crl_cache_path(p.ca),
            env,
            out,
        )
        .await;
    }
    c.root_ca_crl_der = collect_intel_item(
        &CrlItem,
        "Intel root CA CRL",
        INTEL_ROOT_CA_CRL_URL,
        &env.state.intel_root_ca_crl_cache_path(),
        env,
        out,
    )
    .await;
    if c != TdxCollateral::default() {
        out.collateral.tdx = Some(c);
    }
}

async fn collect_vcek(
    bundle: &EvidenceBundle,
    state: &StateDir,
    opts: &CollectOptions,
    deadline: Instant,
    out: &mut CollectOutcome,
) {
    let Some(snp) = &bundle.snp else {
        out.notes.push("no SNP section; no VCEK collected".into());
        return;
    };
    // A VCEK in the evidence is only one candidate: the host may serve a
    // stale one (for example after a TCB update), so the VCEK for the
    // report's own CHIP_ID and REPORTED_TCB is collected as well and the
    // verifier tries both.
    if snp.vcek_der_b64.is_some() {
        out.notes.push(
            "VCEK: one is provided in the evidence; also collecting the VCEK for the report's TCB"
                .into(),
        );
    }
    let fields = match parse_snp_report_fields(snp.report_b64.as_slice()) {
        Ok(f) => f,
        Err(e) => {
            out.notes.push(format!("VCEK: cannot read the report: {e}"));
            return;
        }
    };
    if fields.chip_id_masked() {
        out.notes
            .push("VCEK: CHIP_ID is masked in the report; cannot look up the VCEK".into());
        return;
    }
    let tcb = fields.reported_tcb();
    let chip_hex = hex::encode(fields.chip_id);
    let cache = state.vcek_cache_path(&chip_hex, &tcb);
    if let Some(bytes) = state.read_cache(&cache)
        && let Ok(der) = normalize_cert(&bytes)
    {
        out.notes
            .push(format!("VCEK: from cache {}", cache.display()));
        // The cache path names no product; the URL is the one for the
        // product the report's CPUID suggests (Milan without one).
        let product = fields.product_guess().unwrap_or(AmdProduct::Milan);
        out.sources
            .push(match kds_vcek_url(product, &fields.chip_id, &tcb) {
                Ok(url) => format!("VCEK: cache ({url})"),
                Err(_) => format!(
                    "VCEK: cache (chip {}, TCB {}.{}.{}.{})",
                    chip_hex, tcb.bootloader, tcb.tee, tcb.snp, tcb.microcode
                ),
            });
        out.collateral.vcek_der = Some(der);
        return;
    }
    if !opts.fetch {
        out.notes
            .push("VCEK: not cached and downloads are disabled".into());
        return;
    }
    let mut products = Vec::new();
    if let Some(g) = fields.product_guess()
        && opts.products.contains(&g)
    {
        products.push(g);
    }
    for p in &opts.products {
        if !products.contains(p) {
            products.push(*p);
        }
    }
    for product in products {
        let url = match kds_vcek_url(product, &fields.chip_id, &tcb) {
            Ok(u) => u,
            Err(e) => {
                out.notes.push(format!("VCEK: {e}"));
                continue;
            }
        };
        match fetch_url(&url, MAX_CERT_BYTES, deadline).await {
            Ok(bytes) => match normalize_cert(&bytes) {
                Ok(der) => {
                    if let Err(e) = state.write_cache(&cache, &der) {
                        out.notes.push(format!("VCEK: cache write failed: {e}"));
                    }
                    out.notes.push(format!(
                        "VCEK: downloaded from AMD KDS ({})",
                        product.kds_name()
                    ));
                    out.sources.push(format!("VCEK: downloaded {url}"));
                    out.collateral.vcek_der = Some(der);
                    return;
                }
                Err(e) => out.notes.push(format!("VCEK: bad KDS response: {e}")),
            },
            Err(e) => out.notes.push(format!(
                "VCEK: AMD KDS ({}) failed: {e}",
                product.kds_name()
            )),
        }
    }
}

/// The AK intermediates by the AIA walk, over the transport `get`. A
/// certificate, cached or downloaded, is kept (collected, and cached) only
/// if it is the issuer of the certificate before it
/// (`vopenshell_verifier::evidence::gce::check_ak_issuer`: it parses as
/// strictly as the verifier parses the chain, and its key verifies that
/// certificate's signature). The AIA URLs are plain HTTP: a corrupted
/// download kept in the cache would otherwise fail every later appraisal
/// of the chain until the file was deleted. A cached copy that fails the
/// check, or is outside its validity period at `now_unix` (as when the
/// certificate at that URL was renewed), is not used and is downloaded
/// again (with downloads enabled); a good download replaces it. A download
/// outside its validity period is still kept: the verifier skips a
/// certificate that is not valid at appraisal time.
async fn collect_ak_intermediates<G, Fut>(
    bundle: &EvidenceBundle,
    state: &StateDir,
    opts: &CollectOptions,
    deadline: Instant,
    now_unix: u64,
    get: &G,
    out: &mut CollectOutcome,
) where
    G: Fn(http::Uri, usize) -> Fut,
    Fut: Future<Output = anyhow::Result<RawResponse>>,
{
    let Some(tpm) = &bundle.tpm else {
        return;
    };
    if !tpm.ak_intermediates_der_b64.is_empty() {
        out.notes
            .push("AK intermediates: provided in the evidence".into());
        out.sources.push("AK intermediates: evidence".into());
        return;
    }
    let mut current = tpm.ak_cert_der_b64.as_slice().to_vec();
    for _ in 0..MAX_AIA_DEPTH {
        if self_issued(&current) {
            break;
        }
        let urls = match aia_ca_issuer_urls(&current) {
            Ok(u) => u,
            Err(e) => {
                out.notes.push(format!("AK intermediates: {e}"));
                break;
            }
        };
        let Some(url) = urls.into_iter().next() else {
            break;
        };
        let cache = state.aia_cache_path(&url);
        let issuer_of_current = |bytes: &[u8]| -> anyhow::Result<Vec<u8>> {
            let der = normalize_cert(bytes)?;
            vopenshell_verifier::evidence::gce::check_ak_issuer(&current, &der)
                .map_err(|e| anyhow::anyhow!("not the issuer of the certificate before it: {e}"))?;
            Ok(der)
        };
        let cached = match state.read_cache(&cache).map(|b| {
            let der = issuer_of_current(&b)?;
            valid_at(&der, now_unix)
                .map_err(|e| anyhow::anyhow!("outside its validity period: {e}"))?;
            Ok::<_, anyhow::Error>(der)
        }) {
            Some(Ok(der)) => Some(der),
            Some(Err(e)) => {
                out.notes.push(format!(
                    "AK intermediate: the cached copy of {url} is not used: {e}"
                ));
                None
            }
            None => None,
        };
        let der = match cached {
            Some(der) => {
                out.notes
                    .push(format!("AK intermediate: from cache ({url})"));
                out.sources.push(format!("AK intermediate: cache ({url})"));
                der
            }
            None if !opts.fetch => {
                out.notes.push(format!(
                    "AK intermediate: {url} not cached and downloads are disabled"
                ));
                break;
            }
            None => match fetch_via(&url, MAX_CERT_BYTES, deadline, get)
                .await
                .and_then(|(_, _, b)| issuer_of_current(&b))
            {
                Ok(der) => {
                    if let Err(e) = state.write_cache(&cache, &der) {
                        out.notes
                            .push(format!("AK intermediate: cache write failed: {e}"));
                    }
                    out.notes.push(format!("AK intermediate: downloaded {url}"));
                    out.sources
                        .push(format!("AK intermediate: downloaded {url}"));
                    der
                }
                Err(e) => {
                    out.notes
                        .push(format!("AK intermediate: {url} failed: {e}"));
                    break;
                }
            },
        };
        if out.collateral.ak_intermediates_der.contains(&der) {
            break;
        }
        out.collateral.ak_intermediates_der.push(der.clone());
        current = der;
    }
}

/// Fetches a URL over HTTPS (GET, bounded body), used for AMD KDS.
pub async fn https_get(url: &str, max_body: usize) -> anyhow::Result<Vec<u8>> {
    anyhow::ensure!(url.starts_with("https://"), "not an https URL: {url}");
    fetch_url(url, max_body, Instant::now() + Duration::from_secs(60)).await
}

/// Fetches `http://` or `https://` URLs with bounded retries (429, 5xx and
/// transport errors), bounded redirects and a deadline. Plain HTTP is used
/// only for AIA URLs, whose content is authenticated by the verifier.
pub async fn fetch_url(url: &str, max_body: usize, deadline: Instant) -> anyhow::Result<Vec<u8>> {
    fetch_via(url, max_body, deadline, &live_get)
        .await
        .map(|(_, _, body)| body)
}

/// [`fetch_url`], returning the final response's status (200), headers
/// and body (Intel PCS sends issuer chains in headers).
pub async fn fetch_url_with_headers(
    url: &str,
    max_body: usize,
    deadline: Instant,
) -> anyhow::Result<(http::StatusCode, http::HeaderMap, Vec<u8>)> {
    fetch_via(url, max_body, deadline, &live_get).await
}

/// The retry and redirect loop of [`fetch_url`] over a transport `get`.
/// Every URL, the first and each redirect target, must pass
/// [`parse_fetch_url`]; once a hop is on an https-only host
/// ([`HTTPS_ONLY_COLLATERAL_HOSTS`]), every later hop must be https too.
async fn fetch_via<G, Fut>(
    url: &str,
    max_body: usize,
    deadline: Instant,
    get: &G,
) -> anyhow::Result<(http::StatusCode, http::HeaderMap, Vec<u8>)>
where
    G: Fn(http::Uri, usize) -> Fut,
    Fut: Future<Output = anyhow::Result<RawResponse>>,
{
    let mut uri = parse_fetch_url(url)?;
    let mut https_only = uri.host().is_some_and(collateral_host_https_only);
    let mut redirects = 0usize;
    let mut attempt = 0u32;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        anyhow::ensure!(!remaining.is_zero(), "time budget exhausted for {uri}");
        let result = tokio::time::timeout(remaining.min(FETCH_TIMEOUT), get(uri.clone(), max_body))
            .await
            .map_err(|_| anyhow::anyhow!("timed out"))
            .and_then(|r| r);
        let (reason, ra) = match result {
            Ok((status, headers, body)) if status == http::StatusCode::OK => {
                return Ok((status, headers, body.to_vec()));
            }
            Ok((status, headers, _)) if status.is_redirection() => {
                redirects += 1;
                anyhow::ensure!(redirects <= MAX_REDIRECTS, "too many redirects");
                let loc = headers
                    .get(http::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| anyhow::anyhow!("{status} without Location"))?;
                let next = parse_fetch_url(loc)?;
                anyhow::ensure!(
                    !https_only || next.scheme_str() == Some("https"),
                    "refusing the redirect to {loc:?}: a download from an https-only host stays on https"
                );
                https_only |= next.host().is_some_and(collateral_host_https_only);
                uri = next;
                continue;
            }
            Ok((status, headers, _))
                if status == http::StatusCode::TOO_MANY_REQUESTS || status.is_server_error() =>
            {
                let ra = headers
                    .get(http::header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.parse::<u64>().ok());
                tracing::debug!("{uri}: {status}, will retry");
                (format!("HTTP {status}"), ra)
            }
            Ok((status, _, _)) => anyhow::bail!("HTTP {status}"),
            Err(e) => (e.to_string(), None),
        };
        attempt += 1;
        anyhow::ensure!(
            attempt < FETCH_ATTEMPTS,
            "{reason} (after {attempt} attempts)"
        );
        let backoff = Duration::from_secs(ra.unwrap_or(1 << (attempt - 1)).min(10));
        anyhow::ensure!(
            Instant::now() + backoff < deadline,
            "{reason} (time budget exhausted)"
        );
        tokio::time::sleep(backoff).await;
    }
}

/// Hosts (and their subdomains) that collateral may be downloaded from:
/// AMD KDS, and Google's CA content hosts named in AK certificates' AIA
/// extensions. Certificates in evidence are attacker-controlled until
/// appraised, so their URLs are never followed to any other host or port.
pub const COLLATERAL_HOSTS: [&str; 3] = ["kdsintf.amd.com", "storage.googleapis.com", "pki.goog"];

/// Intel PCS hosts (exact names, no subdomains) that collateral may be
/// downloaded from, over HTTPS only: a plain `http://` URL to them, and
/// any redirect to `http://` after a hop on them, is refused. URLs to them
/// are built from fixed templates, never taken from evidence.
pub const HTTPS_ONLY_COLLATERAL_HOSTS: [&str; 2] = [
    "api.trustedservices.intel.com",
    "certificates.trustedservices.intel.com",
];

/// True if `host` is on [`COLLATERAL_HOSTS`] (or a subdomain of one) or
/// on [`HTTPS_ONLY_COLLATERAL_HOSTS`].
pub fn collateral_host_allowed(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    COLLATERAL_HOSTS
        .iter()
        .any(|a| h == *a || h.ends_with(&format!(".{a}")))
        || collateral_host_https_only(&h)
}

/// True if `host` is on [`HTTPS_ONLY_COLLATERAL_HOSTS`].
pub fn collateral_host_https_only(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    HTTPS_ONLY_COLLATERAL_HOSTS.contains(&h.as_str())
}

/// Parses an absolute `http://` or `https://` URL without user info, on
/// a default port, to a host on [`COLLATERAL_HOSTS`] or
/// [`HTTPS_ONLY_COLLATERAL_HOSTS`] (`https://` only for the latter).
fn parse_fetch_url(url: &str) -> anyhow::Result<http::Uri> {
    let uri: http::Uri = url
        .parse()
        .map_err(|e| anyhow::anyhow!("bad URL {url:?}: {e}"))?;
    anyhow::ensure!(
        matches!(uri.scheme_str(), Some("https") | Some("http")),
        "unsupported URL {url:?} (absolute http or https only)"
    );
    let authority = uri
        .authority()
        .ok_or_else(|| anyhow::anyhow!("URL {url:?} has no host"))?;
    anyhow::ensure!(
        !authority.as_str().contains('@'),
        "URL must not contain user info"
    );
    anyhow::ensure!(
        collateral_host_allowed(authority.host()),
        "host {} is not a collateral source",
        authority.host()
    );
    anyhow::ensure!(
        uri.scheme_str() == Some("https") || !collateral_host_https_only(authority.host()),
        "host {} is https-only (refusing {url:?})",
        authority.host()
    );
    let default_port = if uri.scheme_str() == Some("https") {
        443
    } else {
        80
    };
    anyhow::ensure!(
        authority.port_u16().is_none_or(|p| p == default_port),
        "URL {url:?} uses a non-default port"
    );
    Ok(uri)
}

/// Ordinary collateral transport only. Redirects and retries stay in
/// `fetch_via`, which validates every destination before sending a request.
fn collateral_client() -> anyhow::Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .tls_backend_preconfigured((*webpki_client_config()?).clone())
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .no_proxy()
        .http1_only()
        .timeout(FETCH_TIMEOUT)
        .user_agent(concat!("vopenshell/", env!("CARGO_PKG_VERSION")))
        .build()?)
}

async fn get_once(uri: &http::Uri, max_body: usize) -> anyhow::Result<RawResponse> {
    bounded_get(&collateral_client()?, uri, max_body).await
}

async fn bounded_get(
    client: &reqwest::Client,
    uri: &http::Uri,
    max_body: usize,
) -> anyhow::Result<RawResponse> {
    let mut response = client.get(uri.to_string()).send().await?;
    let status = response.status();
    let headers = response.headers().clone();
    let mut body = bytes::BytesMut::new();
    // Do not trust Content-Length or collect an unbounded response before
    // applying the limit; this also bounds chunked and HTTP error bodies.
    while let Some(chunk) = response.chunk().await? {
        anyhow::ensure!(
            chunk.len() <= max_body.saturating_sub(body.len()),
            "reading body: length limit exceeded"
        );
        body.extend_from_slice(&chunk);
    }
    Ok((status, headers, body.freeze()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testcert::TestCert;
    use vopenshell_protocol::evidence::GCE_SNP_REPORT_VMPL;

    fn report() -> Vec<u8> {
        let mut r = vec![0u8; SNP_REPORT_LEN];
        r[0..4].copy_from_slice(&3u32.to_le_bytes());
        r[0x08..0x10].copy_from_slice(&((1u64 << 17) | (1 << 16)).to_le_bytes());
        r[0x30..0x34].copy_from_slice(&GCE_SNP_REPORT_VMPL.to_le_bytes());
        r[0x34..0x38].copy_from_slice(&1u32.to_le_bytes());
        r[0x50..0x90].copy_from_slice(&[0xaa; 64]);
        // Reported TCB: bl 3, tee 0, snp 8, microcode 115.
        r[0x180..0x188].copy_from_slice(&[3, 0, 0, 0, 0, 0, 8, 115]);
        r[0x188] = 0x19;
        r[0x189] = 0x01;
        r[0x18a] = 0x01;
        r[0x1a0..0x1e0].copy_from_slice(&[0x5c; 64]);
        r
    }

    #[tokio::test]
    async fn collateral_transport_bounds_bodies_and_leaves_redirects_to_policy() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let client = collateral_client().unwrap();
        for (response, limit, expected) in [
            (
                "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndata",
                4,
                Some(http::StatusCode::OK),
            ),
            (
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nlarge\r\n0\r\n\r\n",
                4,
                None,
            ),
            (
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                4,
                Some(http::StatusCode::FOUND),
            ),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = vec![0; 4096];
                let count = stream.read(&mut request).await.unwrap();
                assert!(count > 0);
                stream.write_all(response.as_bytes()).await.unwrap();
                stream.shutdown().await.unwrap();
            });
            let uri = format!("http://{address}/collateral").parse().unwrap();
            let result = bounded_get(&client, &uri, limit).await;
            match expected {
                Some(status) => assert_eq!(result.unwrap().0, status),
                None => assert!(result.unwrap_err().to_string().contains("length limit")),
            }
            server.await.unwrap();
        }
    }

    #[test]
    fn report_fields() {
        let f = parse_snp_report_fields(&report()).unwrap();
        assert_eq!(f.version, 3);
        assert_eq!(f.vmpl, GCE_SNP_REPORT_VMPL);
        assert!(!f.debug_allowed());
        assert_eq!(
            f.reported_tcb(),
            TcbVersion {
                bootloader: 3,
                tee: 0,
                snp: 8,
                microcode: 115
            }
        );
        assert_eq!(f.product_guess(), Some(AmdProduct::Milan));
        assert!(!f.chip_id_masked());
        assert_eq!(f.report_data, [0xaa; 64]);
        let mut r = report();
        r[0x08] = 0;
        r[0x0a] = 0x08; // bit 19
        assert!(parse_snp_report_fields(&r).unwrap().debug_allowed());
        assert!(parse_snp_report_fields(&r[..100]).is_err());
        let mut v2 = report();
        v2[0] = 2;
        v2[0x188..0x18b].fill(0); // reserved before version 3
        assert_eq!(parse_snp_report_fields(&v2).unwrap().product_guess(), None);
    }

    /// The client's report reader and the verifier's parser agree on every
    /// field they share (one offset table must not drift from the other).
    #[test]
    fn report_fields_match_the_verifier_parser() {
        let mut r = report();
        // Distinct values in fields, with ABI-reserved padding kept zero.
        for (start, end) in [(4, 0x38), (0x40, 0x4c), (0x50, 0x180), (0x1a0, 0x1e0)] {
            for (i, b) in r.iter_mut().enumerate().take(end).skip(start) {
                *b = (i % 251) as u8;
            }
        }
        r[0..4].copy_from_slice(&5u32.to_le_bytes());
        let ours = parse_snp_report_fields(&r).unwrap();
        let theirs = vopenshell_verifier::evidence::snp::parse_report(&r).unwrap();
        assert_eq!(ours.version, theirs.version);
        assert_eq!(ours.guest_svn, theirs.guest_svn);
        assert_eq!(ours.policy, theirs.policy);
        assert_eq!(ours.vmpl, theirs.vmpl);
        assert_eq!(ours.signature_algo, theirs.signature_algo);
        assert_eq!(ours.current_tcb_raw.to_le_bytes(), theirs.current_tcb);
        assert_eq!(ours.report_data, theirs.report_data);
        assert_eq!(ours.measurement, theirs.measurement);
        assert_eq!(ours.reported_tcb_raw.to_le_bytes(), theirs.reported_tcb);
        assert_eq!(ours.cpuid, theirs.cpuid_fms);
        assert_eq!(ours.chip_id, theirs.chip_id);
        assert_eq!(ours.committed_tcb_raw.to_le_bytes(), theirs.committed_tcb);
        assert_eq!(ours.launch_tcb_raw.to_le_bytes(), theirs.launch_tcb);
    }

    #[test]
    fn kds_url() {
        let f = parse_snp_report_fields(&report()).unwrap();
        let url = kds_vcek_url(AmdProduct::Milan, &f.chip_id, &f.reported_tcb()).unwrap();
        assert_eq!(
            url,
            format!(
                "https://kdsintf.amd.com/vcek/v1/Milan/{}?blSPL=03&teeSPL=00&snpSPL=08&ucodeSPL=115",
                "5c".repeat(64)
            )
        );
        assert!(kds_vcek_url(AmdProduct::Turin, &f.chip_id, &f.reported_tcb()).is_err());
    }

    #[test]
    fn cert_normalization_and_aia() {
        let tc = TestCert::generate([3u8; 32]);
        assert_eq!(normalize_cert(&tc.cert_der).unwrap(), tc.cert_der);
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            vopenshell_protocol::bytes::b64_encode(&tc.cert_der)
        );
        assert_eq!(normalize_cert(pem.as_bytes()).unwrap(), tc.cert_der);
        assert!(normalize_cert(b"junk").is_err());
        // The test certificate has no extensions.
        assert!(aia_ca_issuer_urls(&tc.cert_der).unwrap().is_empty());
        assert!(self_issued(&tc.cert_der));
    }

    #[tokio::test]
    async fn collect_skips_mock_and_respects_no_fetch() {
        use vopenshell_protocol::*;
        let mut r = [0u8; 8];
        crate::evidence::os_random(&mut r).unwrap();
        let dir = std::env::temp_dir().join(format!("vos-collect-{}", hex::encode(r)));
        let state = StateDir::at(&dir);
        let live = LiveState {
            containers: vec![],
            units: LiveUnits {
                dockerd: String::new(),
                openshell_gateway: String::new(),
                vopenshell_guest: String::new(),
            },
        };
        let mut bundle = EvidenceBundle {
            version: 1,
            platform: Platform::GcpSnp,
            nonce_b64: Base64Bytes(vec![0; 32]),
            boot_id: BootId::ZERO,
            endpoint_spki_sha256: Digest32::ZERO,
            live,
            ledger: vec![],
            rd: Digest64::ZERO,
            tpm: None,
            snp: Some(SnpEvidence {
                report_b64: Base64Bytes(report()),
                vmpl: GCE_SNP_REPORT_VMPL,
                cert_table_b64: None,
                vcek_der_b64: None,
            }),
            tdx: None,
            mock: None,
        };
        let opts = CollectOptions {
            fetch: false,
            ..CollectOptions::default()
        };
        let out = collect(&bundle, &state, &opts).await;
        assert!(out.collateral.vcek_der.is_none());
        assert!(
            out.notes
                .iter()
                .any(|n| n.contains("downloads are disabled"))
        );

        // A cached VCEK is used without any download.
        let tc = TestCert::generate([4u8; 32]);
        let f = parse_snp_report_fields(&report()).unwrap();
        let path = state.vcek_cache_path(&hex::encode(f.chip_id), &f.reported_tcb());
        state.write_cache(&path, &tc.cert_der).unwrap();
        let out = collect(&bundle, &state, &opts).await;
        assert_eq!(out.collateral.vcek_der.as_deref(), Some(&tc.cert_der[..]));
        // Its source names the KDS URL, never the local cache path.
        assert_eq!(out.sources.len(), 1, "{:?}", out.sources);
        assert!(
            out.sources[0].starts_with("VCEK: cache (https://kdsintf.amd.com/vcek/v1/"),
            "{:?}",
            out.sources
        );
        assert!(
            out.notes
                .iter()
                .any(|n| n.contains(&dir.display().to_string()))
        );
        assert!(!out.sources[0].contains(&dir.display().to_string()));
        // Another collateral directory: nothing there.
        let elsewhere = StateDir::at(&dir).with_collateral_dir(dir.join("elsewhere"));
        assert_eq!(elsewhere.collateral_dir(), dir.join("elsewhere"));
        let out = collect(&bundle, &elsewhere, &opts).await;
        assert!(out.collateral.vcek_der.is_none() && out.sources.is_empty());
        // The state directory's own collateral, given as the directory.
        let same = StateDir::at(dir.join("other-root")).with_collateral_dir(state.collateral_dir());
        let out = collect(&bundle, &same, &opts).await;
        assert_eq!(out.collateral.vcek_der.as_deref(), Some(&tc.cert_der[..]));
        // A VCEK in the evidence does not stop the collection of the one
        // for the report's TCB (the host's may be stale).
        bundle.snp.as_mut().unwrap().vcek_der_b64 = Some(Base64Bytes(vec![1, 2, 3]));
        let out = collect(&bundle, &state, &opts).await;
        assert_eq!(out.collateral.vcek_der.as_deref(), Some(&tc.cert_der[..]));

        bundle.platform = Platform::Mock;
        let out = collect(&bundle, &state, &opts).await;
        assert!(out.notes.is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn fetch_rejects_bad_urls() {
        let deadline = Instant::now() + Duration::from_secs(5);
        assert!(
            fetch_url("ftp://example.com/x", 10, deadline)
                .await
                .is_err()
        );
        assert!(https_get("http://example.com/x", 10).await.is_err());
        // Hosts off the allowlist are never contacted (evidence URLs are
        // attacker-controlled before appraisal).
        let e = fetch_url("http://127.0.0.1:8080/admin", 10, deadline)
            .await
            .unwrap_err();
        assert!(e.to_string().contains("not a collateral source"), "{e}");
        let e = fetch_url("http://x.storage.googleapis.com:8080/ca.crt", 10, deadline)
            .await
            .unwrap_err();
        assert!(e.to_string().contains("non-default port"), "{e}");
    }

    /// The verifier's pinned Google intermediate (v3) and root (public),
    /// as DER: a stand-in AK chain whose AIA URL names the root.
    fn google_chain() -> Option<(Vec<u8>, Vec<u8>)> {
        let anchors = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../verifier/anchors");
        let (Ok(inter), Ok(root)) = (
            std::fs::read(anchors.join("google-ekak-ca-intermediate-v3.pem")),
            std::fs::read(anchors.join("google-ekak-ca-root.pem")),
        ) else {
            eprintln!("verifier anchors not found; skipping");
            return None;
        };
        Some((
            normalize_cert(&inter).unwrap(),
            normalize_cert(&root).unwrap(),
        ))
    }

    /// A gcp-snp bundle whose AK certificate is `ak_cert` and that
    /// carries no intermediates.
    fn aia_bundle(ak_cert: &[u8]) -> EvidenceBundle {
        use vopenshell_protocol::*;
        EvidenceBundle {
            version: 1,
            platform: Platform::GcpSnp,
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
                ak_cert_der_b64: Base64Bytes(ak_cert.to_vec()),
                ak_intermediates_der_b64: vec![],
                quote_attest_b64: Base64Bytes(vec![]),
                quote_signature_b64: Base64Bytes(vec![]),
                pcr_bank: HashAlg::Sha256,
                pcrs: Default::default(),
                event_log_b64: None,
            }),
            snp: None,
            tdx: None,
            mock: None,
        }
    }

    /// Uses the verifier's pinned Google certificates (public) as a
    /// stand-in AK chain: the AIA walk finds the issuer in the cache,
    /// stops at the self-issued root, and never downloads.
    #[tokio::test]
    async fn aia_walk_uses_cache_and_stops_at_root() {
        let Some((inter, root)) = google_chain() else {
            return;
        };
        let urls = aia_ca_issuer_urls(&inter).unwrap();
        assert_eq!(urls.len(), 1);
        assert!(urls[0].starts_with("http://privateca-content-"));
        assert!(parse_fetch_url(&urls[0]).is_ok());
        assert!(self_issued(&root));

        let mut r = [0u8; 8];
        crate::evidence::os_random(&mut r).unwrap();
        let dir = std::env::temp_dir().join(format!("vos-aia-{}", hex::encode(r)));
        let state = StateDir::at(&dir);
        state
            .write_cache(&state.aia_cache_path(&urls[0]), &root)
            .unwrap();
        let bundle = aia_bundle(&inter);
        let opts = CollectOptions {
            fetch: false,
            ..CollectOptions::default()
        };
        // gcp-snp and gcp-tdx share the vTPM: both collect AK intermediates.
        for platform in [Platform::GcpSnp, Platform::GcpTdx] {
            let bundle = EvidenceBundle {
                platform,
                ..bundle.clone()
            };
            let out = collect(&bundle, &state, &opts).await;
            assert_eq!(out.collateral.ak_intermediates_der, vec![root.clone()]);
            assert!(
                out.notes.iter().any(|n| n.contains("from cache")),
                "{:?}",
                out.notes
            );
            assert_eq!(
                out.sources,
                [format!("AK intermediate: cache ({})", urls[0])],
                "{:?}",
                out.sources
            );
            assert!(out.collateral.vcek_der.is_none());
            assert!(out.collateral.tdx.is_none());
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Regression (audit A24): an AIA download (plain HTTP) is kept, in
    /// the collateral and the cache, only if it is the issuer of the
    /// certificate before it; a cached copy that is not, or that is
    /// outside its validity period, is downloaded again, and a good
    /// download replaces it.
    #[tokio::test]
    async fn aia_certificates_are_kept_only_as_the_issuer() {
        let Some((inter, root)) = google_chain() else {
            return;
        };
        let url = aia_ca_issuer_urls(&inter).unwrap().remove(0);
        // The root with its outer signature algorithm changed: still DER
        // (`normalize_cert` accepts it), but the verifier's strict parser
        // refuses it, and with it the whole AK chain.
        let sha256_rsa = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
        let mut poisoned = root.clone();
        let at = poisoned
            .windows(sha256_rsa.len())
            .rposition(|w| w == sha256_rsa)
            .unwrap();
        poisoned[at + sha256_rsa.len() - 1] = 0x0c;
        normalize_cert(&poisoned).unwrap();
        // A certificate that parses strictly but did not sign `inter`.
        let not_issuer = inter.clone();

        let mut r = [0u8; 8];
        crate::evidence::os_random(&mut r).unwrap();
        let dir = std::env::temp_dir().join(format!("vos-aia-keep-{}", hex::encode(r)));
        let state = StateDir::at(&dir);
        let cache = state.aia_cache_path(&url);
        let bundle = aia_bundle(&inter);
        let now = crate::state::now_unix();
        let run = |net: FakeNet, fetch: bool, now_unix: u64| {
            let (bundle, state) = (&bundle, &state);
            async move {
                let get = |uri: http::Uri, max: usize| net.get(uri, max);
                let opts = CollectOptions {
                    fetch,
                    ..CollectOptions::default()
                };
                let mut out = CollectOutcome::default();
                let deadline = Instant::now() + Duration::from_secs(3);
                collect_ak_intermediates(bundle, state, &opts, deadline, now_unix, &get, &mut out)
                    .await;
                (out, net.requests())
            }
        };
        let serving = |body: &[u8]| {
            let mut n = FakeNet::default();
            n.route(&url, ok_response(None, body.to_vec()));
            n
        };
        let has = |out: &CollectOutcome, text: &str| {
            assert!(
                out.notes.iter().any(|n| n.contains(text)),
                "{text}: {:?}",
                out.notes
            );
        };

        // A bad download is neither collected nor cached.
        for (body, why) in [
            (&poisoned, "signature algorithms disagree"),
            (&not_issuer, "issuer name does not match"),
        ] {
            let (out, requests) = run(serving(body), true, now).await;
            assert_eq!(requests, std::slice::from_ref(&url));
            assert!(out.collateral.ak_intermediates_der.is_empty());
            has(&out, "not the issuer of the certificate before it");
            has(&out, why);
            assert!(state.read_cache(&cache).is_none());
        }
        // A bad copy in the cache (from an earlier client): not used, and
        // without downloads nothing is collected.
        state.write_cache(&cache, &poisoned).unwrap();
        let (out, requests) = run(serving(&root), false, now).await;
        assert!(requests.is_empty());
        assert!(out.collateral.ak_intermediates_der.is_empty());
        has(&out, "the cached copy of");
        has(&out, "downloads are disabled");
        // With downloads, the good copy is downloaded, collected and
        // replaces the bad one; the next walk takes it from the cache.
        let (out, requests) = run(serving(&root), true, now).await;
        assert_eq!(requests, std::slice::from_ref(&url));
        assert_eq!(out.collateral.ak_intermediates_der, vec![root.clone()]);
        has(&out, "the cached copy of");
        assert_eq!(out.sources, [format!("AK intermediate: downloaded {url}")]);
        assert_eq!(state.read_cache(&cache), Some(root.clone()));
        let (out, requests) = run(FakeNet::default(), true, now).await;
        assert!(requests.is_empty());
        assert_eq!(out.collateral.ak_intermediates_der, vec![root.clone()]);
        assert_eq!(out.sources, [format!("AK intermediate: cache ({url})")]);
        // The genuine copy, cached, at a time outside its validity period
        // (as for a certificate renewed at the same URL): not used, and
        // downloaded again with downloads enabled. The download is kept;
        // the verifier skips a certificate that is not valid then.
        let after = 4_900_000_000; // 2125, after the root's notAfter
        let (out, requests) = run(serving(&root), false, after).await;
        assert!(requests.is_empty());
        assert!(out.collateral.ak_intermediates_der.is_empty());
        has(
            &out,
            "is not used: outside its validity period: expired at 2122-07-08T05:57:23Z",
        );
        has(&out, "downloads are disabled");
        let (out, requests) = run(serving(&root), true, after).await;
        assert_eq!(requests, std::slice::from_ref(&url));
        assert_eq!(out.collateral.ak_intermediates_der, vec![root.clone()]);
        assert_eq!(out.sources, [format!("AK intermediate: downloaded {url}")]);
        let before = 1_600_000_000; // 2020, before the root's notBefore
        let (out, requests) = run(FakeNet::default(), false, before).await;
        assert!(requests.is_empty());
        assert!(out.collateral.ak_intermediates_der.is_empty());
        has(
            &out,
            "outside its validity period: not valid before 2022-07-08T00:40:34Z",
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Network: fetches the public Milan ARK/ASK chain from AMD KDS over
    /// HTTPS (`--ignored`).
    #[tokio::test]
    #[ignore = "network: contacts AMD KDS"]
    async fn live_kds_https_get() {
        let pem = https_get(
            "https://kdsintf.amd.com/vcek/v1/Milan/cert_chain",
            64 * 1024,
        )
        .await
        .unwrap();
        assert!(pem.starts_with(b"-----BEGIN CERTIFICATE-----"));
    }

    #[test]
    fn collateral_hosts() {
        assert!(collateral_host_allowed("kdsintf.amd.com"));
        assert!(collateral_host_allowed(
            "privateca-content-62d71773-0000-21da-852e-f4f5e80d7778.storage.googleapis.com"
        ));
        assert!(collateral_host_allowed("pki.goog"));
        assert!(!collateral_host_allowed(
            "evil-storage.googleapis.com.example"
        ));
        assert!(!collateral_host_allowed("notpki.goog"));
        assert!(!collateral_host_allowed("169.254.169.254"));
        // Intel PCS: exact names only.
        assert!(collateral_host_allowed("api.trustedservices.intel.com"));
        assert!(collateral_host_allowed(
            "certificates.trustedservices.intel.com"
        ));
        assert!(collateral_host_allowed("API.TrustedServices.Intel.com"));
        assert!(!collateral_host_allowed("x.api.trustedservices.intel.com"));
        assert!(!collateral_host_allowed("trustedservices.intel.com"));
        assert!(!collateral_host_allowed("intel.com"));
        assert!(!collateral_host_allowed(
            "api.trustedservices.intel.com.example"
        ));
        assert!(collateral_host_https_only("API.trustedservices.intel.com"));
        assert!(!collateral_host_https_only("kdsintf.amd.com"));
        assert!(!collateral_host_https_only("pki.goog"));
    }

    // -----------------------------------------------------------------
    // gcp-tdx: Intel PCS collateral.

    /// 2026-10-09T12:00:00Z, inside every real sample's validity window.
    const REAL_NOW: u64 = 1_791_547_200;
    /// 2026-11-08T11:00:00Z: past the TCB info, QE identity and PCK CRL
    /// nextUpdate (2026-11-08 ~10:30 UTC), before the root CA CRL's
    /// (2027-02-26).
    const LATER: u64 = 1_794_135_600;

    const TCB_URL: &str =
        "https://api.trustedservices.intel.com/tdx/certification/v4/tcb?fmspc=00806f050000";
    const QE_URL: &str = "https://api.trustedservices.intel.com/tdx/certification/v4/qe/identity";
    const PCK_CRL_URL: &str = "https://api.trustedservices.intel.com/sgx/certification/v4/pckcrl?ca=platform&encoding=der";
    const ROOT_CRL_URL: &str = "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der";

    /// The real quote and Intel collateral of 2026-10-09 (the verifier's
    /// test data; see its README for the provenance).
    fn real(name: &str) -> Vec<u8> {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../verifier/tests/data/gcp-tdx-2026-10-09")
            .join(name);
        std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
    }

    /// URL encoding as Intel PCS does it for issuer chain headers
    /// (JavaScript's encodeURIComponent; checked byte for byte against the
    /// headers captured with the sample).
    fn url_encode(data: &[u8]) -> String {
        data.iter()
            .map(|&b| {
                if b.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&b) {
                    (b as char).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect()
    }

    /// The DER of each block of a PEM file (the verifier's parser).
    fn pem_ders(pem: &[u8]) -> Vec<Vec<u8>> {
        vopenshell_verifier::evidence::tdx::parse_pem_chain(pem).unwrap()
    }

    fn tmp_state(tag: &str) -> (std::path::PathBuf, StateDir) {
        let mut r = [0u8; 8];
        crate::evidence::os_random(&mut r).unwrap();
        let dir = std::env::temp_dir().join(format!("vos-{tag}-{}", hex::encode(r)));
        let state = StateDir::at(&dir);
        (dir, state)
    }

    fn tdx_bundle(quote: Vec<u8>) -> EvidenceBundle {
        use vopenshell_protocol::*;
        EvidenceBundle {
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
            rd: Digest64::ZERO,
            tpm: None,
            snp: None,
            tdx: Some(TdxEvidence {
                quote_b64: Base64Bytes(quote),
                ccel_b64: None,
            }),
            mock: None,
        }
    }

    fn ok_response(header: Option<(&str, String)>, body: Vec<u8>) -> RawResponse {
        let mut h = http::HeaderMap::new();
        if let Some((name, value)) = header {
            h.insert(
                http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                http::HeaderValue::from_str(&value).unwrap(),
            );
        }
        (http::StatusCode::OK, h, Bytes::from(body))
    }

    fn redirect(location: &str) -> RawResponse {
        let mut h = http::HeaderMap::new();
        h.insert(
            http::header::LOCATION,
            http::HeaderValue::from_str(location).unwrap(),
        );
        (http::StatusCode::FOUND, h, Bytes::new())
    }

    /// A fake transport: fixed responses by URL (404 otherwise), a body
    /// limit as the real one has, and a log of the URLs requested.
    #[derive(Default)]
    struct FakeNet {
        routes: std::collections::BTreeMap<String, RawResponse>,
        log: std::sync::Mutex<Vec<String>>,
    }

    impl FakeNet {
        /// Intel PCS serving the real sample's collateral, with the issuer
        /// chain headers encoded as Intel encodes them.
        fn intel_pcs() -> Self {
            let mut n = FakeNet::default();
            n.route(
                TCB_URL,
                ok_response(
                    Some((
                        TCB_INFO_ISSUER_CHAIN_HEADER,
                        url_encode(&real("tcb-info-issuer-chain.pem")),
                    )),
                    real("tcb-info.json"),
                ),
            );
            n.route(
                QE_URL,
                ok_response(
                    Some((
                        QE_IDENTITY_ISSUER_CHAIN_HEADER,
                        url_encode(&real("qe-identity-issuer-chain.pem")),
                    )),
                    real("qe-identity.json"),
                ),
            );
            n.route(
                PCK_CRL_URL,
                ok_response(
                    Some((
                        "SGX-PCK-CRL-Issuer-Chain",
                        url_encode(&real("pck-crl-issuer-chain.pem")),
                    )),
                    real("pck-crl-platform.der"),
                ),
            );
            n.route(
                ROOT_CRL_URL,
                ok_response(None, real("intel-root-ca-crl.der")),
            );
            n
        }

        fn route(&mut self, url: &str, r: RawResponse) {
            self.routes.insert(url.to_string(), r);
        }

        fn get(
            &self,
            uri: http::Uri,
            max_body: usize,
        ) -> std::future::Ready<anyhow::Result<RawResponse>> {
            let url = uri.to_string();
            self.log.lock().unwrap().push(url.clone());
            std::future::ready(match self.routes.get(&url) {
                Some((_, _, body)) if body.len() > max_body => {
                    Err(anyhow::anyhow!("reading body: length limit exceeded"))
                }
                Some(r) => Ok(r.clone()),
                None => Ok((
                    http::StatusCode::NOT_FOUND,
                    http::HeaderMap::new(),
                    Bytes::new(),
                )),
            })
        }

        fn requests(&self) -> Vec<String> {
            std::mem::take(&mut *self.log.lock().unwrap())
        }
    }

    /// Runs `collect_tdx` against a fake network, with no minimum
    /// `tcbEvaluationDataNumber`.
    async fn run_tdx(
        bundle: &EvidenceBundle,
        state: &StateDir,
        net: &FakeNet,
        fetch: bool,
        now_unix: u64,
    ) -> CollectOutcome {
        run_tdx_min(bundle, state, net, fetch, now_unix, 0).await
    }

    /// Runs `collect_tdx` against a fake network for an appraisal that
    /// requires `tcbEvaluationDataNumber` `min`.
    async fn run_tdx_min(
        bundle: &EvidenceBundle,
        state: &StateDir,
        net: &FakeNet,
        fetch: bool,
        now_unix: u64,
        min: u32,
    ) -> CollectOutcome {
        let get = |uri: http::Uri, max: usize| net.get(uri, max);
        // The fake answers at once; a short budget makes a retried
        // transport error (an oversized body) give up after one retry.
        let env = IntelFetch {
            state,
            fetch,
            deadline: Instant::now() + Duration::from_secs(3),
            now_unix,
            min_evaluation_data_number: min,
            get: &get,
        };
        let mut out = CollectOutcome::default();
        collect_tdx(bundle, &env, &mut out).await;
        out
    }

    fn verify(quote: &[u8], c: &TdxCollateral, now: u64) -> Result<String, String> {
        let anchors = vopenshell_verifier::TrustAnchors::builtin_for(Platform::GcpTdx).unwrap();
        vopenshell_verifier::evidence::tdx::verify_tdx_quote(
            quote,
            Some(c),
            &vopenshell_verifier::evidence::tdx::TdxPolicy {
                min_tcb_evaluation_data_number: 20,
                intel_roots_der: &anchors.intel_sgx_roots_der,
                now_unix: now,
            },
        )
        .map(|c| c.tcb_status)
        .map_err(|e| e.to_string())
    }

    #[test]
    fn intel_urls_come_from_fixed_templates() {
        let fmspc = [0x00, 0x80, 0x6f, 0x05, 0x00, 0x00];
        assert_eq!(intel_tcb_info_url(&fmspc), TCB_URL);
        assert_eq!(
            intel_tcb_info_url(&[0xAB, 0xCD, 0xEF, 0x01, 0x23, 0x45]),
            "https://api.trustedservices.intel.com/tdx/certification/v4/tcb?fmspc=abcdef012345"
        );
        assert_eq!(INTEL_QE_IDENTITY_URL, QE_URL);
        assert_eq!(intel_pck_crl_url(PckCa::Platform), PCK_CRL_URL);
        assert_eq!(
            intel_pck_crl_url(PckCa::Processor),
            "https://api.trustedservices.intel.com/sgx/certification/v4/pckcrl?ca=processor&encoding=der"
        );
        assert_eq!(INTEL_ROOT_CA_CRL_URL, ROOT_CRL_URL);
        for url in [TCB_URL, QE_URL, PCK_CRL_URL, ROOT_CRL_URL] {
            let uri = parse_fetch_url(url).unwrap();
            assert_eq!(uri.scheme_str(), Some("https"), "{url}");
            assert!(collateral_host_https_only(uri.host().unwrap()), "{url}");
        }
        // FMSPC and CA type of the real quote, read with the verifier's
        // parser.
        let quote = real("quote.bin");
        let info = quote_pck_info(&quote).unwrap();
        assert_eq!(intel_tcb_info_url(&info.fmspc), TCB_URL);
        assert_eq!(intel_pck_crl_url(info.ca), PCK_CRL_URL);
        // The embedded chain's subjects (display only).
        let parsed = vopenshell_verifier::evidence::tdx::parse_quote(&quote).unwrap();
        let subjects: Vec<String> = pem_ders(&parsed.pck_chain_pem)
            .iter()
            .map(|d| certificate_subject(d).unwrap())
            .collect();
        assert_eq!(subjects.len(), 3);
        for (s, cn) in subjects.iter().zip([
            "CN=Intel SGX PCK Certificate",
            "CN=Intel SGX PCK Platform CA",
            "CN=Intel SGX Root CA",
        ]) {
            assert!(s.ends_with(cn) && s.starts_with("C=US,"), "{s}");
        }
        assert!(certificate_subject(b"junk").is_err());
    }

    #[test]
    fn issuer_chain_headers_decode_strictly() {
        // The real headers (as Intel encodes them) give the PEM files'
        // certificates.
        for name in [
            "tcb-info-issuer-chain.pem",
            "qe-identity-issuer-chain.pem",
            "pck-crl-issuer-chain.pem",
        ] {
            let pem = real(name);
            let value = url_encode(&pem);
            assert!(value.starts_with("-----BEGIN%20CERTIFICATE-----%0AMII"));
            let ders = decode_issuer_chain(value.as_bytes()).unwrap();
            assert_eq!(ders, pem_ders(&pem), "{name}");
            assert_eq!(ders.len(), 2, "{name}");
        }
        let pem = real("tcb-info-issuer-chain.pem");
        let good = url_encode(&pem);
        // Lowercase escapes, CRLF line breaks and literal safe characters
        // are fine.
        let lower = good.replace("%0A", "%0a").replace("%2B", "%2b");
        assert_eq!(decode_issuer_chain(lower.as_bytes()).unwrap().len(), 2);
        let crlf = url_encode(
            &String::from_utf8(pem.clone())
                .unwrap()
                .replace('\n', "\r\n")
                .into_bytes(),
        );
        assert_eq!(decode_issuer_chain(crlf.as_bytes()).unwrap().len(), 2);
        let literal = good.replace("%2F", "/").replace("%3D", "=");
        assert_eq!(decode_issuer_chain(literal.as_bytes()).unwrap().len(), 2);

        let err = |v: &[u8]| decode_issuer_chain(v).unwrap_err().to_string();
        // Bad escapes.
        for bad in [
            format!("{good}%"),
            format!("{good}%0"),
            format!("%G0{good}"),
            format!("{good}%0G"),
            good.replacen("%20", "%2X", 1),
            good.replacen("%0A", "%%0A", 1),
        ] {
            let e = err(bad.as_bytes());
            assert!(e.contains("invalid percent escape"), "{bad:.40}: {e}");
        }
        // '+' is not a space: an encoded space must be %20.
        let e = err(good.replacen("%20", "+", 1).as_bytes());
        assert!(e.contains("not a PEM certificate chain"), "{e}");
        // Oversize, before any decoding.
        let big = format!("{good}{}", "%0A".repeat(MAX_ISSUER_CHAIN_HEADER_BYTES / 3));
        assert!(big.len() > MAX_ISSUER_CHAIN_HEADER_BYTES);
        assert!(
            err(big.as_bytes()).contains("exceeds"),
            "{}",
            err(big.as_bytes())
        );
        let at_limit = format!(
            "{good}{}",
            "%0A".repeat((MAX_ISSUER_CHAIN_HEADER_BYTES - good.len()) / 3)
        );
        assert!(at_limit.len() <= MAX_ISSUER_CHAIN_HEADER_BYTES);
        assert_eq!(decode_issuer_chain(at_limit.as_bytes()).unwrap().len(), 2);
        // More than three certificates.
        let mut four = pem.clone();
        four.extend_from_slice(&pem);
        let e = err(url_encode(&four).as_bytes());
        assert!(e.contains("more than 3 certificates"), "{e}");
        let mut three = pem.clone();
        three.extend_from_slice(&real("pck-crl-issuer-chain.pem")[..]);
        let three = String::from_utf8(three).unwrap();
        // Two certificates and the first of two more: three.
        let cut = three.rfind("-----BEGIN CERTIFICATE-----").unwrap();
        assert_eq!(
            decode_issuer_chain(url_encode(&three.as_bytes()[..cut]).as_bytes())
                .unwrap()
                .len(),
            3
        );
        // Not PEM.
        let text = String::from_utf8(pem.clone()).unwrap();
        let end = "-----END CERTIFICATE-----";
        for (bad, what) in [
            ("hello".to_string(), "not a PEM certificate chain"),
            (String::new(), "no certificate"),
            ("\n\n".to_string(), "no certificate"),
            (format!("junk\n{text}"), "not a PEM certificate chain"),
            (text.replacen(end, "", 1), "invalid base64 line"),
            (
                text[..text.find(end).unwrap()].to_string(),
                "missing -----END CERTIFICATE-----",
            ),
            (text.replacen("MII", "M I", 1), "invalid base64 line"),
            (text.replacen("MII", "MI\u{e9}", 1), "not PEM text"),
            (text.replacen("MII", "MI\tI", 1), "not PEM text"),
            (
                text.replacen(
                    "-----BEGIN CERTIFICATE-----",
                    "-----BEGIN PUBLIC KEY-----",
                    1,
                ),
                "not a PEM certificate chain",
            ),
            (
                "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".into(),
                "not X.509",
            ),
            (
                "-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n".into(),
                "bad base64",
            ),
            (
                "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n".into(),
                "not X.509",
            ),
        ] {
            let e = err(url_encode(bad.as_bytes()).as_bytes());
            assert!(e.contains(what), "{bad:.60?}: {e}");
        }

        // From response headers: exactly one value.
        let mut h = http::HeaderMap::new();
        let e = issuer_chain_from_headers(&h, TCB_INFO_ISSUER_CHAIN_HEADER).unwrap_err();
        assert!(
            e.to_string().contains("no TCB-Info-Issuer-Chain header"),
            "{e}"
        );
        h.append(
            TCB_INFO_ISSUER_CHAIN_HEADER,
            http::HeaderValue::from_str(&good).unwrap(),
        );
        assert_eq!(
            issuer_chain_from_headers(&h, "tcb-info-issuer-chain").unwrap(),
            pem_ders(&pem)
        );
        h.append(
            TCB_INFO_ISSUER_CHAIN_HEADER,
            http::HeaderValue::from_str(&good).unwrap(),
        );
        let e = issuer_chain_from_headers(&h, TCB_INFO_ISSUER_CHAIN_HEADER).unwrap_err();
        assert!(e.to_string().contains("more than one"), "{e}");
    }

    #[tokio::test]
    async fn intel_hosts_are_https_only_including_redirects() {
        let deadline = Instant::now() + Duration::from_secs(5);
        // Plain http to an Intel host is refused before any connection.
        for url in [
            "http://api.trustedservices.intel.com/tdx/certification/v4/qe/identity",
            "http://certificates.trustedservices.intel.com/IntelSGXRootCA.der",
            "http://API.TrustedServices.Intel.com/x",
        ] {
            let e = fetch_url(url, 10, deadline).await.unwrap_err();
            assert!(e.to_string().contains("is https-only"), "{url}: {e}");
            let e = fetch_url_with_headers(url, 10, deadline).await.unwrap_err();
            assert!(e.to_string().contains("is https-only"), "{url}: {e}");
        }
        let e = fetch_url("https://x.api.trustedservices.intel.com/a", 10, deadline)
            .await
            .unwrap_err();
        assert!(e.to_string().contains("not a collateral source"), "{e}");
        let e = fetch_url("https://api.trustedservices.intel.com:8443/a", 10, deadline)
            .await
            .unwrap_err();
        assert!(e.to_string().contains("non-default port"), "{e}");
        // The existing hosts keep plain http (AIA URLs).
        assert!(parse_fetch_url("http://pki.goog/x.crt").is_ok());
        assert!(parse_fetch_url("http://kdsintf.amd.com/x").is_ok());

        // Redirects, through the real retry and redirect loop.
        let mut net = FakeNet::default();
        let body = b"ok".to_vec();
        net.route(QE_URL, redirect("http://api.trustedservices.intel.com/a"));
        net.route(ROOT_CRL_URL, redirect("http://pki.goog/IntelSGXRootCA.der"));
        net.route(
            "https://api.trustedservices.intel.com/r",
            redirect("https://certificates.trustedservices.intel.com/IntelSGXRootCA.der2"),
        );
        net.route(
            "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der2",
            ok_response(None, body.clone()),
        );
        net.route(
            "https://pki.goog/start",
            redirect("https://api.trustedservices.intel.com/r2"),
        );
        net.route(
            "https://api.trustedservices.intel.com/r2",
            redirect("http://pki.goog/x"),
        );
        net.route("https://kdsintf.amd.com/old", redirect("http://pki.goog/x"));
        net.route("http://pki.goog/x", ok_response(None, body.clone()));
        let get = |uri: http::Uri, max: usize| net.get(uri, max);
        // https Intel -> http Intel: refused by the host rule.
        let e = fetch_via(QE_URL, 100, deadline, &get).await.unwrap_err();
        assert!(e.to_string().contains("is https-only"), "{e}");
        assert_eq!(net.requests(), [QE_URL]);
        // https Intel -> http elsewhere: refused (Intel downloads stay on
        // https), and never requested.
        let e = fetch_via(ROOT_CRL_URL, 100, deadline, &get)
            .await
            .unwrap_err();
        assert!(e.to_string().contains("stays on https"), "{e}");
        assert_eq!(net.requests(), [ROOT_CRL_URL]);
        // ... also after an earlier hop on another host.
        let e = fetch_via("https://pki.goog/start", 100, deadline, &get)
            .await
            .unwrap_err();
        assert!(e.to_string().contains("stays on https"), "{e}");
        assert_eq!(net.requests().len(), 2);
        // https Intel -> https Intel: followed; the final headers and body
        // are returned.
        let (status, _, b) = fetch_via(
            "https://api.trustedservices.intel.com/r",
            100,
            deadline,
            &get,
        )
        .await
        .unwrap();
        assert_eq!((status, b), (http::StatusCode::OK, body.clone()));
        // Unchanged for the existing hosts: https -> http is followed.
        let (_, _, b) = fetch_via("https://kdsintf.amd.com/old", 100, deadline, &get)
            .await
            .unwrap();
        assert_eq!(b, body);
        // Bodies are capped (a transport error, retried within the
        // budget).
        net.requests();
        let short = Instant::now() + Duration::from_millis(500);
        let e = fetch_via("http://pki.goog/x", 1, short, &get)
            .await
            .unwrap_err();
        assert!(e.to_string().contains("length limit"), "{e}");
    }

    /// End to end against a fake Intel PCS serving the real collateral of
    /// the real quote: the four items are downloaded from the template
    /// URLs, cached, and verify (with the verifier and the real pinned
    /// Intel root); the cache is then reused until each item's own
    /// nextUpdate, refreshed after it, and used as is with downloads
    /// disabled.
    #[tokio::test]
    async fn tdx_collateral_end_to_end() {
        let quote = real("quote.bin");
        let bundle = tdx_bundle(quote.clone());
        let (dir, state) = tmp_state("tdx-collect");
        let dir_text = dir.display().to_string();
        let net = FakeNet::intel_pcs();

        // Nothing cached and downloads disabled: nothing, no request.
        let out = run_tdx(&bundle, &state, &net, false, REAL_NOW).await;
        assert!(out.collateral.tdx.is_none());
        assert!(out.sources.is_empty());
        assert_eq!(
            out.notes
                .iter()
                .filter(|n| n.ends_with("not cached and downloads are disabled"))
                .count(),
            4,
            "{:?}",
            out.notes
        );
        assert!(net.requests().is_empty());

        // Downloaded from the fixed URLs.
        let out = run_tdx(&bundle, &state, &net, true, REAL_NOW).await;
        assert_eq!(net.requests(), [TCB_URL, QE_URL, PCK_CRL_URL, ROOT_CRL_URL]);
        assert_eq!(
            out.sources,
            [
                format!("TDX TCB info: downloaded {TCB_URL}"),
                format!("TDX QE identity: downloaded {QE_URL}"),
                format!("TDX PCK CRL: downloaded {PCK_CRL_URL}"),
                format!("Intel root CA CRL: downloaded {ROOT_CRL_URL}"),
            ]
        );
        let c = out.collateral.tdx.clone().unwrap();
        // Raw bodies, never re-encoded; the chains from the headers.
        let tcb = c.tcb_info.as_ref().unwrap();
        assert_eq!(tcb.body, real("tcb-info.json"));
        assert_eq!(
            tcb.issuer_chain_der,
            pem_ders(&real("tcb-info-issuer-chain.pem"))
        );
        let qe = c.qe_identity.as_ref().unwrap();
        assert_eq!(qe.body, real("qe-identity.json"));
        assert_eq!(
            qe.issuer_chain_der,
            pem_ders(&real("qe-identity-issuer-chain.pem"))
        );
        assert_eq!(
            c.pck_crl_der.as_deref(),
            Some(&real("pck-crl-platform.der")[..])
        );
        assert_eq!(
            c.root_ca_crl_der.as_deref(),
            Some(&real("intel-root-ca-crl.der")[..])
        );
        assert_eq!(verify(&quote, &c, REAL_NOW).unwrap(), "UpToDate");
        // The cache layout.
        let tdx_dir = dir.join("collateral/tdx");
        let cached: SignedJsonRecord = serde_json::from_slice(
            &std::fs::read(tdx_dir.join("tcb-info-00806f050000.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(cached.body_b64.0, real("tcb-info.json"));
        assert_eq!(cached.issuer_chain_der_b64.len(), 2);
        assert!(tdx_dir.join("qe-identity.json").is_file());
        assert_eq!(
            std::fs::read(tdx_dir.join("pck-crl-platform.der")).unwrap(),
            real("pck-crl-platform.der")
        );
        assert_eq!(
            std::fs::read(tdx_dir.join("intel-root-ca-crl.der")).unwrap(),
            real("intel-root-ca-crl.der")
        );

        // Fresh cache: reused, nothing requested, the sources name the
        // URLs and never the cache path (the notes do).
        let out = run_tdx(&bundle, &state, &net, true, REAL_NOW).await;
        assert!(net.requests().is_empty());
        assert_eq!(
            out.sources,
            [
                format!("TDX TCB info: cache ({TCB_URL})"),
                format!("TDX QE identity: cache ({QE_URL})"),
                format!("TDX PCK CRL: cache ({PCK_CRL_URL})"),
                format!("Intel root CA CRL: cache ({ROOT_CRL_URL})"),
            ]
        );
        assert_eq!(out.collateral.tdx.as_ref(), Some(&c));
        assert!(out.sources.iter().all(|s| !s.contains(&dir_text)));
        assert!(out.notes.iter().any(|n| n.contains(&dir_text)));
        assert!(
            out.notes
                .iter()
                .any(|n| n.contains("(nextUpdate 2026-11-08T10:54:05Z)")),
            "{:?}",
            out.notes
        );

        // The QE identity expires first (nextUpdate 2026-11-08T10:27:47Z).
        // More than the margin before it: the cache; within the margin:
        // downloaded again (the appraisal right after must find it valid).
        let qe_next = crate::timefmt::parse_time("2026-11-08T10:27:47Z").unwrap();
        let out = run_tdx(
            &bundle,
            &state,
            &net,
            true,
            qe_next - INTEL_CACHE_MARGIN_SECS - 1,
        )
        .await;
        assert!(net.requests().is_empty(), "{:?}", out.notes);
        let out = run_tdx(
            &bundle,
            &state,
            &net,
            true,
            qe_next - INTEL_CACHE_MARGIN_SECS,
        )
        .await;
        assert_eq!(net.requests(), [QE_URL]);
        assert!(
            out.notes.iter().any(|n| n
                == "TDX QE identity: the cached copy expires at its nextUpdate 2026-11-08T10:27:47Z (in less than 300 seconds); downloading it again"),
            "{:?}",
            out.notes
        );
        assert_eq!(out.sources.len(), 4);

        // Past their own nextUpdate, with downloads allowed: the TCB info,
        // QE identity and PCK CRL are downloaded again; the root CA CRL
        // (valid to 2027-02-26) comes from the cache.
        let out = run_tdx(&bundle, &state, &net, true, LATER).await;
        assert_eq!(net.requests(), [TCB_URL, QE_URL, PCK_CRL_URL]);
        assert_eq!(
            out.sources,
            [
                format!("TDX TCB info: downloaded {TCB_URL}"),
                format!("TDX QE identity: downloaded {QE_URL}"),
                format!("TDX PCK CRL: downloaded {PCK_CRL_URL}"),
                format!("Intel root CA CRL: cache ({ROOT_CRL_URL})"),
            ]
        );
        assert!(
            out.notes.iter().any(|n| n
                == "TDX TCB info: the cached copy is past its nextUpdate 2026-11-08T10:54:05Z; downloading it again"),
            "{:?}",
            out.notes
        );
        // (The fake serves the same, now expired, copies.)
        assert!(
            out.notes
                .iter()
                .any(|n| n.starts_with("TDX TCB info: the downloaded copy is past its nextUpdate")),
            "{:?}",
            out.notes
        );

        // Past their nextUpdate and the download fails: the expired copies
        // are not used (missing collateral: NOT_READY, not a FAIL).
        let offline = FakeNet::default();
        let out = run_tdx(&bundle, &state, &offline, true, LATER).await;
        assert_eq!(offline.requests(), [TCB_URL, QE_URL, PCK_CRL_URL]);
        let partial = out.collateral.tdx.clone().unwrap();
        assert!(partial.tcb_info.is_none() && partial.qe_identity.is_none());
        assert!(partial.pck_crl_der.is_none());
        assert!(partial.root_ca_crl_der.is_some());
        assert_eq!(
            out.sources,
            [format!("Intel root CA CRL: cache ({ROOT_CRL_URL})")]
        );
        assert!(
            out.notes
                .iter()
                .any(|n| n == &format!("TDX TCB info: {TCB_URL} failed: HTTP 404 Not Found")),
            "{:?}",
            out.notes
        );
        assert!(verify(&quote, &partial, LATER).unwrap_err().starts_with(
            "missing collateral: Intel TDX collateral: TCB info, QE identity, PCK CRL"
        ));

        // Downloads disabled (--no-fetch): the expired copies are used as
        // they are and the verifier decides (here: expired, FAIL).
        let out = run_tdx(&bundle, &state, &offline, false, LATER).await;
        assert!(offline.requests().is_empty());
        assert_eq!(out.collateral.tdx.as_ref(), Some(&c));
        assert_eq!(out.sources.len(), 4);
        assert!(out.sources.iter().all(|s| s.contains(": cache (https://")));
        assert!(
            out.notes.iter().any(|n| n.contains(
                "is past its nextUpdate 2026-11-08T10:54:05Z; downloads are disabled, so it is used as is and the appraisal decides"
            )),
            "{:?}",
            out.notes
        );
        let e = verify(&quote, out.collateral.tdx.as_ref().unwrap(), LATER).unwrap_err();
        assert!(e.starts_with("TDX: "), "{e}");

        // An unreadable cache file is ignored (and replaced).
        std::fs::write(tdx_dir.join("qe-identity.json"), b"{\"body_b64\":1}").unwrap();
        let out = run_tdx(&bundle, &state, &net, true, REAL_NOW).await;
        assert_eq!(net.requests(), [QE_URL]);
        assert!(
            out.notes
                .iter()
                .any(|n| n.starts_with("TDX QE identity: ignoring the unreadable cache file")),
            "{:?}",
            out.notes
        );
        assert_eq!(out.collateral.tdx.as_ref(), Some(&c));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// PEM text of DER certificates, as an issuer chain header holds it.
    fn pem_text(ders: &[Vec<u8>]) -> Vec<u8> {
        let mut s = String::new();
        for d in ders {
            s.push_str("-----BEGIN CERTIFICATE-----\n");
            let b64 = vopenshell_protocol::bytes::b64_encode(d);
            for line in b64.as_bytes().chunks(64) {
                s.push_str(std::str::from_utf8(line).unwrap());
                s.push('\n');
            }
            s.push_str("-----END CERTIFICATE-----\n");
        }
        s.into_bytes()
    }

    /// A fake Intel PCS serving the test Intel PKI's collateral at the same
    /// fixed URLs, with the TCB info and QE identity (re-signed) at
    /// `tcbEvaluationDataNumber` `tcb_eval` and `qe_eval`.
    fn test_pcs(tcb_eval: u32, qe_eval: u32) -> FakeNet {
        let pki = vopenshell_verifier::test_support::TdxTestPki::get();
        let c = pki.collateral_with_tcb_info(|t| t.tcb_evaluation_data_number = tcb_eval);
        let qe = pki
            .collateral_with_qe_identity(|q| q.tcb_evaluation_data_number = qe_eval)
            .qe_identity
            .unwrap();
        let signed = |sj: &SignedJson, header: &str| {
            ok_response(
                Some((header, url_encode(&pem_text(&sj.issuer_chain_der)))),
                sj.body.clone(),
            )
        };
        let mut n = FakeNet::default();
        n.route(
            TCB_URL,
            signed(c.tcb_info.as_ref().unwrap(), TCB_INFO_ISSUER_CHAIN_HEADER),
        );
        n.route(QE_URL, signed(&qe, QE_IDENTITY_ISSUER_CHAIN_HEADER));
        n.route(PCK_CRL_URL, ok_response(None, c.pck_crl_der.unwrap()));
        n.route(ROOT_CRL_URL, ok_response(None, c.root_ca_crl_der.unwrap()));
        n
    }

    /// The verifier on a test PKI quote at the test time: the TCB info's
    /// and QE identity's evaluation data numbers, or the error.
    fn verify_test(quote: &[u8], c: &TdxCollateral, min: u32) -> Result<(u32, u32), String> {
        let pki = vopenshell_verifier::test_support::TdxTestPki::get();
        vopenshell_verifier::evidence::tdx::verify_tdx_quote(
            quote,
            Some(c),
            &vopenshell_verifier::evidence::tdx::TdxPolicy {
                min_tcb_evaluation_data_number: min,
                intel_roots_der: std::slice::from_ref(&pki.root_der),
                now_unix: vopenshell_verifier::test_support::TEST_NOW,
            },
        )
        .map(|c| {
            (
                c.tcb_info_evaluation_data_number,
                c.qe_identity_evaluation_data_number,
            )
        })
        .map_err(|e| e.to_string())
    }

    /// The effective minimum is the verifier's: the larger of the
    /// manifest's TDX reference's and the local policy's.
    #[test]
    fn effective_minimum_evaluation_data_number() {
        use vopenshell_protocol::{Digest48, ReleaseManifest, TdxReference};
        let manifest = |platform: Platform, tdx: Option<u32>| ReleaseManifest {
            version: 1,
            platform,
            release_id: String::new(),
            image_name: String::new(),
            openshell_commit: String::new(),
            golden_pcrs: Default::default(),
            recorded_pcrs: Default::default(),
            artifacts: Default::default(),
            tcb_floor: None,
            tdx: tdx.map(|n| TdxReference {
                mrtd: Digest48([0; 48]),
                min_tcb_evaluation_data_number: n,
                firmware_sha384: None,
                rtmr1: None,
                rtmr2: None,
                rtmr0: None,
            }),
        };
        let policy = |n: Option<u32>| LocalPolicy {
            min_tdx_tcb_evaluation_data_number: n,
            ..LocalPolicy::default()
        };
        for (m, p, want) in [
            (Some(20), None, 20),
            (Some(20), Some(21), 21),
            (Some(21), Some(20), 21),
            (Some(0), None, 0),
        ] {
            assert_eq!(
                min_tdx_tcb_evaluation_data_number(&manifest(Platform::GcpTdx, m), &policy(p)),
                want,
                "{m:?} {p:?}"
            );
        }
        for platform in [Platform::GcpSnp, Platform::Mock] {
            assert_eq!(
                min_tdx_tcb_evaluation_data_number(&manifest(platform, None), &policy(None)),
                0
            );
        }
        assert_eq!(
            CollectOptions::default().min_tdx_tcb_evaluation_data_number,
            0
        );
    }

    /// The minimum the cache is checked against is the one the verifier
    /// actually applies: a full gcp-tdx appraisal of the test fixture
    /// (collateral at tcbEvaluationDataNumber 20) passes exactly when
    /// [`min_tdx_tcb_evaluation_data_number`] of its manifest and policy is
    /// at most 20, and otherwise fails `platform.tdx` on that minimum.
    #[test]
    fn effective_minimum_matches_the_verifier() {
        use vopenshell_protocol::claims::ids;
        use vopenshell_protocol::{AccessMode, ClaimStatus, Verdict};
        use vopenshell_verifier::Stage;
        use vopenshell_verifier::test_support::{Fixture, FixtureSpec};
        let base = Fixture::build(&FixtureSpec::gcp_tdx(
            AccessMode::Restricted,
            Stage::Deployed,
        ));
        assert_eq!(base.appraise().verdict, Verdict::Pass);
        for manifest_min in [0, 19, 20, 21, 22] {
            for policy_min in [None, Some(0), Some(19), Some(20), Some(21), Some(23)] {
                let mut f = base.clone();
                f.manifest
                    .tdx
                    .as_mut()
                    .unwrap()
                    .min_tcb_evaluation_data_number = manifest_min;
                f.policy.min_tdx_tcb_evaluation_data_number = policy_min;
                let min = min_tdx_tcb_evaluation_data_number(&f.manifest, &f.policy);
                let tree = f.appraise();
                let tdx = tree.find(ids::PLATFORM_TDX).unwrap();
                if min <= 20 {
                    assert_eq!(tree.verdict, Verdict::Pass, "{manifest_min} {policy_min:?}");
                } else {
                    assert_eq!(
                        tdx.status,
                        ClaimStatus::Fail,
                        "{manifest_min} {policy_min:?}"
                    );
                    assert!(
                        tdx.detail.contains(&format!("is below the minimum {min}")),
                        "{manifest_min} {policy_min:?}: {}",
                        tdx.detail
                    );
                }
            }
        }
    }

    /// `tcbEvaluationDataNumber` is read from the raw body's signed member
    /// as strictly as the verifier reads it; anything else is unreadable.
    #[test]
    fn evaluation_data_number_is_read_strictly() {
        let n = |body: &str| evaluation_data_number(body.as_bytes(), "tcbInfo");
        assert_eq!(
            n(
                r#"{"tcbInfo":{"id":"TDX","tcbEvaluationDataNumber":20,"x":[{"tcbEvaluationDataNumber":99}]},"signature":"00"}"#
            ),
            Some(20)
        );
        assert_eq!(
            n(" {\"tcbInfo\" : {\"tcbEvaluationDataNumber\" : 0}}\n"),
            Some(0)
        );
        assert_eq!(
            n(r#"{"tcbInfo":{"tcbEvaluationDataNumber":4294967295}}"#),
            Some(u32::MAX)
        );
        // Another member's number is not the signed member's.
        assert_eq!(
            n(r#"{"tcbEvaluationDataNumber":20,"tcbInfo":{"tcbEvaluationDataNumber":19}}"#),
            Some(19)
        );
        for bad in [
            r#"{"tcbInfo":{"tcbEvaluationDataNumber":"20"}}"#,
            r#"{"tcbInfo":{"tcbEvaluationDataNumber":20.0}}"#,
            r#"{"tcbInfo":{"tcbEvaluationDataNumber":2e1}}"#,
            r#"{"tcbInfo":{"tcbEvaluationDataNumber":-1}}"#,
            r#"{"tcbInfo":{"tcbEvaluationDataNumber":4294967296}}"#,
            r#"{"tcbInfo":{"tcbEvaluationDataNumber":null}}"#,
            r#"{"tcbInfo":{"tcbEvaluationDataNumber":20,"tcbEvaluationDataNumber":20}}"#,
            r#"{"tcbInfo":{"tcbEvaluationDataNumber":20},"tcbInfo":{"tcbEvaluationDataNumber":20}}"#,
            r#"{"tcbInfo":{}}"#,
            r#"{"tcbInfo":[20]}"#,
            r#"{"tcbInfo":20}"#,
            r#"{"enclaveIdentity":{"tcbEvaluationDataNumber":20}}"#,
            r#"{"tcbInfo":{"tcbEvaluationDataNumber":20}} x"#,
            r#"{"tcbInfo":{"tcbEvaluationDataNumber":20}"#,
            r#"[{"tcbInfo":{"tcbEvaluationDataNumber":20}}]"#,
            "",
        ] {
            assert_eq!(n(bad), None, "{bad}");
        }
        // The real samples.
        assert_eq!(
            evaluation_data_number(&real("tcb-info.json"), "tcbInfo"),
            Some(20)
        );
        assert_eq!(
            evaluation_data_number(&real("qe-identity.json"), "enclaveIdentity"),
            Some(20)
        );
        // The item reasons.
        let doc = |body: &str| SignedJson {
            body: body.as_bytes().to_vec(),
            issuer_chain_der: vec![],
        };
        let v = doc(r#"{"tcbInfo":{"tcbEvaluationDataNumber":20}}"#);
        assert_eq!(TCB_INFO.below_minimum(&v, 20), None);
        assert_eq!(
            TCB_INFO.below_minimum(&v, 21).as_deref(),
            Some("has tcbEvaluationDataNumber 20, below the minimum 21")
        );
        assert_eq!(
            QE_IDENTITY.below_minimum(&v, 0).as_deref(),
            Some("has no readable tcbEvaluationDataNumber")
        );
        assert_eq!(CrlItem.below_minimum(&vec![], u32::MAX), None);
    }

    /// After an Intel TCB recovery the appraisal's minimum
    /// `tcbEvaluationDataNumber` rises (manifest or local policy) while the
    /// cached TCB info and QE identity are still before their nextUpdate.
    /// With downloads allowed each one below the minimum is downloaded
    /// again from the same fixed URL (the CRLs stay cached) and the
    /// appraisal passes with the new minimum; a failed download leaves it
    /// missing (NOT_READY, not a FAIL); a download Intel has not updated
    /// yet is used and the appraisal decides; with downloads disabled the
    /// cached copies are used as is.
    #[tokio::test]
    async fn tdx_cache_below_the_minimum_evaluation_number_is_refreshed() {
        use vopenshell_verifier::test_support::{TEST_NOW, TdxTestPki};
        let quote = TdxTestPki::get().tdx_quote(&vopenshell_protocol::Digest64::ZERO, |_| {});
        let bundle = tdx_bundle(quote.clone());
        let (dir, state) = tmp_state("tdx-eval");
        let old = test_pcs(20, 20);
        let new = test_pcs(21, 21);
        let offline = FakeNet::default();
        let has = |out: &CollectOutcome, note: &str| {
            assert!(
                out.notes.iter().any(|n| n == note),
                "{note}: {:?}",
                out.notes
            );
        };
        let crls_cached = [
            format!("TDX PCK CRL: cache ({PCK_CRL_URL})"),
            format!("Intel root CA CRL: cache ({ROOT_CRL_URL})"),
        ];

        // Filled at 20, the manifest's minimum.
        let out = run_tdx_min(&bundle, &state, &old, true, TEST_NOW, 20).await;
        assert_eq!(old.requests(), [TCB_URL, QE_URL, PCK_CRL_URL, ROOT_CRL_URL]);
        let c20 = out.collateral.tdx.clone().unwrap();
        assert_eq!(verify_test(&quote, &c20, 20), Ok((20, 20)));
        // At the minimum: the cache, nothing requested.
        let out = run_tdx_min(&bundle, &state, &new, true, TEST_NOW, 20).await;
        assert!(new.requests().is_empty(), "{:?}", out.notes);
        assert_eq!(out.collateral.tdx.as_ref(), Some(&c20));

        // The minimum rises to 21 and the downloads fail: the cached
        // copies (before their nextUpdate) are not used, so the appraisal
        // is NOT_READY rather than a FAIL.
        let out = run_tdx_min(&bundle, &state, &offline, true, TEST_NOW, 21).await;
        assert_eq!(offline.requests(), [TCB_URL, QE_URL]);
        for label in ["TDX TCB info", "TDX QE identity"] {
            has(
                &out,
                &format!(
                    "{label}: the cached copy has tcbEvaluationDataNumber 20, below the minimum 21; downloading it again"
                ),
            );
        }
        assert_eq!(out.sources, crls_cached);
        let partial = out.collateral.tdx.clone().unwrap();
        assert!(partial.tcb_info.is_none() && partial.qe_identity.is_none());
        assert_eq!(partial.pck_crl_der, c20.pck_crl_der);
        assert_eq!(partial.root_ca_crl_der, c20.root_ca_crl_der);
        let e = verify_test(&quote, &partial, 21).unwrap_err();
        assert!(
            e.starts_with("missing collateral: Intel TDX collateral: TCB info, QE identity"),
            "{e}"
        );

        // Downloads disabled: the cached copies are used as is and the
        // appraisal decides (FAIL: below the minimum).
        let out = run_tdx_min(&bundle, &state, &offline, false, TEST_NOW, 21).await;
        assert!(offline.requests().is_empty());
        assert_eq!(out.collateral.tdx.as_ref(), Some(&c20));
        assert_eq!(
            out.notes
                .iter()
                .filter(|n| n.contains(
                    ", which has tcbEvaluationDataNumber 20, below the minimum 21; downloads are disabled, so it is used as is and the appraisal decides"
                ))
                .count(),
            2,
            "{:?}",
            out.notes
        );
        let e = verify_test(&quote, &c20, 21).unwrap_err();
        assert!(
            e.contains("tcbEvaluationDataNumber 20 is below the minimum 21"),
            "{e}"
        );

        // Intel does not serve the new number yet (the URL is the fixed
        // template, Intel's standard update): the download is used and the
        // appraisal decides.
        let out = run_tdx_min(&bundle, &state, &old, true, TEST_NOW, 21).await;
        assert_eq!(old.requests(), [TCB_URL, QE_URL]);
        has(
            &out,
            "TDX TCB info: the downloaded copy has tcbEvaluationDataNumber 20, below the minimum 21; the appraisal decides",
        );
        assert_eq!(out.collateral.tdx.as_ref(), Some(&c20));

        // Intel publishes 21: downloaded, cached, and the appraisal with
        // the new minimum passes; then the cache is reused.
        let out = run_tdx_min(&bundle, &state, &new, true, TEST_NOW, 21).await;
        assert_eq!(new.requests(), [TCB_URL, QE_URL]);
        assert_eq!(
            out.sources,
            [
                format!("TDX TCB info: downloaded {TCB_URL}"),
                format!("TDX QE identity: downloaded {QE_URL}"),
                crls_cached[0].clone(),
                crls_cached[1].clone(),
            ]
        );
        assert!(
            !out.notes.iter().any(|n| n.contains("the downloaded copy")),
            "{:?}",
            out.notes
        );
        let c21 = out.collateral.tdx.clone().unwrap();
        assert_eq!(verify_test(&quote, &c21, 21), Ok((21, 21)));
        let out = run_tdx_min(&bundle, &state, &new, true, TEST_NOW, 21).await;
        assert!(new.requests().is_empty(), "{:?}", out.notes);
        assert_eq!(out.collateral.tdx.as_ref(), Some(&c21));

        // Each item is judged on its own number: Intel serves a TCB info
        // at 22 and a QE identity still at 21.
        let mixed = test_pcs(22, 21);
        let out = run_tdx_min(&bundle, &state, &mixed, true, TEST_NOW, 22).await;
        assert_eq!(mixed.requests(), [TCB_URL, QE_URL]);
        has(
            &out,
            "TDX QE identity: the downloaded copy has tcbEvaluationDataNumber 21, below the minimum 22; the appraisal decides",
        );
        let out = run_tdx_min(&bundle, &state, &offline, true, TEST_NOW, 22).await;
        assert_eq!(offline.requests(), [QE_URL]);
        assert_eq!(out.sources[0], format!("TDX TCB info: cache ({TCB_URL})"));
        // Both reasons at once (past nextUpdate and below the minimum).
        let next = TEST_NOW + 29 * 86_400;
        let out = run_tdx_min(&bundle, &state, &offline, false, next, 23).await;
        has(
            &out,
            &format!(
                "TDX TCB info: from cache {}, which is past its nextUpdate {} and has tcbEvaluationDataNumber 22, below the minimum 23; downloads are disabled, so it is used as is and the appraisal decides",
                state
                    .tdx_tcb_info_cache_path(&[0x00, 0x80, 0x6f, 0x05, 0x00, 0x00])
                    .display(),
                format_utc(next)
            ),
        );

        // A cached copy without a readable number is stale whatever the
        // minimum (here none).
        let path = state.tdx_tcb_info_cache_path(&[0x00, 0x80, 0x6f, 0x05, 0x00, 0x00]);
        let mut r: SignedJsonRecord =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let text = String::from_utf8(r.body_b64.0.clone()).unwrap();
        assert!(text.contains("\"tcbEvaluationDataNumber\":22"));
        r.body_b64 = Base64Bytes(
            text.replace(
                "\"tcbEvaluationDataNumber\":22",
                "\"tcbEvaluationDataNumber\":22.0",
            )
            .into_bytes(),
        );
        std::fs::write(&path, serde_json::to_vec(&r).unwrap()).unwrap();
        let out = run_tdx_min(&bundle, &state, &new, true, TEST_NOW, 0).await;
        assert_eq!(new.requests(), [TCB_URL]);
        has(
            &out,
            "TDX TCB info: the cached copy has no readable tcbEvaluationDataNumber; downloading it again",
        );

        // `collect` takes the minimum from its options.
        let opts = CollectOptions {
            fetch: false,
            min_tdx_tcb_evaluation_data_number: 25,
            ..CollectOptions::default()
        };
        let out = collect(&bundle, &state, &opts).await;
        assert_eq!(
            out.notes
                .iter()
                .filter(|n| n.contains("below the minimum 25; downloads are disabled"))
                .count(),
            2,
            "{:?}",
            out.notes
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Bad downloads are not collected and not cached: a missing or
    /// malformed issuer chain header, a body that is not Intel's JSON or a
    /// CRL, an oversized body.
    #[tokio::test]
    async fn bad_intel_downloads_are_missing_collateral() {
        let bundle = tdx_bundle(real("quote.bin"));
        let (dir, state) = tmp_state("tdx-bad");
        let mut net = FakeNet::intel_pcs();
        // TCB info: bad escape in the header.
        let good = url_encode(&real("tcb-info-issuer-chain.pem"));
        net.route(
            TCB_URL,
            ok_response(
                Some((TCB_INFO_ISSUER_CHAIN_HEADER, format!("{good}%G"))),
                real("tcb-info.json"),
            ),
        );
        // QE identity: no header.
        net.route(QE_URL, ok_response(None, real("qe-identity.json")));
        // PCK CRL: not a CRL.
        net.route(
            PCK_CRL_URL,
            ok_response(None, b"<html>busy</html>".to_vec()),
        );
        // Root CA CRL: too large.
        net.route(
            ROOT_CRL_URL,
            ok_response(None, vec![0u8; MAX_CRL_BYTES + 1]),
        );
        let out = run_tdx(&bundle, &state, &net, true, REAL_NOW).await;
        assert!(out.collateral.tdx.is_none(), "{:?}", out.collateral.tdx);
        assert!(out.sources.is_empty());
        for want in [
            "TDX TCB info: https://api.trustedservices.intel.com/tdx/certification/v4/tcb?fmspc=00806f050000 failed: issuer chain: invalid percent escape",
            "TDX QE identity: https://api.trustedservices.intel.com/tdx/certification/v4/qe/identity failed: no SGX-Enclave-Identity-Issuer-Chain header",
            "TDX PCK CRL: https://api.trustedservices.intel.com/sgx/certification/v4/pckcrl?ca=platform&encoding=der failed: not a DER CRL",
            "Intel root CA CRL: https://certificates.trustedservices.intel.com/IntelSGXRootCA.der failed: reading body: length limit exceeded",
        ] {
            assert!(
                out.notes.iter().any(|n| n.starts_with(want)),
                "{want}: {:?}",
                out.notes
            );
        }
        assert!(!dir.join("collateral/tdx").exists());
        // A JSON body that is not Intel's document.
        net.route(
            ROOT_CRL_URL,
            ok_response(None, real("intel-root-ca-crl.der")),
        );
        net.route(
            QE_URL,
            ok_response(
                Some((
                    QE_IDENTITY_ISSUER_CHAIN_HEADER,
                    url_encode(&real("qe-identity-issuer-chain.pem")),
                )),
                br#"{"error":"busy"}"#.to_vec(),
            ),
        );
        let out = run_tdx(&bundle, &state, &net, true, REAL_NOW).await;
        assert!(
            out.notes
                .iter()
                .any(|n| n.ends_with("failed: not an Intel enclaveIdentity document")),
            "{:?}",
            out.notes
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Without a readable PCK certificate (FMSPC, CA type) only the QE
    /// identity and the root CA CRL can be collected; without a TDX
    /// section nothing is.
    #[tokio::test]
    async fn tdx_collect_without_a_readable_quote() {
        let (dir, state) = tmp_state("tdx-noquote");
        let net = FakeNet::intel_pcs();
        let out = run_tdx(&tdx_bundle(vec![4, 0, 2, 0]), &state, &net, true, REAL_NOW).await;
        assert_eq!(net.requests(), [QE_URL, ROOT_CRL_URL]);
        assert!(
            out.notes
                .iter()
                .any(|n| n.starts_with("TDX: cannot read the PCK certificate of the quote")),
            "{:?}",
            out.notes
        );
        let c = out.collateral.tdx.unwrap();
        assert!(c.tcb_info.is_none() && c.pck_crl_der.is_none());
        assert!(c.qe_identity.is_some() && c.root_ca_crl_der.is_some());

        let mut bundle = tdx_bundle(vec![]);
        bundle.tdx = None;
        let out = run_tdx(&bundle, &state, &net, true, REAL_NOW).await;
        assert!(net.requests().is_empty());
        assert!(out.collateral.tdx.is_none());
        assert_eq!(out.notes, ["no TDX section; no Intel collateral collected"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `collect` for a gcp-tdx bundle: the AK intermediates, then Intel's
    /// collateral (here from the cache, downloads disabled, as
    /// `--no-fetch` and `inspect-evidence --collateral` do).
    #[tokio::test]
    async fn collect_gcp_tdx_uses_the_cache_with_no_fetch() {
        let (dir, state) = tmp_state("tdx-nofetch");
        let net = FakeNet::intel_pcs();
        // Fill the cache through the fake PCS.
        let bundle = tdx_bundle(real("quote.bin"));
        let filled = run_tdx(&bundle, &state, &net, true, REAL_NOW).await;
        let opts = CollectOptions {
            fetch: false,
            ..CollectOptions::default()
        };
        let out = collect(&bundle, &state, &opts).await;
        assert_eq!(out.collateral.tdx, filled.collateral.tdx);
        assert_eq!(
            out.sources,
            [
                format!("TDX TCB info: cache ({TCB_URL})"),
                format!("TDX QE identity: cache ({QE_URL})"),
                format!("TDX PCK CRL: cache ({PCK_CRL_URL})"),
                format!("Intel root CA CRL: cache ({ROOT_CRL_URL})"),
            ]
        );
        // Another collateral directory (inspect-evidence --collateral).
        let saved = StateDir::at(dir.join("other")).with_collateral_dir(state.collateral_dir());
        let out = collect(&bundle, &saved, &opts).await;
        assert_eq!(out.collateral.tdx, filled.collateral.tdx);
        assert!(
            out.sources
                .iter()
                .all(|s| !s.contains(&dir.display().to_string()))
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Network: downloads Intel's collateral for the real quote (FMSPC
    /// 00806f050000, PCK Platform CA) from Intel PCS, then appraises the
    /// quote with it at the current time (`--ignored`).
    #[tokio::test]
    #[ignore = "network: contacts Intel PCS"]
    async fn live_intel_pcs() {
        let quote = real("quote.bin");
        let info = quote_pck_info(&quote).unwrap();
        assert_eq!(info.fmspc_hex(), "00806f050000");
        assert_eq!(info.ca, PckCa::Platform);
        // The issuer chain header, raw.
        let deadline = Instant::now() + Duration::from_secs(60);
        let (status, headers, body) = fetch_url_with_headers(
            &intel_tcb_info_url(&info.fmspc),
            MAX_INTEL_JSON_BYTES,
            deadline,
        )
        .await
        .unwrap();
        assert_eq!(status, http::StatusCode::OK);
        let chain = issuer_chain_from_headers(&headers, TCB_INFO_ISSUER_CHAIN_HEADER).unwrap();
        eprintln!(
            "TCB info: {} bytes, issuer chain of {} certificates",
            body.len(),
            chain.len()
        );
        assert_eq!(chain.len(), 2);

        let (dir, state) = tmp_state("tdx-live");
        let bundle = tdx_bundle(quote.clone());
        let out = collect(&bundle, &state, &CollectOptions::default()).await;
        for n in &out.notes {
            eprintln!("note: {n}");
        }
        assert_eq!(
            out.sources,
            [
                format!("TDX TCB info: downloaded {TCB_URL}"),
                format!("TDX QE identity: downloaded {QE_URL}"),
                format!("TDX PCK CRL: downloaded {PCK_CRL_URL}"),
                format!("Intel root CA CRL: downloaded {ROOT_CRL_URL}"),
            ]
        );
        let c = out.collateral.tdx.clone().unwrap();
        let now = crate::state::now_unix();
        let result = verify(&quote, &c, now);
        eprintln!("verifier at {}: {result:?}", format_utc(now));
        // The collateral is complete (any verdict but missing collateral).
        assert!(
            !result
                .as_ref()
                .is_err_and(|e| e.starts_with("missing collateral")),
            "{result:?}"
        );
        // A second run uses the cache.
        let again = collect(&bundle, &state, &CollectOptions::default()).await;
        assert!(
            again
                .sources
                .iter()
                .all(|s| s.contains(": cache (https://")),
            "{:?}",
            again.sources
        );
        assert_eq!(again.collateral.tdx, Some(c));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
