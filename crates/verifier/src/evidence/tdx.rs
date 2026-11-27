// SPDX-License-Identifier: Apache-2.0

//! Intel TDX DCAP quotes: format version 4 with a TD 1.0 report body and
//! an ECDSA P-256 attestation key, certified by Intel's TDX quoting
//! enclave (QE) through the PCK certificate chain (what Google Cloud C3
//! returns through configfs-tsm).
//!
//! [`verify_tdx_quote`] runs these checks in the order listed (the
//! letters are labels that other comments and the report format cite);
//! each failure is a [`VerifyError::Tdx`] FAIL,
//! except a missing pinned root or collateral item, which is
//! [`VerifyError::MissingCollateral`], so NOT CHECKED and never PASS:
//!
//! a. [`parse_quote`]: version 4 only, attestation key type 2, TEE type
//!    0x81, Intel's QE vendor ID, total length `0x27C + sig_data_len`
//!    exactly; signature data = signature (64) | attestation key (64) |
//!    certification data type 6 with a size that fills the rest exactly |
//!    QE report (384) | QE report signature (64) | QE authentication data
//!    (u16 length) | inner certification data type 5 with a size that fills
//!    the outer data exactly | PEM PCK chain (trailing NUL bytes only).
//! b. [`parse_pem_chain`]: one to four strict `CERTIFICATE` blocks, each
//!    parsed by the strict X.509 parser; the leaf's CN "Intel SGX PCK
//!    Certificate", P-256 key and end-entity key usage; then the chain
//!    leaf -> one intermediate -> a pinned Intel SGX root
//!    (`x509::build_chain`, validity at `now`), intermediate CN "Intel SGX
//!    PCK Platform CA" or "Intel SGX PCK Processor CA", ECDSA P-256 with
//!    SHA-256 throughout. A root embedded in the quote is never trusted.
//! d. [`parse_sgx_extension`]: the PCK leaf's SGX extension (OID
//!    1.2.840.113741.1.13.1): FMSPC, PCE-ID, the TCB (16 component SVNs,
//!    PCESVN, CPUSVN, which must equal the components). It is read with
//!    the leaf rules of b, before the chain is built.
//! e. QE report signature (raw `r||s`) by the PCK leaf key; QE report data
//!    `[0..32] == SHA-256(attestation key || QE authentication data)`,
//!    `[32..64]` zero.
//! f. Quote signature (raw `r||s`) over `quote[0..0x278]` by the
//!    attestation key (a valid P-256 point).
//! i. [`check_td_attributes`]: DEBUG (bit 0) clear, reserved bits (1..=27,
//!    29, 32..=62) clear, SEPT_VE_DISABLE (bit 28) set. REPORTDATA is
//!    compared with rd by the profile, not here.
//! g. QE identity: Intel's signature over the exact bytes of the
//!    `enclaveIdentity` value by the TCB signing certificate (chain to the
//!    PCK chain's pinned root, CN "Intel SGX TCB Signing"); id `TD_QE`,
//!    version 2, `issueDate <= now < nextUpdate`, `tcbEvaluationDataNumber`
//!    at least the effective minimum; masked MISCSELECT and ATTRIBUTES,
//!    MRSIGNER and ISVPRODID equal the QE report's; the QE's TCB level is
//!    the first with `isvsvn <= QE ISVSVN`.
//! h. TCB info: the same signature rule over the `tcbInfo` value; id
//!    `TDX`, version 3, `tcbType` 0 (the component-by-component level
//!    comparison below), FMSPC and PCE-ID equal the PCK certificate's, the
//!    validity window, the evaluation data number; a well-formed
//!    `tdxModule`; the platform TCB level (`platform_level`). The TDX
//!    module's reference is chosen as Intel's QVL does: when
//!    `TEE_TCB_SVN[1] == 0`, MRSIGNERSEAM and the masked SEAMATTRIBUTES
//!    must equal `tdxModule`'s; when `TEE_TCB_SVN[1] > 0`, they must equal
//!    those of the TDX module identity `TDX_<TEE_TCB_SVN[1]>` (not
//!    `tdxModule`'s), whose level is then selected (`module_level`).
//! c. CRLs: the Intel SGX Root CA CRL, signed by the pinned root, revokes
//!    neither the PCK intermediate nor a TCB signing certificate; the PCK
//!    CRL, issued and signed by the PCK intermediate, does not revoke the
//!    PCK leaf; both `thisUpdate <= now < nextUpdate`, version 2, ECDSA
//!    P-256/SHA-256, no critical extension, and an issuer certificate
//!    whose keyUsage, if present, includes cRLSign (RFC 5280 6.3.3 (f)).
//! h (end). Platform, TDX module and QE must all be `UpToDate`; any other
//!    status FAILs, naming every status and advisory ID.
//!
//! Missing inputs never mask a failure. Every check whose inputs are
//! present runs, in the order above; only a check that needs a missing
//! item (the pinned root, an Intel collateral item or its issuer chain) is
//! skipped. An item that is present but cannot be authenticated is still
//! read and checked: with no pinned root, the chain (b) is not built, but
//! the PCK leaf and the leaf's issuer in the quote (if there is one) must
//! be valid at `now`; a QE identity or TCB info whose issuer chain (or the
//! pinned root) is missing gets every check of g or h except Intel's
//! signature (size, UTF-8, the envelope with a 128-digit hex signature
//! that is a valid `r||s`, the typed fields, id, version, dates, the
//! evaluation data number, the comparisons with the quote) and its
//! statuses count in h (end); a CRL whose issuer is missing (no pinned
//! root; the PCK CRL also needs the verified PCK intermediate) gets every
//! check of c that needs only the CRL (its DER, version, signature
//! algorithm, dates and critical extensions), not its issuer, signature or
//! revocation entries. Without the TCB info, its check, its signer's
//! revocation and the platform and module statuses are skipped; likewise
//! for the QE identity and each CRL. The first failure is reported (so the
//! message is deterministic) and outranks anything missing;
//! [`VerifyError::MissingCollateral`] is returned only when no check
//! failed and something was missing. So a forged or debug quote, an
//! expired PCK certificate, a malformed or expired collateral item, a
//! revoked PCK certificate or a TCB that is not `UpToDate` FAILs even when
//! another input is missing.
//!
//! Intel's JSON is read permissively for fields this module does not use
//! and strictly for those it does (types, hex lengths, dates); a duplicate
//! key is refused. Every input is size-bounded.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use const_oid::ObjectIdentifier;
use der::{Decode, Encode, Tagged};
use p256::ecdsa::signature::Verifier;
use serde::Deserialize;
use serde_json::value::RawValue;
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq;
use vopenshell_protocol::Digest32;
use vopenshell_protocol::evidence::MAX_TDX_QUOTE_LEN;
use x509_cert::crl::CertificateList;

use crate::der_lite::{self, DerReader, tag};
use crate::error::VerifyError;
use crate::input::{SignedJson, TdxCollateral};
use crate::x509::{self, ParsedCert, oid};

/// The only supported quote format version.
pub const QUOTE_VERSION: u16 = 4;
/// Attestation key type: ECDSA P-256.
pub const ATT_KEY_TYPE_ECDSA_P256: u16 = 2;
/// TEE type: TDX.
pub const TEE_TYPE_TDX: u32 = 0x81;
/// Intel's quoting enclave vendor ID.
pub const INTEL_QE_VENDOR_ID: [u8; 16] = [
    0x93, 0x9a, 0x72, 0x33, 0xf7, 0x9c, 0x4c, 0xa9, 0x94, 0x0a, 0x0d, 0xb3, 0x95, 0x7f, 0x06, 0x07,
];
/// Quote header length.
pub const HEADER_LEN: usize = 48;
/// TD 1.0 report body length.
pub const TD_BODY_LEN: usize = 584;
/// The signed part of a quote: header and TD report body.
pub const SIGNED_LEN: usize = HEADER_LEN + TD_BODY_LEN;
/// Offset of the signature data (after its u32 length).
pub const SIG_DATA_OFFSET: usize = SIGNED_LEN + 4;
/// Length of an SGX report body (the QE report).
pub const QE_REPORT_LEN: usize = 384;
/// Offset of MRTD in a quote (header plus 136).
pub const MRTD_OFFSET: usize = HEADER_LEN + 136;
/// Offset of TD_ATTRIBUTES in a quote.
pub const TD_ATTRIBUTES_OFFSET: usize = HEADER_LEN + 120;
/// Offset of REPORTDATA in a quote.
pub const REPORT_DATA_OFFSET: usize = HEADER_LEN + 520;
/// Offset of TEE_TCB_SVN in a quote.
pub const TEE_TCB_SVN_OFFSET: usize = HEADER_LEN;

/// Certification data type: QE report certification data.
const CERT_DATA_QE_REPORT: u16 = 6;
/// Certification data type: PEM PCK certificate chain.
const CERT_DATA_PCK_CHAIN: u16 = 5;
/// Most PEM blocks accepted in the quote's PCK chain.
pub const MAX_PEM_BLOCKS: usize = 4;
/// Largest Intel JSON body (TCB info, QE identity) accepted.
pub const MAX_COLLATERAL_JSON_LEN: usize = 256 * 1024;
/// Largest CRL accepted.
pub const MAX_CRL_LEN: usize = 1024 * 1024;
/// Most certificates in a collateral issuer chain.
pub const MAX_ISSUER_CHAIN: usize = 3;

// The TD_ATTRIBUTES bits and their policy are defined once, in the protocol
// crate: the release manifest applies the policy to its host entries too.
pub use vopenshell_protocol::tdx::{
    TD_ATTR_DEBUG, TD_ATTR_KL, TD_ATTR_PERFMON, TD_ATTR_PKS, TD_ATTR_RESERVED,
    TD_ATTR_SEPT_VE_DISABLE,
};

/// The TCB status every component must have.
pub const UP_TO_DATE: &str = "UpToDate";

/// Common names Intel uses in the PCK and TCB signing chains.
pub mod cn {
    /// The PCK leaf.
    pub const PCK_LEAF: &str = "Intel SGX PCK Certificate";
    /// The PCK intermediate of platform-level certificates.
    pub const PCK_PLATFORM_CA: &str = "Intel SGX PCK Platform CA";
    /// The PCK intermediate of processor-level certificates.
    pub const PCK_PROCESSOR_CA: &str = "Intel SGX PCK Processor CA";
    /// The signer of TCB info and QE identity.
    pub const TCB_SIGNING: &str = "Intel SGX TCB Signing";
}

/// Object identifiers of the Intel SGX PCK extension.
pub mod sgx_oid {
    use const_oid::ObjectIdentifier as O;

    /// The SGX extension.
    pub const EXTENSION: O = O::new_unwrap("1.2.840.113741.1.13.1");
    /// PPID.
    pub const PPID: O = O::new_unwrap("1.2.840.113741.1.13.1.1");
    /// TCB (components, PCESVN, CPUSVN).
    pub const TCB: O = O::new_unwrap("1.2.840.113741.1.13.1.2");
    /// PCE-ID.
    pub const PCE_ID: O = O::new_unwrap("1.2.840.113741.1.13.1.3");
    /// FMSPC.
    pub const FMSPC: O = O::new_unwrap("1.2.840.113741.1.13.1.4");
    /// SGX type.
    pub const SGX_TYPE: O = O::new_unwrap("1.2.840.113741.1.13.1.5");
    /// Platform instance ID.
    pub const PLATFORM_INSTANCE_ID: O = O::new_unwrap("1.2.840.113741.1.13.1.6");
    /// Configuration.
    pub const CONFIGURATION: O = O::new_unwrap("1.2.840.113741.1.13.1.7");
}

/// The X.520 commonName attribute.
const CN_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.3");

fn tdx(e: impl Into<String>) -> VerifyError {
    VerifyError::Tdx(e.into())
}

// ---------------------------------------------------------------------------
// The quote.

/// The TD 1.0 report body of a quote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TdQuoteBody {
    /// TEE_TCB_SVN: `[0]` TDX module ISVSVN, `[1]` module major version,
    /// `[2]` TDX late microcode SVN.
    pub tee_tcb_svn: [u8; 16],
    /// MRSEAM (the TDX module measurement).
    pub mr_seam: [u8; 48],
    /// MRSIGNERSEAM (zero for Intel's module).
    pub mr_signer_seam: [u8; 48],
    /// SEAMATTRIBUTES (little-endian bytes as in the quote).
    pub seam_attributes: [u8; 8],
    /// TD_ATTRIBUTES.
    pub td_attributes: u64,
    /// XFAM.
    pub xfam: u64,
    /// MRTD: the initial TD contents (the virtual firmware).
    pub mr_td: [u8; 48],
    /// MRCONFIGID.
    pub mr_config_id: [u8; 48],
    /// MROWNER.
    pub mr_owner: [u8; 48],
    /// MROWNERCONFIG.
    pub mr_owner_config: [u8; 48],
    /// RTMR0 to RTMR3.
    pub rtmr: [[u8; 48]; 4],
    /// REPORTDATA (vopenshell's rd).
    pub report_data: [u8; 64],
}

/// The QE report (an SGX report body) certified by the PCK key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QeReport {
    /// The report as signed.
    pub raw: [u8; QE_REPORT_LEN],
    /// MISCSELECT (raw little-endian bytes).
    pub miscselect: [u8; 4],
    /// ATTRIBUTES.
    pub attributes: [u8; 16],
    /// MRENCLAVE.
    pub mr_enclave: [u8; 32],
    /// MRSIGNER.
    pub mr_signer: [u8; 32],
    /// ISVPRODID.
    pub isv_prod_id: u16,
    /// ISVSVN.
    pub isv_svn: u16,
    /// REPORTDATA.
    pub report_data: [u8; 64],
}

impl QeReport {
    fn parse(raw: [u8; QE_REPORT_LEN]) -> Self {
        let a = |o: usize, n: usize| &raw[o..o + n];
        Self {
            miscselect: a(0x10, 4).try_into().expect("4 bytes"),
            attributes: a(0x30, 16).try_into().expect("16 bytes"),
            mr_enclave: a(0x40, 32).try_into().expect("32 bytes"),
            mr_signer: a(0x80, 32).try_into().expect("32 bytes"),
            isv_prod_id: u16::from_le_bytes([raw[0x100], raw[0x101]]),
            isv_svn: u16::from_le_bytes([raw[0x102], raw[0x103]]),
            report_data: a(0x140, 64).try_into().expect("64 bytes"),
            raw,
        }
    }
}

/// A parsed version 4 TDX quote. Nothing in it is authenticated until
/// [`verify_tdx_quote`] succeeds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TdxQuote {
    /// Format version (4).
    pub version: u16,
    /// PCESVN of the header.
    pub pce_svn: u16,
    /// QESVN of the header.
    pub qe_svn: u16,
    /// The TD report body.
    pub body: TdQuoteBody,
    /// ECDSA signature (raw `r||s`) over `quote[0..0x278]`.
    pub signature: [u8; 64],
    /// The attestation key (raw `x||y`).
    pub attestation_key: [u8; 64],
    /// The QE report.
    pub qe_report: QeReport,
    /// ECDSA signature (raw `r||s`) over the QE report by the PCK key.
    pub qe_report_signature: [u8; 64],
    /// QE authentication data.
    pub qe_auth_data: Vec<u8>,
    /// The PEM PCK certificate chain as embedded.
    pub pck_chain_pem: Vec<u8>,
}

/// A little-endian reader over the quote.
struct Le<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Le<'a> {
    fn take(&mut self, n: usize, what: &str) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|&e| e <= self.data.len())
            .ok_or_else(|| format!("quote truncated in {what}"))?;
        let s = &self.data[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn array<const N: usize>(&mut self, what: &str) -> Result<[u8; N], String> {
        Ok(self.take(N, what)?.try_into().expect("length checked"))
    }

    fn u16(&mut self, what: &str) -> Result<u16, String> {
        Ok(u16::from_le_bytes(self.array(what)?))
    }

    fn u32(&mut self, what: &str) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.array(what)?))
    }

    fn u64(&mut self, what: &str) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.array(what)?))
    }

    fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }
}

/// Parses a version 4 TDX quote strictly (check a). Errors are
/// [`VerifyError::Tdx`].
pub fn parse_quote(raw: &[u8]) -> Result<TdxQuote, VerifyError> {
    parse_quote_inner(raw).map_err(tdx)
}

fn parse_quote_inner(raw: &[u8]) -> Result<TdxQuote, String> {
    if raw.len() > MAX_TDX_QUOTE_LEN {
        return Err(format!(
            "quote of {} bytes exceeds {MAX_TDX_QUOTE_LEN} bytes",
            raw.len()
        ));
    }
    if raw.len() < SIG_DATA_OFFSET {
        return Err(format!(
            "quote of {} bytes is shorter than its header and TD report body ({SIG_DATA_OFFSET} bytes)",
            raw.len()
        ));
    }
    let mut r = Le { data: raw, pos: 0 };
    let version = r.u16("version")?;
    if version != QUOTE_VERSION {
        return Err(format!(
            "quote version {version}; only version {QUOTE_VERSION} is supported"
        ));
    }
    let att_key_type = r.u16("attestation key type")?;
    if att_key_type != ATT_KEY_TYPE_ECDSA_P256 {
        return Err(format!(
            "attestation key type {att_key_type}, expected {ATT_KEY_TYPE_ECDSA_P256} (ECDSA P-256)"
        ));
    }
    let tee_type = r.u32("TEE type")?;
    if tee_type != TEE_TYPE_TDX {
        return Err(format!(
            "TEE type 0x{tee_type:x}, expected 0x{TEE_TYPE_TDX:x} (TDX)"
        ));
    }
    let pce_svn = r.u16("PCESVN")?;
    let qe_svn = r.u16("QESVN")?;
    let vendor: [u8; 16] = r.array("QE vendor ID")?;
    if vendor != INTEL_QE_VENDOR_ID {
        return Err(format!(
            "QE vendor ID {} is not Intel's",
            hex::encode(vendor)
        ));
    }
    r.take(20, "user data")?;
    let body = TdQuoteBody {
        tee_tcb_svn: r.array("TEE_TCB_SVN")?,
        mr_seam: r.array("MRSEAM")?,
        mr_signer_seam: r.array("MRSIGNERSEAM")?,
        seam_attributes: r.array("SEAMATTRIBUTES")?,
        td_attributes: r.u64("TD_ATTRIBUTES")?,
        xfam: r.u64("XFAM")?,
        mr_td: r.array("MRTD")?,
        mr_config_id: r.array("MRCONFIGID")?,
        mr_owner: r.array("MROWNER")?,
        mr_owner_config: r.array("MROWNERCONFIG")?,
        rtmr: [
            r.array("RTMR0")?,
            r.array("RTMR1")?,
            r.array("RTMR2")?,
            r.array("RTMR3")?,
        ],
        report_data: r.array("REPORTDATA")?,
    };
    debug_assert_eq!(r.pos, SIGNED_LEN);
    let sig_data_len = r.u32("signature data length")? as usize;
    let expected = SIG_DATA_OFFSET.saturating_add(sig_data_len);
    if raw.len() != expected {
        return Err(format!(
            "quote is {} bytes, but its signature data length ({sig_data_len}) gives {expected}",
            raw.len()
        ));
    }
    let signature = r.array("quote signature")?;
    let attestation_key = r.array("attestation key")?;
    let cert_type = r.u16("certification data type")?;
    if cert_type != CERT_DATA_QE_REPORT {
        return Err(format!(
            "certification data type {cert_type}, expected {CERT_DATA_QE_REPORT} (QE report certification data)"
        ));
    }
    let cert_size = r.u32("certification data size")? as usize;
    if cert_size != r.remaining() {
        return Err(format!(
            "certification data size {cert_size} does not fill the signature data ({} bytes left)",
            r.remaining()
        ));
    }
    let qe_report = QeReport::parse(r.array("QE report")?);
    let qe_report_signature = r.array("QE report signature")?;
    let auth_len = r.u16("QE authentication data length")? as usize;
    let qe_auth_data = r.take(auth_len, "QE authentication data")?.to_vec();
    let inner_type = r.u16("inner certification data type")?;
    if inner_type != CERT_DATA_PCK_CHAIN {
        return Err(format!(
            "inner certification data type {inner_type}, expected {CERT_DATA_PCK_CHAIN} (PEM PCK certificate chain)"
        ));
    }
    let inner_size = r.u32("inner certification data size")? as usize;
    if inner_size != r.remaining() {
        return Err(format!(
            "inner certification data size {inner_size} does not fill the certification data ({} bytes left)",
            r.remaining()
        ));
    }
    let pck_chain_pem = r.take(inner_size, "PCK certificate chain")?.to_vec();
    Ok(TdxQuote {
        version,
        pce_svn,
        qe_svn,
        body,
        signature,
        attestation_key,
        qe_report,
        qe_report_signature,
        qe_auth_data,
        pck_chain_pem,
    })
}

/// Parses the PEM PCK chain of a quote (check b): one to
/// [`MAX_PEM_BLOCKS`] `CERTIFICATE` blocks, each a `-----BEGIN
/// CERTIFICATE-----` line, base64 lines (strict, canonical padding) and an
/// `-----END CERTIFICATE-----` line, separated by line breaks (LF or CRLF)
/// only, followed by nothing but NUL bytes. Returns the DER of each block
/// in order. This is attacker-controlled input: every error is a FAIL.
pub fn parse_pem_chain(data: &[u8]) -> Result<Vec<Vec<u8>>, VerifyError> {
    parse_pem_chain_inner(data).map_err(|e| tdx(format!("PCK certificate chain: {e}")))
}

fn parse_pem_chain_inner(data: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    const BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
    const END: &[u8] = b"-----END CERTIFICATE-----";
    let end = data.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
    let text = &data[..end];
    if let Some(b) = text
        .iter()
        .find(|&&b| !(b == b'\n' || b == b'\r' || (0x20..0x7f).contains(&b)))
    {
        return Err(format!("invalid byte 0x{b:02x}"));
    }
    // A line break (LF or CRLF) at `pos`, returning its length.
    let line_break = |pos: usize| -> Option<usize> {
        match text.get(pos..) {
            Some([b'\n', ..]) => Some(1),
            Some([b'\r', b'\n', ..]) => Some(2),
            _ => None,
        }
    };
    let mut out = Vec::new();
    let mut pos = 0;
    loop {
        while let Some(n) = line_break(pos) {
            pos += n;
        }
        if pos == text.len() {
            break;
        }
        if out.len() == MAX_PEM_BLOCKS {
            return Err(format!("more than {MAX_PEM_BLOCKS} certificates"));
        }
        if !text[pos..].starts_with(BEGIN) {
            return Err("expected -----BEGIN CERTIFICATE-----".into());
        }
        pos += BEGIN.len();
        pos += line_break(pos).ok_or("no line break after the BEGIN line")?;
        let mut b64 = Vec::new();
        loop {
            if text[pos..].starts_with(END) {
                pos += END.len();
                break;
            }
            let line_end = text[pos..]
                .iter()
                .position(|&b| b == b'\n' || b == b'\r')
                .map(|i| pos + i)
                .ok_or("missing -----END CERTIFICATE-----")?;
            let line = &text[pos..line_end];
            if line.is_empty() {
                return Err("empty line in a certificate".into());
            }
            if let Some(c) = line
                .iter()
                .find(|&&c| !(c.is_ascii_alphanumeric() || c == b'+' || c == b'/' || c == b'='))
            {
                return Err(format!("invalid character {:?} in base64", *c as char));
            }
            b64.extend_from_slice(line);
            pos = line_end + line_break(line_end).ok_or("bare carriage return")?;
        }
        if pos != text.len() && line_break(pos).is_none() {
            return Err("no line break after the END line".into());
        }
        let der = STANDARD
            .decode(&b64)
            .map_err(|e| format!("certificate {}: bad base64: {e}", out.len() + 1))?;
        if der.is_empty() {
            return Err(format!("certificate {} is empty", out.len() + 1));
        }
        out.push(der);
    }
    if out.is_empty() {
        return Err("no certificate".into());
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Certificates.

/// The single common name of a certificate's subject.
fn common_name(cert: &ParsedCert) -> Result<String, String> {
    let mut found = Vec::new();
    for rdn in cert.cert.tbs_certificate.subject.0.iter() {
        for atv in rdn.0.iter() {
            if atv.oid != CN_OID {
                continue;
            }
            match atv.value.tag() {
                der::Tag::Utf8String | der::Tag::PrintableString => {
                    found.push(
                        String::from_utf8(atv.value.value().to_vec())
                            .map_err(|_| format!("{}: CN is not UTF-8", cert.subject()))?,
                    );
                }
                t => return Err(format!("{}: CN has type {t}", cert.subject())),
            }
        }
    }
    match found.as_slice() {
        [one] => Ok(one.clone()),
        _ => Err(format!(
            "{}: expected exactly one CN, found {}",
            cert.subject(),
            found.len()
        )),
    }
}

/// Requires `cert`'s CN to be one of `allowed`.
fn require_cn(cert: &ParsedCert, allowed: &[&str], role: &str) -> Result<String, String> {
    let name = common_name(cert)?;
    if allowed.contains(&name.as_str()) {
        Ok(name)
    } else {
        Err(format!(
            "{role} has CN {name:?}, expected {}",
            allowed.join(" or ")
        ))
    }
}

/// Requires ECDSA with SHA-256 as the certificate's signature algorithm
/// and a P-256 subject key.
fn require_p256(cert: &ParsedCert, role: &str) -> Result<p256::ecdsa::VerifyingKey, String> {
    if cert.cert.signature_algorithm.oid != oid::ECDSA_SHA256 {
        return Err(format!(
            "{role} is signed with {}, expected ecdsa-with-SHA256",
            cert.cert.signature_algorithm.oid
        ));
    }
    x509::p256_key(cert.spki()).map_err(|e| format!("{role}: {e}"))
}

/// Requires an end-entity signing certificate: not a CA, and a keyUsage,
/// if present, that includes digitalSignature.
fn require_signer(cert: &ParsedCert, role: &str) -> Result<(), String> {
    if cert.basic_constraints()?.is_some_and(|bc| bc.ca) {
        return Err(format!("{role} is a CA certificate"));
    }
    if cert.key_usage()?.is_some_and(|ku| !ku.digital_signature()) {
        return Err(format!("{role}: keyUsage lacks digitalSignature"));
    }
    Ok(())
}

/// Which PCK intermediate issued the PCK certificate (the `ca` parameter of
/// Intel's PCK CRL endpoint).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PckCa {
    /// "Intel SGX PCK Platform CA".
    Platform,
    /// "Intel SGX PCK Processor CA".
    Processor,
}

impl PckCa {
    /// `platform` or `processor`.
    pub fn pcs_name(self) -> &'static str {
        match self {
            PckCa::Platform => "platform",
            PckCa::Processor => "processor",
        }
    }

    /// The CA's common name.
    pub fn common_name(self) -> &'static str {
        match self {
            PckCa::Platform => cn::PCK_PLATFORM_CA,
            PckCa::Processor => cn::PCK_PROCESSOR_CA,
        }
    }

    fn from_cn(name: &str) -> Option<PckCa> {
        match name {
            cn::PCK_PLATFORM_CA => Some(PckCa::Platform),
            cn::PCK_PROCESSOR_CA => Some(PckCa::Processor),
            _ => None,
        }
    }
}

/// The fields of the PCK leaf's SGX extension that this module uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SgxExtension {
    /// FMSPC (family, model, stepping, platform type, customized SKU).
    pub fmspc: [u8; 6],
    /// PCE-ID.
    pub pce_id: [u8; 2],
    /// The 16 SGX TCB component SVNs (equal to CPUSVN).
    pub tcb_components: [u8; 16],
    /// PCESVN.
    pub pce_svn: u16,
    /// CPUSVN.
    pub cpu_svn: [u8; 16],
}

fn octets<const N: usize>(v: der_lite::Tlv<'_>, what: &str) -> Result<[u8; N], String> {
    if v.tag != tag::OCTET_STRING {
        return Err(format!("{what}: expected an OCTET STRING"));
    }
    v.value
        .try_into()
        .map_err(|_| format!("{what}: {} bytes, expected {N}", v.value.len()))
}

fn small_uint(v: der_lite::Tlv<'_>, max: u64, what: &str) -> Result<u64, String> {
    if v.tag != tag::INTEGER {
        return Err(format!("{what}: expected an INTEGER"));
    }
    let n = der_lite::uint_u64(v.value, what)?;
    if n > max {
        return Err(format!("{what}: {n} exceeds {max}"));
    }
    Ok(n)
}

/// The arc after `parent` if `child` is `parent.<n>`.
fn child_arc(child: &[u8], parent: &ObjectIdentifier) -> Option<u8> {
    let p = parent.as_bytes();
    match child.strip_prefix(p) {
        Some([n]) if *n < 0x80 => Some(*n),
        _ => None,
    }
}

/// Parses the SGX extension value (check d): a SEQUENCE of (OID, value)
/// entries, each OID at most once. TCB, PCE-ID and FMSPC are required; the
/// other known entries are type-checked; unknown entries are ignored. The
/// TCB holds exactly the 16 component SVNs (INTEGER 0..=255), PCESVN
/// (INTEGER 0..=65535) and CPUSVN (16 bytes, equal to the components).
pub fn parse_sgx_extension(value: &[u8]) -> Result<SgxExtension, VerifyError> {
    parse_sgx_extension_inner(value).map_err(|e| tdx(format!("PCK SGX extension: {e}")))
}

fn parse_sgx_extension_inner(value: &[u8]) -> Result<SgxExtension, String> {
    let seq = der_lite::single(value, tag::SEQUENCE, "SGX extension")?;
    let mut r = DerReader::new(seq.value);
    let mut seen: Vec<&[u8]> = Vec::new();
    let (mut fmspc, mut pce_id, mut tcb) = (None, None, None);
    while !r.is_empty() {
        let entry = r.expect(tag::SEQUENCE, "SGX extension entry")?;
        let mut e = DerReader::new(entry.value);
        let id = e.expect(tag::OID, "SGX extension entry OID")?;
        let v = e.read()?;
        e.finish("SGX extension entry")?;
        if seen.contains(&id.value) {
            return Err(format!("duplicate entry {}", oid_text(id.value)));
        }
        seen.push(id.value);
        match child_arc(id.value, &sgx_oid::EXTENSION) {
            Some(1) => {
                octets::<16>(v, "PPID")?;
            }
            Some(2) => tcb = Some(parse_tcb(v)?),
            Some(3) => pce_id = Some(octets::<2>(v, "PCE-ID")?),
            Some(4) => fmspc = Some(octets::<6>(v, "FMSPC")?),
            Some(5) => {
                if v.tag != tag::ENUMERATED {
                    return Err("SGX type: expected an ENUMERATED".into());
                }
                der_lite::uint_u64(v.value, "SGX type")?;
            }
            Some(6) => {
                octets::<16>(v, "platform instance ID")?;
            }
            Some(7) if v.tag != tag::SEQUENCE => {
                return Err("configuration: expected a SEQUENCE".into());
            }
            _ => {}
        }
    }
    let (tcb_components, pce_svn, cpu_svn) = tcb.ok_or("no TCB entry")?;
    Ok(SgxExtension {
        fmspc: fmspc.ok_or("no FMSPC entry")?,
        pce_id: pce_id.ok_or("no PCE-ID entry")?,
        tcb_components,
        pce_svn,
        cpu_svn,
    })
}

fn oid_text(bytes: &[u8]) -> String {
    ObjectIdentifier::from_bytes(bytes).map_or_else(|_| hex::encode(bytes), |o| o.to_string())
}

/// The TCB entry: (components, PCESVN, CPUSVN).
fn parse_tcb(v: der_lite::Tlv<'_>) -> Result<([u8; 16], u16, [u8; 16]), String> {
    if v.tag != tag::SEQUENCE {
        return Err("TCB: expected a SEQUENCE".into());
    }
    let mut r = DerReader::new(v.value);
    let mut comps: [Option<u8>; 16] = [None; 16];
    let (mut pce_svn, mut cpu_svn) = (None, None);
    while !r.is_empty() {
        let entry = r.expect(tag::SEQUENCE, "TCB entry")?;
        let mut e = DerReader::new(entry.value);
        let id = e.expect(tag::OID, "TCB entry OID")?;
        let val = e.read()?;
        e.finish("TCB entry")?;
        match child_arc(id.value, &sgx_oid::TCB) {
            Some(n @ 1..=16) => {
                let slot = &mut comps[usize::from(n - 1)];
                if slot.is_some() {
                    return Err(format!("duplicate TCB component {n}"));
                }
                *slot = Some(small_uint(val, 255, &format!("TCB component {n}"))? as u8);
            }
            Some(17) => {
                if pce_svn.is_some() {
                    return Err("duplicate PCESVN".into());
                }
                pce_svn = Some(small_uint(val, u64::from(u16::MAX), "PCESVN")? as u16);
            }
            Some(18) => {
                if cpu_svn.is_some() {
                    return Err("duplicate CPUSVN".into());
                }
                cpu_svn = Some(octets::<16>(val, "CPUSVN")?);
            }
            _ => return Err(format!("unexpected TCB entry {}", oid_text(id.value))),
        }
    }
    let mut components = [0u8; 16];
    for (i, c) in comps.iter().enumerate() {
        components[i] = c.ok_or_else(|| format!("TCB component {} missing", i + 1))?;
    }
    let cpu_svn = cpu_svn.ok_or("CPUSVN missing")?;
    if cpu_svn != components {
        return Err(format!(
            "CPUSVN {} differs from the TCB components {}",
            hex::encode(cpu_svn),
            hex::encode(components)
        ));
    }
    Ok((components, pce_svn.ok_or("PCESVN missing")?, cpu_svn))
}

/// The verified PCK chain.
struct PckChain {
    leaf: ParsedCert,
    intermediate: ParsedCert,
    root: ParsedCert,
    ca: PckCa,
    ext: SgxExtension,
    chain_sha256: Vec<Digest32>,
}

/// Why the checks that need a pinned root were skipped.
const NO_PINNED_ROOT: &str = "no pinned Intel SGX Root CA";

/// Parses the pinned roots; `None` if none is pinned (the checks that need
/// one are then skipped and the result is at best MissingCollateral).
fn pinned_roots(roots_der: &[Vec<u8>]) -> Result<Option<Vec<ParsedCert>>, VerifyError> {
    if roots_der.is_empty() {
        return Ok(None);
    }
    let ders: Vec<&[u8]> = roots_der.iter().map(Vec::as_slice).collect();
    x509::parse_all(&ders, "pinned Intel SGX root")
        .map(Some)
        .map_err(tdx)
}

/// The certificate of `path` (SHA-256 list from `build_chain`) at `index`.
fn cert_at<'a>(
    path: &[Digest32],
    index: usize,
    pool: impl IntoIterator<Item = &'a ParsedCert>,
) -> Result<&'a ParsedCert, String> {
    let h = path.get(index).ok_or("chain too short")?;
    pool.into_iter()
        .find(|c| &c.sha256 == h)
        .ok_or_else(|| "chain certificate not found".to_string())
}

/// The quote's PCK certificates as embedded, with the leaf checked on its
/// own (not yet chained to a root).
struct PckLeaf {
    leaf: ParsedCert,
    rest: Vec<ParsedCert>,
    ext: SgxExtension,
}

/// Checks b (the leaf's part) and d, which need only the quote: the PEM
/// chain parses, the leaf has the PCK CN, a P-256 key, an end-entity key
/// usage and a valid SGX extension.
fn parse_pck_leaf(quote: &TdxQuote) -> Result<PckLeaf, String> {
    let ders = parse_pem_chain_inner(&quote.pck_chain_pem)
        .map_err(|e| format!("PCK certificate chain: {e}"))?;
    let refs: Vec<&[u8]> = ders.iter().map(Vec::as_slice).collect();
    let certs = x509::parse_all(&refs, "PCK certificate chain")?;
    let leaf = certs[0].clone();
    let rest: Vec<ParsedCert> = certs[1..].to_vec();
    require_cn(&leaf, &[cn::PCK_LEAF], "PCK leaf")?;
    require_p256(&leaf, "PCK leaf")?;
    require_signer(&leaf, "the PCK leaf")?;
    let ext_value = leaf
        .extension(&sgx_oid::EXTENSION)
        .ok_or("the PCK leaf has no SGX extension")?;
    let ext = parse_sgx_extension_inner(ext_value.extn_value.as_bytes())
        .map_err(|e| format!("PCK SGX extension: {e}"))?;
    Ok(PckLeaf { leaf, rest, ext })
}

/// Check b (the chain's part): the leaf -> one PCK CA -> a pinned root.
fn verify_pck_chain(
    pck: &PckLeaf,
    roots: &[ParsedCert],
    now_unix: u64,
) -> Result<PckChain, String> {
    let path = x509::build_chain(&pck.leaf, &pck.rest, roots, now_unix, 1)
        .map_err(|e| format!("PCK certificate chain: {e}"))?;
    if path.len() != 3 {
        return Err(format!(
            "PCK certificate chain has {} certificates, expected leaf, PCK CA and root",
            path.len()
        ));
    }
    let intermediate = cert_at(&path, 1, &pck.rest)?.clone();
    let root = cert_at(&path, 2, roots)?.clone();
    let ca_name = require_cn(
        &intermediate,
        &[cn::PCK_PLATFORM_CA, cn::PCK_PROCESSOR_CA],
        "PCK intermediate",
    )?;
    let ca = PckCa::from_cn(&ca_name).expect("CN checked");
    require_p256(&intermediate, "PCK intermediate")?;
    Ok(PckChain {
        leaf: pck.leaf.clone(),
        intermediate,
        root,
        ca,
        ext: pck.ext.clone(),
        chain_sha256: path,
    })
}

/// Check b without a pinned root, which needs only the quote: the
/// validity windows at `now` of the PCK leaf and, if the quote carries
/// one, of the leaf's issuer (a certificate whose subject is the leaf's
/// issuer; with several, at least one must be valid). Messages as
/// [`verify_pck_chain`]'s.
fn check_pck_validity(pck: &PckLeaf, now_unix: u64) -> Result<(), String> {
    let chain = |e: String| format!("PCK certificate chain: {e}");
    x509::check_validity(&pck.leaf, now_unix).map_err(chain)?;
    let issuer = &pck.leaf.cert.tbs_certificate.issuer;
    let candidates: Vec<&ParsedCert> = pck
        .rest
        .iter()
        .filter(|c| &c.cert.tbs_certificate.subject == issuer)
        .collect();
    let mut errors: Vec<String> = Vec::new();
    for c in &candidates {
        match x509::check_validity(c, now_unix) {
            Ok(()) => return Ok(()),
            Err(e) => errors.push(e),
        }
    }
    if errors.is_empty() {
        return Ok(());
    }
    errors.dedup();
    Err(chain(errors.join("; ")))
}

/// FMSPC and PCK CA type of a quote, read without verifying anything: for
/// building Intel PCS collateral URLs only (the collateral is then checked
/// against the verified quote).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PckInfo {
    /// FMSPC from the PCK leaf.
    pub fmspc: [u8; 6],
    /// The PCK intermediate (from its CN).
    pub ca: PckCa,
}

impl PckInfo {
    /// FMSPC as 12 lowercase hex digits.
    pub fn fmspc_hex(&self) -> String {
        hex::encode(self.fmspc)
    }
}

/// Reads [`PckInfo`] from an unverified quote: the strict quote and PEM
/// parsers, the leaf's SGX extension and the CN of the certificate that
/// issued the leaf (by name). Errors are [`VerifyError::Tdx`].
pub fn quote_pck_info(raw: &[u8]) -> Result<PckInfo, VerifyError> {
    let quote = parse_quote(raw)?;
    let ders = parse_pem_chain(&quote.pck_chain_pem)?;
    let refs: Vec<&[u8]> = ders.iter().map(Vec::as_slice).collect();
    let certs = x509::parse_all(&refs, "PCK certificate chain").map_err(tdx)?;
    let leaf = &certs[0];
    let ext = leaf
        .extension(&sgx_oid::EXTENSION)
        .ok_or_else(|| tdx("the PCK leaf has no SGX extension"))?;
    let ext = parse_sgx_extension(ext.extn_value.as_bytes())?;
    let issuer = certs[1..]
        .iter()
        .find(|c| c.cert.tbs_certificate.subject == leaf.cert.tbs_certificate.issuer)
        .ok_or_else(|| tdx("the PCK chain lacks the leaf's issuer"))?;
    let name = common_name(issuer).map_err(tdx)?;
    let ca =
        PckCa::from_cn(&name).ok_or_else(|| tdx(format!("PCK intermediate has CN {name:?}")))?;
    Ok(PckInfo {
        fmspc: ext.fmspc,
        ca,
    })
}

// ---------------------------------------------------------------------------
// Signatures.

fn raw_signature(bytes: &[u8; 64], what: &str) -> Result<p256::ecdsa::Signature, String> {
    p256::ecdsa::Signature::from_slice(bytes)
        .map_err(|_| format!("{what}: invalid ECDSA signature"))
}

/// Check e: the QE report is signed by the PCK leaf key and binds the
/// attestation key and the QE authentication data.
fn verify_qe_report(quote: &TdxQuote, pck_leaf: &ParsedCert) -> Result<(), String> {
    let key = x509::p256_key(pck_leaf.spki()).map_err(|e| format!("PCK leaf: {e}"))?;
    let sig = raw_signature(&quote.qe_report_signature, "QE report signature")?;
    key.verify(&quote.qe_report.raw, &sig)
        .map_err(|_| "the QE report signature does not verify with the PCK key".to_string())?;
    let mut h = Sha256::new();
    h.update(quote.attestation_key);
    h.update(&quote.qe_auth_data);
    let want: [u8; 32] = h.finalize().into();
    let rd = &quote.qe_report.report_data;
    if !bool::from(rd[..32].ct_eq(&want)) {
        return Err(
            "QE report data does not bind the attestation key and QE authentication data".into(),
        );
    }
    if rd[32..].iter().any(|&b| b != 0) {
        return Err("QE report data bytes 32..64 are not zero".into());
    }
    Ok(())
}

/// Check f: the quote is signed by the attestation key.
fn verify_quote_signature(raw: &[u8], quote: &TdxQuote) -> Result<(), String> {
    let mut point = [0u8; 65];
    point[0] = 0x04;
    point[1..].copy_from_slice(&quote.attestation_key);
    let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&point)
        .map_err(|_| "the attestation key is not a valid P-256 point".to_string())?;
    let sig = raw_signature(&quote.signature, "quote signature")?;
    key.verify(&raw[..SIGNED_LEN], &sig)
        .map_err(|_| "the quote signature does not verify with the attestation key".to_string())
}

/// Check i: the TD attributes policy
/// ([`vopenshell_protocol::tdx::check_td_attributes`]).
pub fn check_td_attributes(attributes: u64) -> Result<(), VerifyError> {
    vopenshell_protocol::tdx::check_td_attributes(attributes).map_err(tdx)
}

/// TD_ATTRIBUTES as hex with the names of the bits set.
pub fn td_attributes_text(attributes: u64) -> String {
    let names: Vec<&str> = [
        (TD_ATTR_DEBUG, "DEBUG"),
        (TD_ATTR_SEPT_VE_DISABLE, "SEPT_VE_DISABLE"),
        (TD_ATTR_PKS, "PKS"),
        (TD_ATTR_KL, "KL"),
        (TD_ATTR_PERFMON, "PERFMON"),
    ]
    .into_iter()
    .filter(|(bit, _)| attributes & bit != 0)
    .map(|(_, n)| n)
    .collect();
    format!("0x{attributes:016x} ({})", names.join(", "))
}

// ---------------------------------------------------------------------------
// CRLs.

/// A strictly parsed CRL with its signed bytes.
struct Crl {
    list: CertificateList,
    tbs_raw: Vec<u8>,
}

fn parse_crl(der: &[u8], what: &str) -> Result<Crl, String> {
    if der.len() > MAX_CRL_LEN {
        return Err(format!(
            "{what} of {} bytes exceeds {MAX_CRL_LEN} bytes",
            der.len()
        ));
    }
    let list = CertificateList::from_der(der).map_err(|e| format!("{what} does not parse: {e}"))?;
    let tbs_raw = der_lite::raw_tbs_cert_list(der)
        .map_err(|e| format!("{what}: {e}"))?
        .to_vec();
    let reencoded = list
        .tbs_cert_list
        .to_der()
        .map_err(|e| format!("{what} does not re-encode: {e}"))?;
    if reencoded != tbs_raw {
        return Err(format!("{what} is not DER-encoded"));
    }
    if list.signature_algorithm != list.tbs_cert_list.signature {
        return Err(format!("{what}: signature algorithms disagree"));
    }
    Ok(Crl { list, tbs_raw })
}

/// Check c for one CRL: version 2, issued and signed by `issuer` with
/// ECDSA P-256/SHA-256, an issuer whose keyUsage (if present) allows CRL
/// signing, `thisUpdate <= now < nextUpdate`, no critical extension, and
/// none of `certs` revoked. Without its issuer (no pinned root, or no
/// verified PCK intermediate) only what needs the CRL alone is checked,
/// in the same order: its version, signature algorithm, dates and
/// critical extensions; not its issuer, signature or revocation entries.
fn check_crl(
    crl: &Crl,
    issuer: Option<&ParsedCert>,
    now_unix: u64,
    what: &str,
    certs: &[&ParsedCert],
) -> Result<(), String> {
    let tbs = &crl.list.tbs_cert_list;
    if tbs.version != x509_cert::Version::V2 {
        return Err(format!("{what} is not a version 2 CRL"));
    }
    if let Some(issuer) = issuer {
        if tbs.issuer != issuer.cert.tbs_certificate.subject {
            return Err(format!(
                "{what} is issued by {}, not by {}",
                tbs.issuer,
                issuer.subject()
            ));
        }
        // RFC 5280 6.3.3 (f): a key usage extension in the CRL issuer's
        // certificate must include cRLSign.
        if issuer.key_usage()?.is_some_and(|ku| !ku.crl_sign()) {
            return Err(format!(
                "{what}: its issuer {} has a keyUsage without cRLSign",
                issuer.subject()
            ));
        }
    }
    if crl.list.signature_algorithm.oid != oid::ECDSA_SHA256 {
        return Err(format!(
            "{what} is signed with {}, expected ecdsa-with-SHA256",
            crl.list.signature_algorithm.oid
        ));
    }
    let sig = crl
        .list
        .signature
        .as_bytes()
        .ok_or_else(|| format!("{what}: signature bit string has unused bits"))?;
    if let Some(issuer) = issuer {
        x509::verify_with_spki(
            &crl.tbs_raw,
            &crl.list.signature_algorithm,
            sig,
            issuer.spki(),
        )
        .map_err(|e| format!("{what} signed by {}: {e}", issuer.subject()))?;
    }
    let this_update = tbs.this_update.to_unix_duration().as_secs();
    let next_update = tbs
        .next_update
        .ok_or_else(|| format!("{what} has no nextUpdate"))?
        .to_unix_duration()
        .as_secs();
    if now_unix < this_update {
        return Err(format!(
            "{what} is not valid before {this_update} (now {now_unix})"
        ));
    }
    if now_unix >= next_update {
        return Err(format!(
            "{what} expired at its nextUpdate {next_update} (now {now_unix})"
        ));
    }
    if tbs
        .crl_extensions
        .as_ref()
        .is_some_and(|exts| exts.iter().any(|e| e.critical))
    {
        return Err(format!("{what} has a critical extension"));
    }
    for entry in tbs.revoked_certificates.iter().flatten() {
        if entry
            .crl_entry_extensions
            .as_ref()
            .is_some_and(|exts| exts.iter().any(|e| e.critical))
        {
            return Err(format!("{what} has an entry with a critical extension"));
        }
        if issuer.is_none() {
            continue;
        }
        for c in certs {
            if entry.serial_number == c.cert.tbs_certificate.serial_number {
                return Err(format!(
                    "{} (serial {}) is revoked by the {what}",
                    c.subject(),
                    c.cert.tbs_certificate.serial_number
                ));
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Intel's signed JSON collateral.

/// `{"tcbInfo": <signed value>, "signature": "<hex>"}`. A duplicate key is
/// refused (serde's derive), other keys are ignored.
#[derive(Deserialize)]
struct TcbInfoEnvelope<'a> {
    #[serde(rename = "tcbInfo", borrow)]
    body: &'a RawValue,
    signature: String,
}

/// `{"enclaveIdentity": <signed value>, "signature": "<hex>"}`.
#[derive(Deserialize)]
struct QeIdentityEnvelope<'a> {
    #[serde(rename = "enclaveIdentity", borrow)]
    body: &'a RawValue,
    signature: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TcbInfoJson {
    id: String,
    version: u32,
    issue_date: String,
    next_update: String,
    fmspc: String,
    pce_id: String,
    /// How TCB levels are composed and compared; only type 0 (component
    /// by component, as [`platform_level`] does) is defined.
    tcb_type: u32,
    tcb_evaluation_data_number: u32,
    tdx_module: TdxModuleJson,
    #[serde(default)]
    tdx_module_identities: Vec<TdxModuleIdentityJson>,
    tcb_levels: Vec<TcbLevelJson>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TdxModuleJson {
    mrsigner: String,
    attributes: String,
    attributes_mask: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TdxModuleIdentityJson {
    id: String,
    mrsigner: String,
    attributes: String,
    attributes_mask: String,
    tcb_levels: Vec<IsvTcbLevelJson>,
}

/// A TCB level keyed by one ISVSVN (TDX module identities, QE identity).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct IsvTcbLevelJson {
    tcb: IsvSvnJson,
    tcb_status: String,
    #[serde(default, rename = "advisoryIDs")]
    advisory_ids: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct IsvSvnJson {
    isvsvn: u16,
}

/// A platform TCB level of a TDX TCB info.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TcbLevelJson {
    tcb: TdxTcbJson,
    tcb_status: String,
    #[serde(default, rename = "advisoryIDs")]
    advisory_ids: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct TdxTcbJson {
    sgxtcbcomponents: Vec<SvnJson>,
    pcesvn: u16,
    tdxtcbcomponents: Vec<SvnJson>,
}

#[derive(Debug, Clone, Copy, Deserialize)]
struct SvnJson {
    svn: u8,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct QeIdentityJson {
    id: String,
    version: u32,
    issue_date: String,
    next_update: String,
    tcb_evaluation_data_number: u32,
    miscselect: String,
    miscselect_mask: String,
    attributes: String,
    attributes_mask: String,
    mrsigner: String,
    isvprodid: u16,
    tcb_levels: Vec<IsvTcbLevelJson>,
}

/// Decodes exactly `N` bytes of hex (either case).
fn hex_exact<const N: usize>(s: &str, what: &str) -> Result<[u8; N], String> {
    if s.len() != 2 * N {
        return Err(format!(
            "{what}: {} hex digits, expected {}",
            s.len(),
            2 * N
        ));
    }
    let mut out = [0u8; N];
    hex::decode_to_slice(s, &mut out).map_err(|_| format!("{what}: not hex"))?;
    Ok(out)
}

/// Parses Intel's `YYYY-MM-DDThh:mm:ssZ` (UTC) into unix seconds.
fn parse_time(s: &str, what: &str) -> Result<u64, String> {
    let b = s.as_bytes();
    let bad = || format!("{what}: {s:?} is not YYYY-MM-DDThh:mm:ssZ");
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return Err(bad());
    }
    let num = |r: std::ops::Range<usize>| -> Result<u16, String> {
        let d = &b[r];
        if !d.iter().all(u8::is_ascii_digit) {
            return Err(bad());
        }
        Ok(d.iter().fold(0u16, |a, c| a * 10 + u16::from(c - b'0')))
    };
    let dt = der::DateTime::new(
        num(0..4)?,
        num(5..7)? as u8,
        num(8..10)? as u8,
        num(11..13)? as u8,
        num(14..16)? as u8,
        num(17..19)? as u8,
    )
    .map_err(|_| bad())?;
    Ok(dt.unix_duration().as_secs())
}

/// `issueDate <= now < nextUpdate`.
fn check_window(issue: &str, next: &str, now_unix: u64, what: &str) -> Result<(), String> {
    let issue_t = parse_time(issue, &format!("{what} issueDate"))?;
    let next_t = parse_time(next, &format!("{what} nextUpdate"))?;
    if now_unix < issue_t {
        return Err(format!("{what} is issued in the future ({issue})"));
    }
    if now_unix >= next_t {
        return Err(format!("{what} expired at its nextUpdate {next}"));
    }
    Ok(())
}

/// Verifies Intel's signature over `raw` (the exact bytes of the signed
/// JSON value) with the TCB signing certificate of `chain` (leaf first),
/// which must chain directly to `root`. Returns the signing certificate
/// and the chain's SHA-256 list.
fn verify_intel_signature(
    raw: &str,
    signature_hex: &str,
    chain: &[Vec<u8>],
    root: &ParsedCert,
    now_unix: u64,
    what: &str,
) -> Result<(ParsedCert, Vec<Digest32>), VerifyError> {
    if chain.is_empty() {
        return Err(VerifyError::MissingCollateral(format!(
            "{what} issuer chain"
        )));
    }
    let inner = || -> Result<(ParsedCert, Vec<Digest32>), String> {
        if chain.len() > MAX_ISSUER_CHAIN {
            return Err(format!(
                "{what} issuer chain has {} certificates (at most {MAX_ISSUER_CHAIN})",
                chain.len()
            ));
        }
        let refs: Vec<&[u8]> = chain.iter().map(Vec::as_slice).collect();
        let certs = x509::parse_all(&refs, &format!("{what} issuer chain"))?;
        let signer = certs[0].clone();
        let path = x509::build_chain(
            &signer,
            &certs[1..],
            std::slice::from_ref(root),
            now_unix,
            0,
        )
        .map_err(|e| format!("{what} issuer chain: {e}"))?;
        require_cn(&signer, &[cn::TCB_SIGNING], &format!("{what} signer"))?;
        require_signer(&signer, &format!("the {what} signer"))?;
        let key = require_p256(&signer, &format!("{what} signer"))?;
        let sig = hex_exact::<64>(signature_hex, &format!("{what} signature"))?;
        let sig = raw_signature(&sig, &format!("{what} signature"))?;
        key.verify(raw.as_bytes(), &sig)
            .map_err(|_| format!("Intel's signature over the {what} does not verify"))?;
        Ok((signer, path))
    };
    inner().map_err(tdx)
}

/// Intel's signature over a signed JSON value, if it can be checked: with
/// the item's issuer chain and the PCK chain's pinned root,
/// [`verify_intel_signature`] (the signer and the chain's SHA-256 list).
/// Without either, `None` (the item is not authenticated and the caller
/// reports it missing), after the checks of the signature that need
/// neither: 128 hex digits holding a valid ECDSA `r||s`.
fn authenticate(
    raw: &str,
    signature_hex: &str,
    chain: &[Vec<u8>],
    root: Option<&ParsedCert>,
    now_unix: u64,
    what: &str,
) -> Result<Option<(ParsedCert, Vec<Digest32>)>, VerifyError> {
    match root {
        Some(root) if !chain.is_empty() => {
            verify_intel_signature(raw, signature_hex, chain, root, now_unix, what).map(Some)
        }
        _ => {
            let what = format!("{what} signature");
            let sig = hex_exact::<64>(signature_hex, &what).map_err(tdx)?;
            raw_signature(&sig, &what).map_err(tdx)?;
            Ok(None)
        }
    }
}

fn body_str<'a>(sj: &'a SignedJson, what: &str) -> Result<&'a str, String> {
    if sj.body.len() > MAX_COLLATERAL_JSON_LEN {
        return Err(format!(
            "{what} of {} bytes exceeds {MAX_COLLATERAL_JSON_LEN} bytes",
            sj.body.len()
        ));
    }
    std::str::from_utf8(&sj.body).map_err(|_| format!("{what} is not UTF-8"))
}

/// The status of one TCB component (platform, TDX module, QE).
#[derive(Debug, Clone, PartialEq, Eq)]
struct ComponentStatus {
    what: String,
    status: String,
    advisories: Vec<String>,
}

impl ComponentStatus {
    fn text(&self) -> String {
        if self.advisories.is_empty() {
            format!("{} {}", self.what, self.status)
        } else {
            format!(
                "{} {} ({})",
                self.what,
                self.status,
                self.advisories.join(", ")
            )
        }
    }
}

/// Selects the platform TCB level (check h): the first level, in order,
/// where every PCK SGX TCB component is at least the level's
/// `sgxtcbcomponents[i]`, PCESVN at least its `pcesvn`, and
/// `TEE_TCB_SVN[i]` at least its `tdxtcbcomponents[i]` for i in 0..16, or
/// for i in 2..16 only when `TEE_TCB_SVN[1] > 0` (then the TDX module is
/// matched through its identity instead, [`module_level`]).
fn platform_level<'a>(
    levels: &'a [TcbLevelJson],
    components: &[u8; 16],
    pce_svn: u16,
    tee_tcb_svn: &[u8; 16],
) -> Option<&'a TcbLevelJson> {
    let start = if tee_tcb_svn[1] > 0 { 2 } else { 0 };
    levels.iter().find(|l| {
        components
            .iter()
            .zip(&l.tcb.sgxtcbcomponents)
            .all(|(have, want)| *have >= want.svn)
            && pce_svn >= l.tcb.pcesvn
            && (start..16).all(|i| tee_tcb_svn[i] >= l.tcb.tdxtcbcomponents[i].svn)
    })
}

/// The TDX module identity and level (check h) when `TEE_TCB_SVN[1] > 0`:
/// the identity `TDX_<TEE_TCB_SVN[1] as two uppercase hex digits>` (exactly
/// one), its MRSIGNER and masked attributes equal MRSIGNERSEAM and
/// SEAMATTRIBUTES (this identity, not the TCB info's `tdxModule`, is the
/// module's reference, as in Intel's QVL), and its first level with
/// `TEE_TCB_SVN[0] >= isvsvn`.
fn module_level<'a>(
    identities: &'a [TdxModuleIdentityJson],
    body: &TdQuoteBody,
) -> Result<(String, &'a IsvTcbLevelJson), String> {
    let id = format!("TDX_{:02X}", body.tee_tcb_svn[1]);
    let found: Vec<&TdxModuleIdentityJson> = identities.iter().filter(|m| m.id == id).collect();
    let ident = match found.as_slice() {
        [] => {
            return Err(format!(
                "the TCB info has no TDX module identity {id} (TEE_TCB_SVN[1] = {})",
                body.tee_tcb_svn[1]
            ));
        }
        [one] => *one,
        _ => return Err(format!("the TCB info lists TDX module identity {id} twice")),
    };
    let what = format!("TDX module identity {id}");
    let reference = ModuleReference::parse(
        &ident.mrsigner,
        &ident.attributes,
        &ident.attributes_mask,
        &what,
    )?;
    reference.check(body, &what)?;
    let isvsvn = u16::from(body.tee_tcb_svn[0]);
    let level = ident
        .tcb_levels
        .iter()
        .find(|l| isvsvn >= l.tcb.isvsvn)
        .ok_or_else(|| {
            format!("TDX module {id} ISVSVN {isvsvn} is below every TCB level of its identity")
        })?;
    Ok((id, level))
}

/// A TDX module reference of the TCB info (`tdxModule` or a
/// `tdxModuleIdentities` entry): MRSIGNER, attributes and their mask.
struct ModuleReference {
    mrsigner: [u8; 48],
    attributes: [u8; 8],
    mask: [u8; 8],
}

impl ModuleReference {
    /// Decodes the hex fields (exact lengths).
    fn parse(mrsigner: &str, attributes: &str, mask: &str, what: &str) -> Result<Self, String> {
        Ok(Self {
            mrsigner: hex_exact::<48>(mrsigner, &format!("{what} mrsigner"))?,
            attributes: hex_exact::<8>(attributes, &format!("{what} attributes"))?,
            mask: hex_exact::<8>(mask, &format!("{what} attributesMask"))?,
        })
    }

    /// MRSIGNERSEAM equals `mrsigner` and `SEAMATTRIBUTES & mask ==
    /// attributes`.
    fn check(&self, body: &TdQuoteBody, what: &str) -> Result<(), String> {
        if self.mrsigner != body.mr_signer_seam {
            return Err(format!(
                "MRSIGNERSEAM {} differs from the {what} mrsigner {}",
                hex::encode(body.mr_signer_seam),
                hex::encode(self.mrsigner)
            ));
        }
        let masked: Vec<u8> = body
            .seam_attributes
            .iter()
            .zip(self.mask)
            .map(|(a, m)| a & m)
            .collect();
        if masked != self.attributes {
            return Err(format!(
                "SEAMATTRIBUTES {} masked with {} do not equal the {what} attributes {}",
                hex::encode(body.seam_attributes),
                hex::encode(self.mask),
                hex::encode(self.attributes)
            ));
        }
        Ok(())
    }
}

/// The QE's TCB level: the first with `isvsvn <= QE ISVSVN`.
fn qe_level(levels: &[IsvTcbLevelJson], isv_svn: u16) -> Option<&IsvTcbLevelJson> {
    levels.iter().find(|l| isv_svn >= l.tcb.isvsvn)
}

/// Check g: the QE identity. Returns (QE status, evaluation data number,
/// signer). Without its issuer chain or the pinned root (`root` is the PCK
/// chain's), every check but Intel's signature runs and the signer is
/// `None`.
fn check_qe_identity(
    sj: &SignedJson,
    quote: &TdxQuote,
    root: Option<&ParsedCert>,
    policy: &TdxPolicy<'_>,
) -> Result<(ComponentStatus, u32, Option<ParsedCert>), VerifyError> {
    const WHAT: &str = "QE identity";
    let text = body_str(sj, WHAT).map_err(tdx)?;
    let env: QeIdentityEnvelope<'_> =
        serde_json::from_str(text).map_err(|e| tdx(format!("{WHAT}: {e}")))?;
    let signer = authenticate(
        env.body.get(),
        &env.signature,
        &sj.issuer_chain_der,
        root,
        policy.now_unix,
        WHAT,
    )?
    .map(|(signer, _)| signer);
    let qe: QeIdentityJson =
        serde_json::from_str(env.body.get()).map_err(|e| tdx(format!("{WHAT}: {e}")))?;
    let inner = || -> Result<(ComponentStatus, u32), String> {
        if qe.id != "TD_QE" {
            return Err(format!("{WHAT} id {:?}, expected \"TD_QE\"", qe.id));
        }
        if qe.version != 2 {
            return Err(format!("{WHAT} version {}, expected 2", qe.version));
        }
        check_window(&qe.issue_date, &qe.next_update, policy.now_unix, WHAT)?;
        if qe.tcb_evaluation_data_number < policy.min_tcb_evaluation_data_number {
            return Err(format!(
                "{WHAT} tcbEvaluationDataNumber {} is below the minimum {}",
                qe.tcb_evaluation_data_number, policy.min_tcb_evaluation_data_number
            ));
        }
        let misc = hex_exact::<4>(&qe.miscselect, "QE identity miscselect")?;
        let misc_mask = hex_exact::<4>(&qe.miscselect_mask, "QE identity miscselectMask")?;
        let attrs = hex_exact::<16>(&qe.attributes, "QE identity attributes")?;
        let attrs_mask = hex_exact::<16>(&qe.attributes_mask, "QE identity attributesMask")?;
        let mrsigner = hex_exact::<32>(&qe.mrsigner, "QE identity mrsigner")?;
        let report = &quote.qe_report;
        let masked =
            |v: &[u8], m: &[u8]| -> Vec<u8> { v.iter().zip(m).map(|(a, b)| a & b).collect() };
        if masked(&report.miscselect, &misc_mask) != misc {
            return Err(format!(
                "QE MISCSELECT {} masked with {} differs from the {WHAT}'s {}",
                hex::encode(report.miscselect),
                hex::encode(misc_mask),
                hex::encode(misc)
            ));
        }
        if masked(&report.attributes, &attrs_mask) != attrs {
            return Err(format!(
                "QE ATTRIBUTES {} masked with {} differ from the {WHAT}'s {}",
                hex::encode(report.attributes),
                hex::encode(attrs_mask),
                hex::encode(attrs)
            ));
        }
        if report.mr_signer != mrsigner {
            return Err(format!(
                "QE MRSIGNER {} differs from the {WHAT}'s {}",
                hex::encode(report.mr_signer),
                hex::encode(mrsigner)
            ));
        }
        if report.isv_prod_id != qe.isvprodid {
            return Err(format!(
                "QE ISVPRODID {} differs from the {WHAT}'s {}",
                report.isv_prod_id, qe.isvprodid
            ));
        }
        let level = qe_level(&qe.tcb_levels, report.isv_svn).ok_or_else(|| {
            format!(
                "QE ISVSVN {} is below every TCB level of the {WHAT}",
                report.isv_svn
            )
        })?;
        Ok((
            ComponentStatus {
                what: format!("QE (ISVSVN {})", report.isv_svn),
                status: level.tcb_status.clone(),
                advisories: level.advisory_ids.clone(),
            },
            qe.tcb_evaluation_data_number,
        ))
    };
    let (status, n) = inner().map_err(tdx)?;
    Ok((status, n, signer))
}

/// What check h established.
struct TcbInfoResult {
    platform: ComponentStatus,
    module: Option<ComponentStatus>,
    module_id: Option<String>,
    evaluation_data_number: u32,
    /// The signer and the SHA-256 list of its chain; `None` if the TCB
    /// info was not authenticated (no issuer chain or no pinned root).
    signer: Option<(ParsedCert, Vec<Digest32>)>,
}

/// Check h: the TCB info, for the PCK leaf's SGX extension `ext`. Without
/// its issuer chain or the pinned root (`root` is the PCK chain's), every
/// check but Intel's signature runs and the signer is `None`.
fn check_tcb_info(
    sj: &SignedJson,
    quote: &TdxQuote,
    ext: &SgxExtension,
    root: Option<&ParsedCert>,
    policy: &TdxPolicy<'_>,
) -> Result<TcbInfoResult, VerifyError> {
    const WHAT: &str = "TCB info";
    let text = body_str(sj, WHAT).map_err(tdx)?;
    let env: TcbInfoEnvelope<'_> =
        serde_json::from_str(text).map_err(|e| tdx(format!("{WHAT}: {e}")))?;
    let signer = authenticate(
        env.body.get(),
        &env.signature,
        &sj.issuer_chain_der,
        root,
        policy.now_unix,
        WHAT,
    )?;
    let info: TcbInfoJson =
        serde_json::from_str(env.body.get()).map_err(|e| tdx(format!("{WHAT}: {e}")))?;
    let inner = || -> Result<TcbInfoResult, String> {
        if info.id != "TDX" {
            return Err(format!("{WHAT} id {:?}, expected \"TDX\"", info.id));
        }
        if info.version != 3 {
            return Err(format!("{WHAT} version {}, expected 3", info.version));
        }
        if info.tcb_type != 0 {
            return Err(format!(
                "{WHAT} tcbType {}, expected 0 (the only level comparison implemented)",
                info.tcb_type
            ));
        }
        let fmspc = hex_exact::<6>(&info.fmspc, "TCB info fmspc")?;
        if fmspc != ext.fmspc {
            return Err(format!(
                "{WHAT} is for FMSPC {}, the PCK certificate's is {}",
                hex::encode(fmspc),
                hex::encode(ext.fmspc)
            ));
        }
        let pce_id = hex_exact::<2>(&info.pce_id, "TCB info pceId")?;
        if pce_id != ext.pce_id {
            return Err(format!(
                "{WHAT} is for PCE-ID {}, the PCK certificate's is {}",
                hex::encode(pce_id),
                hex::encode(ext.pce_id)
            ));
        }
        check_window(&info.issue_date, &info.next_update, policy.now_unix, WHAT)?;
        if info.tcb_evaluation_data_number < policy.min_tcb_evaluation_data_number {
            return Err(format!(
                "{WHAT} tcbEvaluationDataNumber {} is below the minimum {}",
                info.tcb_evaluation_data_number, policy.min_tcb_evaluation_data_number
            ));
        }
        for (i, l) in info.tcb_levels.iter().enumerate() {
            if l.tcb.sgxtcbcomponents.len() != 16 || l.tcb.tdxtcbcomponents.len() != 16 {
                return Err(format!(
                    "{WHAT} TCB level {i} has {} SGX and {} TDX components, expected 16 each",
                    l.tcb.sgxtcbcomponents.len(),
                    l.tcb.tdxtcbcomponents.len()
                ));
            }
        }
        let body = &quote.body;
        // tdxModule must be well-formed whatever the module version, but it
        // is the module's reference only when TEE_TCB_SVN[1] == 0; for a
        // versioned module the selected identity TDX_<TEE_TCB_SVN[1]>
        // replaces it (module_level), as in Intel's QVL.
        const LEGACY: &str = "TCB info tdxModule";
        let legacy = ModuleReference::parse(
            &info.tdx_module.mrsigner,
            &info.tdx_module.attributes,
            &info.tdx_module.attributes_mask,
            LEGACY,
        )?;
        if body.tee_tcb_svn[1] == 0 {
            legacy.check(body, LEGACY)?;
        }
        let level = platform_level(
            &info.tcb_levels,
            &ext.tcb_components,
            ext.pce_svn,
            &body.tee_tcb_svn,
        )
        .ok_or_else(|| {
            format!(
                "no TCB level of the {WHAT} matches the platform (SGX TCB components {}, PCESVN {}, TEE_TCB_SVN {})",
                hex::encode(ext.tcb_components),
                ext.pce_svn,
                hex::encode(body.tee_tcb_svn)
            )
        })?;
        let platform = ComponentStatus {
            what: "platform".into(),
            status: level.tcb_status.clone(),
            advisories: level.advisory_ids.clone(),
        };
        let (module, module_id) = if body.tee_tcb_svn[1] > 0 {
            let (id, level) = module_level(&info.tdx_module_identities, body)?;
            (
                Some(ComponentStatus {
                    what: format!("TDX module {id} (ISVSVN {})", body.tee_tcb_svn[0]),
                    status: level.tcb_status.clone(),
                    advisories: level.advisory_ids.clone(),
                }),
                Some(id),
            )
        } else {
            (None, None)
        };
        Ok(TcbInfoResult {
            platform,
            module,
            module_id,
            evaluation_data_number: info.tcb_evaluation_data_number,
            signer: signer.clone(),
        })
    };
    inner().map_err(tdx)
}

// ---------------------------------------------------------------------------
// The whole verification.

/// What [`verify_tdx_quote`] needs besides the quote and collateral.
#[derive(Debug, Clone, Copy)]
pub struct TdxPolicy<'a> {
    /// Minimum `tcbEvaluationDataNumber` of the TCB info and QE identity
    /// (the larger of the manifest's and the local policy's).
    pub min_tcb_evaluation_data_number: u32,
    /// Pinned Intel SGX roots (DER).
    pub intel_roots_der: &'a [Vec<u8>],
    /// Current time, unix seconds.
    pub now_unix: u64,
}

/// What a verified quote establishes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TdxClaims {
    /// Quote format version (4).
    pub quote_version: u16,
    /// The TD report body (MRTD, RTMRs, XFAM, attributes, REPORTDATA).
    pub body: TdQuoteBody,
    /// The PCK intermediate.
    pub pck_ca: PckCa,
    /// FMSPC of the PCK certificate.
    pub fmspc: [u8; 6],
    /// PCE-ID of the PCK certificate.
    pub pce_id: [u8; 2],
    /// SHA-256 of the PCK chain (leaf, intermediate, pinned root).
    pub pck_chain_sha256: Vec<Digest32>,
    /// SHA-256 of the TCB signing chain (signer, pinned root).
    pub tcb_signing_chain_sha256: Vec<Digest32>,
    /// The TCB status of platform, TDX module and QE (always `UpToDate`).
    pub tcb_status: String,
    /// The TDX module identity used (`TDX_01`), if `TEE_TCB_SVN[1] > 0`.
    pub tdx_module_id: Option<String>,
    /// `tcbEvaluationDataNumber` of the TCB info.
    pub tcb_info_evaluation_data_number: u32,
    /// `tcbEvaluationDataNumber` of the QE identity.
    pub qe_identity_evaluation_data_number: u32,
    /// SHA-256 of the quote.
    pub quote_sha256: Digest32,
}

impl TdxClaims {
    /// FMSPC as lowercase hex.
    pub fn fmspc_hex(&self) -> String {
        hex::encode(self.fmspc)
    }

    /// The smaller of the two evaluation data numbers.
    pub fn tcb_evaluation_data_number(&self) -> u32 {
        self.tcb_info_evaluation_data_number
            .min(self.qe_identity_evaluation_data_number)
    }
}

/// Why every collateral check was skipped when no collateral was supplied.
const NO_COLLATERAL: &str =
    "no Intel TDX collateral (TCB info, QE identity, PCK CRL, Intel SGX Root CA CRL)";

/// The missing collateral items, in a fixed order.
fn missing_items(c: &TdxCollateral) -> Vec<&'static str> {
    let no_chain =
        |j: &Option<SignedJson>| j.as_ref().is_some_and(|j| j.issuer_chain_der.is_empty());
    [
        (c.tcb_info.is_none(), "TCB info"),
        (no_chain(&c.tcb_info), "TCB info issuer chain"),
        (c.qe_identity.is_none(), "QE identity"),
        (no_chain(&c.qe_identity), "QE identity issuer chain"),
        (c.pck_crl_der.is_none(), "PCK CRL"),
        (c.root_ca_crl_der.is_none(), "Intel SGX Root CA CRL"),
    ]
    .into_iter()
    .filter(|(m, _)| *m)
    .map(|(_, n)| n)
    .collect()
}

/// Verifies a TDX quote with Intel's collateral (checks a to i; see the
/// module docs). Every check whose inputs are present runs, in a fixed
/// order (an item that cannot be authenticated is still checked, all but
/// its signature); the first failure is returned, and
/// [`VerifyError::MissingCollateral`] only if no check failed but the
/// pinned root or a collateral item was missing. REPORTDATA is not
/// compared here.
pub fn verify_tdx_quote(
    raw: &[u8],
    collateral: Option<&TdxCollateral>,
    policy: &TdxPolicy<'_>,
) -> Result<TdxClaims, VerifyError> {
    let now = policy.now_unix;
    // a. Parse.
    let quote = parse_quote(raw)?;
    let roots = pinned_roots(policy.intel_roots_der)?;
    // b (the leaf), d. The PCK leaf and its SGX extension.
    let leaf = parse_pck_leaf(&quote).map_err(tdx)?;
    // b. The PCK chain to a pinned root; if none is pinned, the validity
    // of the leaf and of its issuer in the quote only.
    let pck = match roots.as_deref() {
        Some(roots) => Some(verify_pck_chain(&leaf, roots, now).map_err(tdx)?),
        None => {
            check_pck_validity(&leaf, now).map_err(tdx)?;
            None
        }
    };
    // e. QE report, signed by the PCK leaf's key.
    verify_qe_report(&quote, &leaf.leaf).map_err(tdx)?;
    // f. Quote signature.
    verify_quote_signature(raw, &quote).map_err(tdx)?;
    // i. TD attributes.
    check_td_attributes(quote.body.td_attributes)?;

    // What is missing, named in a fixed order; the checks that need it
    // are skipped, and it is reported only if nothing below fails.
    let mut missing: Vec<String> = Vec::new();
    if pck.is_none() {
        missing.push(NO_PINNED_ROOT.into());
    }
    let Some(c) = collateral else {
        missing.push(NO_COLLATERAL.into());
        return Err(VerifyError::MissingCollateral(missing.join("; ")));
    };
    let items = missing_items(c);
    if !items.is_empty() {
        missing.push(format!("Intel TDX collateral: {}", items.join(", ")));
    }
    // The signers of the signed JSON and of the CRLs chain to the PCK
    // chain's pinned root; without it nothing is authenticated, but every
    // item present is still checked.
    let root = pck.as_ref().map(|p| &p.root);

    // g, h. Signed JSON (each signer chains to the PCK chain's root).
    let qe = c
        .qe_identity
        .as_ref()
        .map(|sj| check_qe_identity(sj, &quote, root, policy))
        .transpose()?;
    let tcb = c
        .tcb_info
        .as_ref()
        .map(|sj| check_tcb_info(sj, &quote, &leaf.ext, root, policy))
        .transpose()?;

    // c. CRLs: the root CA CRL covers the PCK intermediate and the TCB
    // signers that were used, the PCK CRL the leaf. Without the verified
    // chain, only what needs the CRL alone.
    if let Some(der) = &c.root_ca_crl_der {
        const WHAT: &str = "Intel SGX Root CA CRL";
        let crl = parse_crl(der, WHAT).map_err(tdx)?;
        let mut covered: Vec<&ParsedCert> = Vec::new();
        covered.extend(pck.as_ref().map(|p| &p.intermediate));
        covered.extend(tcb.as_ref().and_then(|t| t.signer.as_ref()).map(|s| &s.0));
        covered.extend(qe.as_ref().and_then(|(_, _, signer)| signer.as_ref()));
        check_crl(&crl, root, now, WHAT, &covered).map_err(tdx)?;
    }
    if let Some(der) = &c.pck_crl_der {
        const WHAT: &str = "PCK CRL";
        let crl = parse_crl(der, WHAT).map_err(tdx)?;
        let (issuer, covered) = match &pck {
            Some(p) => (Some(&p.intermediate), vec![&p.leaf]),
            None => (None, Vec::new()),
        };
        check_crl(&crl, issuer, now, WHAT, &covered).map_err(tdx)?;
    }

    // h (end). Status: platform, module and QE must all be UpToDate; any
    // known status that is not FAILs, even if another is unknown (or its
    // item not authenticated).
    let mut statuses = Vec::new();
    if let Some(t) = &tcb {
        statuses.push(t.platform.clone());
        statuses.extend(t.module.clone());
    }
    if let Some((status, _, _)) = &qe {
        statuses.push(status.clone());
    }
    if statuses.iter().any(|s| s.status != UP_TO_DATE) {
        let parts: Vec<String> = statuses.iter().map(ComponentStatus::text).collect();
        return Err(tdx(format!(
            "the TCB is not up to date: {}",
            parts.join("; ")
        )));
    }

    // Everything authenticated, nothing missing.
    let (Some(pck), Some(tcb), Some((_, qe_n, Some(_))), true) = (pck, tcb, qe, missing.is_empty())
    else {
        return Err(VerifyError::MissingCollateral(missing.join("; ")));
    };
    let Some((_, tcb_signing_chain_sha256)) = tcb.signer else {
        return Err(VerifyError::MissingCollateral(missing.join("; ")));
    };
    Ok(TdxClaims {
        quote_version: quote.version,
        body: quote.body,
        pck_ca: pck.ca,
        fmspc: pck.ext.fmspc,
        pce_id: pck.ext.pce_id,
        pck_chain_sha256: pck.chain_sha256,
        tcb_signing_chain_sha256,
        tcb_status: UP_TO_DATE.into(),
        tdx_module_id: tcb.module_id,
        tcb_info_evaluation_data_number: tcb.evaluation_data_number,
        qe_identity_evaluation_data_number: qe_n,
        quote_sha256: vopenshell_protocol::sha256(raw),
    })
}

#[cfg(test)]
mod tests {
    use der::asn1::OctetString;
    use p256::ecdsa::signature::Signer as _;
    use vopenshell_protocol::Digest64;
    use x509_cert::ext::Extension;

    use super::*;
    use crate::test_support::test_ca_extensions_without_crl_sign;
    use crate::test_support::{
        TDX_TEST_FMSPC, TDX_TEST_PCE_ID, TDX_TEST_PCE_SVN, TDX_TEST_TCB_COMPONENTS, TEST_NOW,
        TdxQuoteParts, TdxTestPki, intel_time, tdx_serial, test_ca_extensions, test_intel_name,
        test_leaf_extensions, test_p256_cert, test_p256_key, test_pem, test_sgx_extension,
    };

    fn pki() -> &'static TdxTestPki {
        TdxTestPki::get()
    }

    fn rd() -> Digest64 {
        Digest64([0x41; 64])
    }

    fn test_roots() -> Vec<Vec<u8>> {
        vec![pki().root_der.clone()]
    }

    fn good_parts() -> TdxQuoteParts {
        pki().quote_parts(&rd(), |_| {})
    }

    fn good_quote() -> Vec<u8> {
        good_parts().encode()
    }

    /// The parts after `edit`, re-signed (quote and QE report).
    fn resigned(edit: impl FnOnce(&mut TdxQuoteParts)) -> Vec<u8> {
        let mut p = good_parts();
        edit(&mut p);
        pki().sign_parts(&mut p);
        p.encode()
    }

    fn verify_at(
        quote: &[u8],
        c: Option<&TdxCollateral>,
        roots: &[Vec<u8>],
        min: u32,
        now: u64,
    ) -> Result<TdxClaims, VerifyError> {
        verify_tdx_quote(
            quote,
            c,
            &TdxPolicy {
                min_tcb_evaluation_data_number: min,
                intel_roots_der: roots,
                now_unix: now,
            },
        )
    }

    fn verify(quote: &[u8], c: &TdxCollateral) -> Result<TdxClaims, VerifyError> {
        verify_at(quote, Some(c), &test_roots(), 0, TEST_NOW)
    }

    #[track_caller]
    fn fails(r: Result<TdxClaims, VerifyError>, want: &str) {
        match r {
            Err(VerifyError::Tdx(m)) => assert!(m.contains(want), "want {want:?}, got {m:?}"),
            other => panic!("want a TDX failure containing {want:?}, got {other:?}"),
        }
    }

    #[track_caller]
    fn not_ready(r: Result<TdxClaims, VerifyError>, want: &str) {
        match r {
            Err(VerifyError::MissingCollateral(m)) => {
                assert!(m.contains(want), "want {want:?}, got {m:?}")
            }
            other => panic!("want missing collateral {want:?}, got {other:?}"),
        }
    }

    #[track_caller]
    fn parse_fails(raw: &[u8], want: &str) {
        match parse_quote(raw) {
            Err(VerifyError::Tdx(m)) => assert!(m.contains(want), "want {want:?}, got {m:?}"),
            other => panic!("want a parse failure {want:?}, got {other:?}"),
        }
    }

    fn sgx_ext(value: Vec<u8>) -> Extension {
        Extension {
            extn_id: sgx_oid::EXTENSION,
            critical: false,
            extn_value: OctetString::new(value).unwrap(),
        }
    }

    fn default_sgx_ext() -> Extension {
        sgx_ext(test_sgx_extension(
            TDX_TEST_FMSPC,
            TDX_TEST_PCE_ID,
            TDX_TEST_TCB_COMPONENTS,
            TDX_TEST_PCE_SVN,
            TDX_TEST_TCB_COMPONENTS,
        ))
    }

    /// A quote whose embedded PEM chain is `pem` (re-signed).
    fn with_pem(pem: Vec<u8>) -> Vec<u8> {
        resigned(|p| p.pck_chain_pem = pem)
    }

    /// A PCK leaf with the test key: `cn`, issued by `issuer_cn` with
    /// `issuer_key`.
    fn leaf(
        cn: &str,
        issuer_cn: &str,
        issuer_key: &p256::ecdsa::SigningKey,
        exts: Vec<Extension>,
        not_after: u64,
    ) -> Vec<u8> {
        test_p256_cert(
            &test_intel_name(cn),
            &test_intel_name(issuer_cn),
            tdx_serial::PCK_LEAF,
            pki().pck_key(),
            exts,
            not_after,
            issuer_key,
        )
    }

    const FAR: u64 = 2_366_841_600;

    // -----------------------------------------------------------------
    // The happy path.

    #[test]
    fn test_quote_verifies_and_reports_its_facts() {
        let q = good_quote();
        let c = verify(&q, &pki().collateral()).unwrap();
        assert_eq!(c.quote_version, 4);
        assert_eq!(c.fmspc, TDX_TEST_FMSPC);
        assert_eq!(c.fmspc_hex(), "00806f050000");
        assert_eq!(c.pce_id, TDX_TEST_PCE_ID);
        assert_eq!(c.pck_ca, PckCa::Platform);
        assert_eq!(c.tcb_status, UP_TO_DATE);
        assert_eq!(c.tdx_module_id.as_deref(), Some("TDX_01"));
        assert_eq!(c.tcb_info_evaluation_data_number, 20);
        assert_eq!(c.qe_identity_evaluation_data_number, 20);
        assert_eq!(c.tcb_evaluation_data_number(), 20);
        assert_eq!(c.body.report_data, rd().0);
        assert_eq!(c.body.td_attributes, TD_ATTR_SEPT_VE_DISABLE);
        assert_eq!(c.body.mr_td, crate::test_support::values::tdx_mrtd().0);
        assert_eq!(c.pck_chain_sha256.len(), 3);
        assert_eq!(c.tcb_signing_chain_sha256.len(), 2);
        assert_eq!(
            c.pck_chain_sha256[2],
            vopenshell_protocol::sha256(&pki().root_der)
        );
        assert_eq!(c.quote_sha256, vopenshell_protocol::sha256(&q));
        // The parsed quote round-trips through the test encoder.
        let parsed = parse_quote(&q).unwrap();
        assert_eq!(parsed.attestation_key, pki().attestation_key_raw());
        assert_eq!(parsed.qe_auth_data, pki().qe_auth_data);
        assert_eq!(parsed.qe_report.isv_svn, 4);
        assert_eq!(parsed.qe_report.isv_prod_id, 2);
        assert_eq!(parsed.qe_report.mr_signer, pki().qe_mrsigner);
        assert_eq!(parsed.pck_chain_pem, pki().pck_chain_pem());
        // The PCK information for collateral URLs.
        let info = quote_pck_info(&q).unwrap();
        assert_eq!(info.fmspc_hex(), "00806f050000");
        assert_eq!(info.ca, PckCa::Platform);
        assert_eq!(info.ca.pcs_name(), "platform");
    }

    // -----------------------------------------------------------------
    // a. Quote layout.

    #[test]
    fn quote_lengths_and_header() {
        let q = good_quote();
        assert_eq!(q.len(), SIG_DATA_OFFSET + parse_sig_len(&q));
        parse_fails(&q[..SIG_DATA_OFFSET - 1], "shorter than its header");
        parse_fails(&[], "shorter than its header");
        parse_fails(&vec![0; MAX_TDX_QUOTE_LEN + 1], "exceeds");
        // One trailing byte, even a zero (configfs padding), or one missing.
        let mut long = q.clone();
        long.push(0);
        parse_fails(&long, "signature data length");
        parse_fails(&q[..q.len() - 1], "signature data length");
        // The signature data length off by one either way.
        for delta in [1i64, -1] {
            let mut bad = q.clone();
            let n = parse_sig_len(&q) as i64 + delta;
            bad[SIGNED_LEN..SIG_DATA_OFFSET].copy_from_slice(&(n as u32).to_le_bytes());
            parse_fails(&bad, "signature data length");
        }
        // A huge signature data length does not overflow.
        let mut bad = q.clone();
        bad[SIGNED_LEN..SIG_DATA_OFFSET].copy_from_slice(&u32::MAX.to_le_bytes());
        parse_fails(&bad, "signature data length");
        let edit = |at: usize, v: &[u8]| {
            let mut b = q.clone();
            b[at..at + v.len()].copy_from_slice(v);
            b
        };
        parse_fails(&edit(0, &3u16.to_le_bytes()), "only version 4");
        parse_fails(&edit(0, &5u16.to_le_bytes()), "only version 4");
        parse_fails(&edit(2, &3u16.to_le_bytes()), "attestation key type 3");
        parse_fails(&edit(4, &0u32.to_le_bytes()), "TEE type 0x0");
        parse_fails(&edit(12, &[0; 16]), "not Intel's");
    }

    fn parse_sig_len(q: &[u8]) -> usize {
        u32::from_le_bytes(q[SIGNED_LEN..SIG_DATA_OFFSET].try_into().unwrap()) as usize
    }

    #[test]
    fn certification_data_layout() {
        let q = good_quote();
        let outer_size_at = SIG_DATA_OFFSET + 128 + 2;
        let auth_len_at = outer_size_at + 4 + QE_REPORT_LEN + 64;
        let auth_len = pki().qe_auth_data.len();
        let inner_type_at = auth_len_at + 2 + auth_len;
        let inner_size_at = inner_type_at + 2;
        // Types.
        parse_fails(
            &resigned(|p| p.cert_data_type = 5),
            "certification data type 5",
        );
        parse_fails(
            &resigned(|p| p.inner_cert_data_type = 6),
            "inner certification data type 6",
        );
        // Sizes that do not fill their container exactly.
        let edit_u32 = |at: usize, delta: i64| {
            let mut b = q.clone();
            let v = u32::from_le_bytes(b[at..at + 4].try_into().unwrap()) as i64 + delta;
            b[at..at + 4].copy_from_slice(&(v as u32).to_le_bytes());
            b
        };
        for d in [1, -1] {
            parse_fails(
                &edit_u32(outer_size_at, d),
                "does not fill the signature data",
            );
            parse_fails(
                &edit_u32(inner_size_at, d),
                "does not fill the certification data",
            );
        }
        // A QE authentication data length past the end.
        let mut b = q.clone();
        b[auth_len_at..auth_len_at + 2].copy_from_slice(&u16::MAX.to_le_bytes());
        parse_fails(&b, "truncated");
        // The offsets used above are the real ones.
        assert_eq!(
            u16::from_le_bytes(q[inner_type_at..inner_type_at + 2].try_into().unwrap()),
            5
        );
        // Empty QE authentication data is valid when the QE report binds it.
        let q = resigned(|p| {
            p.qe_auth_data.clear();
            p.qe_report = pki().qe_report(&p.attestation_key, &[]);
        });
        verify(&q, &pki().collateral()).unwrap();
    }

    // -----------------------------------------------------------------
    // b. PEM chain.

    #[test]
    fn pem_chain_edge_cases() {
        let pem = pki().pck_chain_pem();
        let ders = parse_pem_chain(&pem).unwrap();
        assert_eq!(
            ders,
            [
                pki().pck_leaf_der.clone(),
                pki().pck_ca_der.clone(),
                pki().root_der.clone()
            ]
        );
        let text = String::from_utf8(pem.clone()).unwrap();
        let ok = |b: &[u8]| assert_eq!(parse_pem_chain(b).unwrap(), ders);
        let bad = |b: &[u8], want: &str| match parse_pem_chain(b) {
            Err(VerifyError::Tdx(m)) => assert!(m.contains(want), "want {want:?}, got {m:?}"),
            other => panic!("want {want:?}, got {other:?}"),
        };
        // CRLF line ends, leading and trailing line breaks, trailing NULs.
        ok(text.replace('\n', "\r\n").as_bytes());
        ok(format!("\n\n{text}\n").as_bytes());
        let mut nul = pem.clone();
        nul.extend([0, 0, 0]);
        ok(&nul);
        // No trailing line break after the last END line.
        ok(text.trim_end().as_bytes());
        // NUL bytes are allowed only at the end.
        let mut mid = pem.clone();
        mid.insert(10, 0);
        bad(&mid, "invalid byte 0x00");
        let mut junk = pem.clone();
        junk.extend(b"\0\0x");
        bad(&junk, "invalid byte 0x00");
        bad(
            format!("{text}x").as_bytes(),
            "expected -----BEGIN CERTIFICATE-----",
        );
        bad(format!("junk\n{text}").as_bytes(), "expected -----BEGIN");
        // Structure.
        bad(
            text.replacen("-----\nMII", "-----MII", 1).as_bytes(),
            "no line break after the BEGIN line",
        );
        bad(
            text.replacen(
                "-----END CERTIFICATE-----\n",
                "-----END CERTIFICATE----- \n",
                1,
            )
            .as_bytes(),
            "no line break after the END line",
        );
        let first_end = text.find("-----END").unwrap();
        bad(&pem[..first_end], "missing -----END CERTIFICATE-----");
        bad(
            text.replacen("\n", "\n\n", 2).as_bytes(),
            "empty line in a certificate",
        );
        bad(
            text.replacen("MII", "M I", 1).as_bytes(),
            "invalid character",
        );
        let second = text.match_indices('\n').nth(1).unwrap().0;
        let mut cr = pem.clone();
        cr[second] = b'\r';
        bad(&cr, "bare carriage return");
        bad(
            text.replacen("CERTIFICATE", "PUBLIC KEY", 1).as_bytes(),
            "expected -----BEGIN CERTIFICATE-----",
        );
        bad(b"", "no certificate");
        bad(b"\n\r\n", "no certificate");
        bad(&[0, 0], "no certificate");
        bad(b"\xff", "invalid byte 0xff");
        // Base64 must be canonical, and a block must not be empty.
        let leaf_b64 = &text[28..text.find("\n-----END").unwrap()];
        let last = leaf_b64.trim_end_matches('=').chars().last().unwrap();
        let other = if last == 'A' { 'B' } else { 'A' };
        let noncanon = text.replacen(
            &format!("{last}=\n-----END"),
            &format!("{other}=\n-----END"),
            1,
        );
        if noncanon != text {
            bad(noncanon.as_bytes(), "bad base64");
        }
        bad(
            b"-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n",
            "certificate 1 is empty",
        );
        // At most four blocks.
        let leaf = pki().pck_leaf_der.as_slice();
        let four = test_pem(&[leaf, leaf, leaf, leaf]);
        assert_eq!(parse_pem_chain(&four).unwrap().len(), 4);
        bad(&test_pem(&[leaf, leaf, leaf, leaf, leaf]), "more than 4");
        // A chain with an extra certificate still verifies (unused).
        let extra = test_pem(&[
            &pki().pck_leaf_der,
            &pki().pck_ca_der,
            &pki().root_der,
            &pki().tcb_signing_der,
        ]);
        verify(&with_pem(extra), &pki().collateral()).unwrap();
        // A block that is not a certificate fails the quote.
        fails(
            verify(&with_pem(test_pem(&[b"\x30\x00"])), &pki().collateral()),
            "PCK certificate chain",
        );
    }

    // -----------------------------------------------------------------
    // b. PCK chain.

    #[test]
    fn pck_chain_rules() {
        let c = pki().collateral();
        let ca_cn = cn::PCK_PLATFORM_CA;
        let root_cn = "Intel SGX Root CA";
        // The embedded root is never trusted: a fake root with Intel's
        // name in the quote changes nothing (the pinned root is used) ...
        let fake_key = test_p256_key("fake-intel-root");
        let fake_root = test_p256_cert(
            &test_intel_name(root_cn),
            &test_intel_name(root_cn),
            1,
            &fake_key,
            test_ca_extensions(Some(1)),
            FAR,
            &fake_key,
        );
        let q = with_pem(test_pem(&[
            &pki().pck_leaf_der,
            &pki().pck_ca_der,
            &fake_root,
        ]));
        verify(&q, &c).unwrap();
        // ... and without the embedded root the chain still reaches the
        // pinned one.
        let q = with_pem(test_pem(&[&pki().pck_leaf_der, &pki().pck_ca_der]));
        verify(&q, &c).unwrap();
        // Only the pinned root counts.
        fails(
            verify_at(
                &good_quote(),
                Some(&c),
                std::slice::from_ref(&fake_root),
                0,
                TEST_NOW,
            ),
            "PCK certificate chain",
        );
        let real = crate::TrustAnchors::builtin_for(vopenshell_protocol::Platform::GcpTdx)
            .unwrap()
            .intel_sgx_roots_der;
        fails(
            verify_at(&good_quote(), Some(&c), &real, 0, TEST_NOW),
            "no issuer found",
        );
        not_ready(
            verify_at(&good_quote(), Some(&c), &[], 0, TEST_NOW),
            "no pinned Intel SGX Root CA",
        );
        // The leaf alone does not reach the root.
        fails(
            verify(&with_pem(test_pem(&[&pki().pck_leaf_der])), &c),
            "no issuer found",
        );
        // CN rules.
        let wrong_leaf = leaf(
            "Intel SGX PCK Certificate X",
            ca_cn,
            pki().pck_ca_key(),
            test_leaf_extensions(vec![default_sgx_ext()]),
            FAR,
        );
        fails(
            verify(&with_pem(test_pem(&[&wrong_leaf, &pki().pck_ca_der])), &c),
            "PCK leaf has CN",
        );
        let other_ca = test_p256_cert(
            &test_intel_name("Intel SGX PCK Other CA"),
            &test_intel_name(root_cn),
            2,
            pki().pck_ca_key(),
            test_ca_extensions(Some(0)),
            FAR,
            pki().root_key(),
        );
        let other_leaf = leaf(
            cn::PCK_LEAF,
            "Intel SGX PCK Other CA",
            pki().pck_ca_key(),
            test_leaf_extensions(vec![default_sgx_ext()]),
            FAR,
        );
        fails(
            verify(&with_pem(test_pem(&[&other_leaf, &other_ca])), &c),
            "PCK intermediate has CN",
        );
        // A certificate the root issued that is not a CA (the TCB signing
        // certificate) cannot stand in for the PCK CA, whatever key signed
        // the leaf.
        let under_tcb_signer = leaf(
            cn::PCK_LEAF,
            cn::TCB_SIGNING,
            pki().tcb_key(),
            test_leaf_extensions(vec![default_sgx_ext()]),
            FAR,
        );
        fails(
            verify(
                &with_pem(test_pem(&[&under_tcb_signer, &pki().tcb_signing_der])),
                &c,
            ),
            "issuer is not a CA",
        );
        // A leaf issued directly by the root has no PCK CA.
        let direct = leaf(
            cn::PCK_LEAF,
            root_cn,
            pki().root_key(),
            test_leaf_extensions(vec![default_sgx_ext()]),
            FAR,
        );
        fails(
            verify(&with_pem(test_pem(&[&direct])), &c),
            "expected leaf, PCK CA and root",
        );
        // A leaf that is a CA, a leaf without the SGX extension, an
        // expired leaf.
        let mut ca_exts = test_ca_extensions(None);
        ca_exts.push(default_sgx_ext());
        let ca_leaf = leaf(cn::PCK_LEAF, ca_cn, pki().pck_ca_key(), ca_exts, FAR);
        fails(
            verify(&with_pem(test_pem(&[&ca_leaf, &pki().pck_ca_der])), &c),
            "is a CA certificate",
        );
        let no_ext = leaf(
            cn::PCK_LEAF,
            ca_cn,
            pki().pck_ca_key(),
            test_leaf_extensions(Vec::new()),
            FAR,
        );
        fails(
            verify(&with_pem(test_pem(&[&no_ext, &pki().pck_ca_der])), &c),
            "no SGX extension",
        );
        let expired = leaf(
            cn::PCK_LEAF,
            ca_cn,
            pki().pck_ca_key(),
            test_leaf_extensions(vec![default_sgx_ext()]),
            TEST_NOW - 1,
        );
        fails(
            verify(&with_pem(test_pem(&[&expired, &pki().pck_ca_der])), &c),
            "expired",
        );
        // A PCK leaf certified by another key than the one in the
        // certificate does not sign the QE report.
        let other_key_leaf = test_p256_cert(
            &test_intel_name(cn::PCK_LEAF),
            &test_intel_name(ca_cn),
            tdx_serial::PCK_LEAF,
            &test_p256_key("other-pck"),
            test_leaf_extensions(vec![default_sgx_ext()]),
            FAR,
            pki().pck_ca_key(),
        );
        fails(
            verify(
                &with_pem(test_pem(&[&other_key_leaf, &pki().pck_ca_der])),
                &c,
            ),
            "QE report signature does not verify with the PCK key",
        );
    }

    /// A PCK certificate from the Processor CA verifies with that CA's CRL.
    #[test]
    fn processor_ca_chain() {
        let processor = test_p256_cert(
            &test_intel_name(cn::PCK_PROCESSOR_CA),
            &test_intel_name("Intel SGX Root CA"),
            tdx_serial::PCK_CA,
            pki().pck_ca_key(),
            test_ca_extensions(Some(0)),
            FAR,
            pki().root_key(),
        );
        let leaf = leaf(
            cn::PCK_LEAF,
            cn::PCK_PROCESSOR_CA,
            pki().pck_ca_key(),
            test_leaf_extensions(vec![default_sgx_ext()]),
            FAR,
        );
        let q = with_pem(test_pem(&[&leaf, &processor]));
        let info = quote_pck_info(&q).unwrap();
        assert_eq!(info.ca, PckCa::Processor);
        assert_eq!(info.ca.pcs_name(), "processor");
        // The platform CA's CRL does not cover the processor CA.
        fails(verify(&q, &pki().collateral()), "PCK CRL is issued by");
        let crl = pki().crl(
            &test_intel_name(cn::PCK_PROCESSOR_CA),
            pki().pck_ca_key(),
            &[],
            TEST_NOW - 10,
            TEST_NOW + 10,
        );
        let c = TdxCollateral {
            pck_crl_der: Some(crl),
            ..pki().collateral()
        };
        assert_eq!(verify(&q, &c).unwrap().pck_ca, PckCa::Processor);
    }

    // -----------------------------------------------------------------
    // d. SGX extension.

    fn tlv(tag: u8, v: &[u8]) -> Vec<u8> {
        assert!(v.len() < 0x80);
        let mut out = vec![tag, v.len() as u8];
        out.extend_from_slice(v);
        out
    }

    fn long_tlv(tag: u8, v: &[u8]) -> Vec<u8> {
        if v.len() < 0x80 {
            return tlv(tag, v);
        }
        let mut out = vec![tag];
        if v.len() < 0x100 {
            out.extend([0x81, v.len() as u8]);
        } else {
            out.extend([0x82, (v.len() >> 8) as u8, v.len() as u8]);
        }
        out.extend_from_slice(v);
        out
    }

    fn entry(arcs: &str, value: Vec<u8>) -> Vec<u8> {
        let id = ObjectIdentifier::new(&format!("1.2.840.113741.1.13.1.{arcs}")).unwrap();
        let mut v = tlv(0x06, id.as_bytes());
        v.extend(value);
        long_tlv(0x30, &v)
    }

    fn int(n: u64) -> Vec<u8> {
        let mut b: Vec<u8> = n
            .to_be_bytes()
            .into_iter()
            .skip_while(|b| *b == 0)
            .collect();
        if b.is_empty() || b[0] & 0x80 != 0 {
            b.insert(0, 0);
        }
        tlv(0x02, &b)
    }

    /// The TCB entry with `edit` applied to its 18 sub-entries.
    fn tcb_entry(edit: impl FnOnce(&mut Vec<Vec<u8>>)) -> Vec<u8> {
        let mut subs: Vec<Vec<u8>> = (1..=16)
            .map(|i| {
                entry(
                    &format!("2.{i}"),
                    int(u64::from(TDX_TEST_TCB_COMPONENTS[i - 1])),
                )
            })
            .collect();
        subs.push(entry("2.17", int(u64::from(TDX_TEST_PCE_SVN))));
        subs.push(entry("2.18", tlv(0x04, &TDX_TEST_TCB_COMPONENTS)));
        edit(&mut subs);
        entry("2", long_tlv(0x30, &subs.concat()))
    }

    fn extension(entries: Vec<Vec<u8>>) -> Vec<u8> {
        long_tlv(0x30, &entries.concat())
    }

    fn base_entries() -> Vec<Vec<u8>> {
        vec![
            entry("1", tlv(0x04, &[1; 16])),
            tcb_entry(|_| {}),
            entry("3", tlv(0x04, &TDX_TEST_PCE_ID)),
            entry("4", tlv(0x04, &TDX_TEST_FMSPC)),
            entry("5", tlv(0x0a, &[1])),
        ]
    }

    #[track_caller]
    fn ext_fails(der: &[u8], want: &str) {
        match parse_sgx_extension(der) {
            Err(VerifyError::Tdx(m)) => assert!(m.contains(want), "want {want:?}, got {m:?}"),
            other => panic!("want {want:?}, got {other:?}"),
        }
    }

    #[test]
    fn sgx_extension_parsing() {
        // The test PKI's encoding and this test's agree.
        let ours = extension(base_entries());
        let e = parse_sgx_extension(&ours).unwrap();
        assert_eq!(e.fmspc, TDX_TEST_FMSPC);
        assert_eq!(e.pce_id, TDX_TEST_PCE_ID);
        assert_eq!(e.tcb_components, TDX_TEST_TCB_COMPONENTS);
        assert_eq!(e.cpu_svn, TDX_TEST_TCB_COMPONENTS);
        assert_eq!(e.pce_svn, TDX_TEST_PCE_SVN);
        assert_eq!(
            parse_sgx_extension(&test_sgx_extension(
                TDX_TEST_FMSPC,
                TDX_TEST_PCE_ID,
                TDX_TEST_TCB_COMPONENTS,
                TDX_TEST_PCE_SVN,
                TDX_TEST_TCB_COMPONENTS
            ))
            .unwrap(),
            e
        );
        let with = |edit: &dyn Fn(&mut Vec<Vec<u8>>)| {
            let mut v = base_entries();
            edit(&mut v);
            extension(v)
        };
        // Unknown entries (platform instance ID, configuration, a future
        // one) are accepted; PPID and SGX type are optional.
        parse_sgx_extension(&with(&|v| {
            v.push(entry("6", tlv(0x04, &[2; 16])));
            v.push(entry("7", tlv(0x30, &[])));
            v.push(entry("99", tlv(0x05, &[])));
            v.remove(0);
        }))
        .unwrap();
        // Required entries, duplicates, types and lengths.
        ext_fails(&with(&|v| drop(v.remove(3))), "no FMSPC entry");
        ext_fails(&with(&|v| drop(v.remove(2))), "no PCE-ID entry");
        ext_fails(&with(&|v| drop(v.remove(1))), "no TCB entry");
        ext_fails(&with(&|v| v.push(v[3].clone())), "duplicate entry");
        ext_fails(
            &with(&|v| v[3] = entry("4", tlv(0x04, &[0; 5]))),
            "FMSPC: 5 bytes, expected 6",
        );
        ext_fails(
            &with(&|v| v[3] = entry("4", int(5))),
            "FMSPC: expected an OCTET STRING",
        );
        ext_fails(&with(&|v| v[2] = entry("3", tlv(0x04, &[0; 3]))), "PCE-ID");
        ext_fails(&with(&|v| v[0] = entry("1", tlv(0x04, &[0; 15]))), "PPID");
        ext_fails(&with(&|v| v[4] = entry("5", int(1))), "SGX type");
        ext_fails(
            &with(&|v| v.push(entry("6", tlv(0x04, &[0; 3])))),
            "platform instance ID",
        );
        ext_fails(&with(&|v| v.push(entry("7", int(1)))), "configuration");
        // The TCB entry.
        let tcb = |edit: fn(&mut Vec<Vec<u8>>)| {
            let mut v = base_entries();
            v[1] = tcb_entry(edit);
            extension(v)
        };
        ext_fails(
            &tcb(|s| s[0] = entry("2.1", int(256))),
            "TCB component 1: 256 exceeds 255",
        );
        ext_fails(&tcb(|s| drop(s.remove(4))), "TCB component 5 missing");
        ext_fails(&tcb(|s| s.push(s[4].clone())), "duplicate TCB component 5");
        ext_fails(&tcb(|s| s[16] = entry("2.17", int(70_000))), "PCESVN");
        ext_fails(&tcb(|s| drop(s.remove(16))), "PCESVN missing");
        ext_fails(&tcb(|s| s.push(s[16].clone())), "duplicate PCESVN");
        ext_fails(&tcb(|s| drop(s.remove(17))), "CPUSVN missing");
        ext_fails(&tcb(|s| s.push(s[17].clone())), "duplicate CPUSVN");
        ext_fails(
            &tcb(|s| s[17] = entry("2.18", tlv(0x04, &[9; 16]))),
            "differs from the TCB components",
        );
        ext_fails(
            &tcb(|s| s.push(entry("2.19", int(0)))),
            "unexpected TCB entry",
        );
        ext_fails(
            &tcb(|s| s[0] = entry("2.1", tlv(0x04, &[1]))),
            "expected an INTEGER",
        );
        ext_fails(
            &tcb(|s| s[0] = entry("2.1", vec![0x02, 0x02, 0x00, 0x01])),
            "non-minimal",
        );
        // Strict DER around it.
        let mut trailing = ours.clone();
        trailing.push(0);
        ext_fails(&trailing, "trailing data");
        ext_fails(&tlv(0x31, &[]), "expected tag 0x30");
        ext_fails(&extension(vec![tlv(0x30, &tlv(0x06, &[1]))]), "truncated");
    }

    // -----------------------------------------------------------------
    // e, f. QE report and quote signatures.

    #[test]
    fn qe_report_and_quote_signatures() {
        let c = pki().collateral();
        // A QE report byte changed after the PCK key signed it.
        let mut p = good_parts();
        p.qe_report[0x102] ^= 1;
        fails(
            verify(&p.encode(), &c),
            "QE report signature does not verify with the PCK key",
        );
        // QE report data that binds other authentication data.
        let q = resigned(|p| p.qe_auth_data[0] ^= 1);
        fails(verify(&q, &c), "does not bind the attestation key");
        // QE report data that binds another attestation key.
        let q = resigned(|p| p.qe_report = pki().qe_report(&[7; 64], &p.qe_auth_data));
        fails(verify(&q, &c), "does not bind the attestation key");
        // Bytes 32..64 of the QE report data must be zero.
        let q = resigned(|p| p.qe_report[0x160] = 1);
        fails(verify(&q, &c), "bytes 32..64 are not zero");
        // A signed byte of the TD report body changed after signing.
        let mut p = good_parts();
        p.signed[HEADER_LEN + 200] ^= 1;
        fails(
            verify(&p.encode(), &c),
            "quote signature does not verify with the attestation key",
        );
        // A header byte too (PCESVN).
        let mut p = good_parts();
        p.signed[8] ^= 1;
        fails(verify(&p.encode(), &c), "quote signature does not verify");
        // Signatures that are not valid ECDSA values.
        let mut p = good_parts();
        p.signature = [0; 64];
        fails(
            verify(&p.encode(), &c),
            "quote signature: invalid ECDSA signature",
        );
        let mut p = good_parts();
        p.qe_report_signature = [0xff; 64];
        fails(
            verify(&p.encode(), &c),
            "QE report signature: invalid ECDSA signature",
        );
        // An attestation key that is not a P-256 point (QE report rebound).
        let q = resigned(|p| {
            p.attestation_key = [1; 64];
            p.qe_report = pki().qe_report(&p.attestation_key, &p.qe_auth_data);
        });
        fails(verify(&q, &c), "not a valid P-256 point");
        // A valid point that did not sign the quote (QE report rebound).
        let other = test_p256_key("other-attestation-key");
        let point = other.verifying_key().to_encoded_point(false);
        let q = resigned(|p| {
            p.attestation_key = point.as_bytes()[1..].try_into().unwrap();
            p.qe_report = pki().qe_report(&p.attestation_key, &p.qe_auth_data);
        });
        fails(verify(&q, &c), "quote signature does not verify");
    }

    // -----------------------------------------------------------------
    // i. TD attributes.

    #[test]
    fn td_attribute_policy() {
        check_td_attributes(TD_ATTR_SEPT_VE_DISABLE).unwrap();
        check_td_attributes(TD_ATTR_SEPT_VE_DISABLE | TD_ATTR_PKS | TD_ATTR_KL | TD_ATTR_PERFMON)
            .unwrap();
        let bad = |a: u64, want: &str| match check_td_attributes(a) {
            Err(VerifyError::Tdx(m)) => assert!(m.contains(want), "{a:#x}: {m}"),
            other => panic!("{a:#x}: {other:?}"),
        };
        bad(TD_ATTR_SEPT_VE_DISABLE | TD_ATTR_DEBUG, "debuggable");
        for bit in [1u32, 7, 8, 27, 29, 32, 45, 62] {
            bad(TD_ATTR_SEPT_VE_DISABLE | (1u64 << bit), "reserved bits");
        }
        bad(0, "SEPT_VE_DISABLE (bit 28) is not set");
        bad(TD_ATTR_PKS, "SEPT_VE_DISABLE");
        // Every bit is classified exactly once.
        let allowed =
            TD_ATTR_DEBUG | TD_ATTR_SEPT_VE_DISABLE | TD_ATTR_PKS | TD_ATTR_KL | TD_ATTR_PERFMON;
        assert_eq!(allowed & TD_ATTR_RESERVED, 0);
        assert_eq!(allowed | TD_ATTR_RESERVED, u64::MAX);
        assert_eq!(
            td_attributes_text(TD_ATTR_SEPT_VE_DISABLE | TD_ATTR_PERFMON),
            "0x8000000010000000 (SEPT_VE_DISABLE, PERFMON)"
        );
        // In a signed quote: debug and a reserved bit fail, PKS passes.
        let c = pki().collateral();
        let attrs = |v: u64| {
            pki().tdx_quote(&rd(), |q| {
                q[TD_ATTRIBUTES_OFFSET..TD_ATTRIBUTES_OFFSET + 8].copy_from_slice(&v.to_le_bytes())
            })
        };
        fails(verify(&attrs(0x1000_0001), &c), "debuggable");
        fails(verify(&attrs(0x1000_0002), &c), "reserved bits");
        fails(verify(&attrs(0), &c), "SEPT_VE_DISABLE");
        verify(&attrs(0x5000_0000), &c).unwrap();
    }

    // -----------------------------------------------------------------
    // c. CRLs.

    /// A CRL re-signed after `edit` changes its TBS.
    fn edited_crl(
        der: &[u8],
        key: &p256::ecdsa::SigningKey,
        edit: impl FnOnce(&mut x509_cert::crl::TbsCertList),
    ) -> Vec<u8> {
        let mut list = CertificateList::from_der(der).unwrap();
        edit(&mut list.tbs_cert_list);
        let sig: p256::ecdsa::Signature = key.sign(&list.tbs_cert_list.to_der().unwrap());
        list.signature = der::asn1::BitString::from_bytes(sig.to_der().as_bytes()).unwrap();
        list.to_der().unwrap()
    }

    #[test]
    fn crl_checks() {
        let q = good_quote();
        let with = |root: Option<Vec<u8>>, pck: Option<Vec<u8>>| TdxCollateral {
            root_ca_crl_der: root.or_else(|| pki().collateral().root_ca_crl_der),
            pck_crl_der: pck.or_else(|| pki().collateral().pck_crl_der),
            ..pki().collateral()
        };
        // Revocation of each certificate the verification relies on.
        fails(
            verify(
                &q,
                &with(Some(pki().root_ca_crl(&[tdx_serial::PCK_CA])), None),
            ),
            "PCK Platform CA,O=vopenshell test Intel,L=Santa Clara,ST=CA,C=US (serial 02) is revoked by the Intel SGX Root CA CRL",
        );
        fails(
            verify(
                &q,
                &with(Some(pki().root_ca_crl(&[tdx_serial::TCB_SIGNING])), None),
            ),
            "TCB Signing,O=vopenshell test Intel,L=Santa Clara,ST=CA,C=US (serial 04) is revoked",
        );
        fails(
            verify(
                &q,
                &with(None, Some(pki().pck_crl(&[tdx_serial::PCK_LEAF]))),
            ),
            "(serial 03) is revoked by the PCK CRL",
        );
        // The root's own serial in the root CRL is not a PCK chain member
        // it vouches for; an unrelated serial is fine.
        verify(&q, &with(Some(pki().root_ca_crl(&[1, 99])), None)).unwrap();
        // Validity window: thisUpdate <= now < nextUpdate.
        let ca = test_intel_name(cn::PCK_PLATFORM_CA);
        let pck = |this: u64, next: u64| pki().crl(&ca, pki().pck_ca_key(), &[], this, next);
        verify(&q, &with(None, Some(pck(TEST_NOW, TEST_NOW + 1)))).unwrap();
        fails(
            verify(&q, &with(None, Some(pck(TEST_NOW - 10, TEST_NOW)))),
            "PCK CRL expired at its nextUpdate",
        );
        fails(
            verify(&q, &with(None, Some(pck(TEST_NOW + 1, TEST_NOW + 10)))),
            "PCK CRL is not valid before",
        );
        let root_name = test_intel_name("Intel SGX Root CA");
        fails(
            verify(
                &q,
                &with(
                    Some(pki().crl(&root_name, pki().root_key(), &[], 0, TEST_NOW - 1)),
                    None,
                ),
            ),
            "Intel SGX Root CA CRL expired",
        );
        // Issuer and signer.
        fails(
            verify(
                &q,
                &with(
                    None,
                    Some(pki().crl(&ca, pki().root_key(), &[], 0, TEST_NOW + 9)),
                ),
            ),
            "PCK CRL signed by",
        );
        fails(
            verify(&q, &with(None, Some(pki().root_ca_crl(&[])))),
            "PCK CRL is issued by",
        );
        fails(
            verify(&q, &with(Some(pki().pck_crl(&[])), None)),
            "Intel SGX Root CA CRL is issued by",
        );
        // Structure.
        fails(
            verify(&q, &with(None, Some(vec![0x30, 0x00]))),
            "PCK CRL does not parse",
        );
        let mut trailing = pki().pck_crl(&[]);
        trailing.push(0);
        fails(
            verify(&q, &with(None, Some(trailing))),
            "PCK CRL does not parse",
        );
        fails(
            verify(&q, &with(None, Some(vec![0x30; MAX_CRL_LEN + 1]))),
            "exceeds",
        );
        let good = pki().pck_crl(&[5]);
        let key = pki().pck_ca_key();
        fails(
            verify(
                &q,
                &with(
                    None,
                    Some(edited_crl(&good, key, |t| {
                        t.version = x509_cert::Version::V1
                    })),
                ),
            ),
            "not a version 2 CRL",
        );
        fails(
            verify(
                &q,
                &with(
                    None,
                    Some(edited_crl(&good, key, |t| {
                        t.crl_extensions.as_mut().unwrap()[0].critical = true
                    })),
                ),
            ),
            "PCK CRL has a critical extension",
        );
        fails(
            verify(
                &q,
                &with(
                    None,
                    Some(edited_crl(&good, key, |t| {
                        t.revoked_certificates.as_mut().unwrap()[0].crl_entry_extensions =
                            Some(vec![Extension {
                                extn_id: ObjectIdentifier::new_unwrap("2.5.29.21"),
                                critical: true,
                                extn_value: OctetString::new(vec![0x0a, 0x01, 0x01]).unwrap(),
                            }])
                    })),
                ),
            ),
            "an entry with a critical extension",
        );
        fails(
            verify(
                &q,
                &with(None, Some(edited_crl(&good, key, |t| t.next_update = None))),
            ),
            "has no nextUpdate",
        );
        // An entry extension that is not critical (a reason code) is fine.
        verify(
            &q,
            &with(
                None,
                Some(edited_crl(&good, key, |t| {
                    t.revoked_certificates.as_mut().unwrap()[0].crl_entry_extensions =
                        Some(vec![Extension {
                            extn_id: ObjectIdentifier::new_unwrap("2.5.29.21"),
                            critical: false,
                            extn_value: OctetString::new(vec![0x0a, 0x01, 0x01]).unwrap(),
                        }])
                })),
            ),
        )
        .unwrap();
    }

    /// RFC 5280 6.3.3 (f): a CRL is accepted only from an issuer whose
    /// keyUsage, if present, includes cRLSign (the PCK CA for the PCK CRL,
    /// the pinned root for the root CA CRL).
    #[test]
    fn crl_issuer_key_usage_must_allow_crl_signing() {
        let c = pki().collateral();
        let root_cn = "Intel SGX Root CA";
        // A PCK CA (Intel's name and the test CA key) that may sign
        // certificates but not CRLs: the PCK leaf still chains through it,
        // but the PCK CRL it signed is refused.
        let ca = |exts: Vec<Extension>| {
            test_p256_cert(
                &test_intel_name(cn::PCK_PLATFORM_CA),
                &test_intel_name(root_cn),
                tdx_serial::PCK_CA,
                pki().pck_ca_key(),
                exts,
                FAR,
                pki().root_key(),
            )
        };
        let no_crl_sign = ca(test_ca_extensions_without_crl_sign(Some(0)));
        let q = with_pem(test_pem(&[
            &pki().pck_leaf_der,
            &no_crl_sign,
            &pki().root_der,
        ]));
        fails(
            verify(&q, &c),
            "PCK CRL: its issuer CN=Intel SGX PCK Platform CA",
        );
        fails(verify(&q, &c), "has a keyUsage without cRLSign");
        // Without that CRL nothing fails: missing collateral.
        not_ready(
            verify(
                &q,
                &TdxCollateral {
                    pck_crl_der: None,
                    ..c.clone()
                },
            ),
            "Intel TDX collateral: PCK CRL",
        );
        // A PCK CA without a keyUsage extension is not restricted.
        let mut no_ku = test_ca_extensions(Some(0));
        no_ku.retain(|e| e.extn_id != ObjectIdentifier::new_unwrap("2.5.29.15"));
        assert_eq!(no_ku.len(), 1);
        let q = with_pem(test_pem(&[&pki().pck_leaf_der, &ca(no_ku)]));
        verify(&q, &c).unwrap();
        // The same rule for the pinned root and the root CA CRL.
        let root = test_p256_cert(
            &test_intel_name(root_cn),
            &test_intel_name(root_cn),
            tdx_serial::ROOT,
            pki().root_key(),
            test_ca_extensions_without_crl_sign(Some(1)),
            FAR,
            pki().root_key(),
        );
        let roots = [root];
        fails(
            verify_at(&good_quote(), Some(&c), &roots, 0, TEST_NOW),
            "Intel SGX Root CA CRL: its issuer CN=Intel SGX Root CA",
        );
        // Everything else verifies with that root: without the root CA CRL
        // it is missing collateral, not a failure.
        not_ready(
            verify_at(
                &good_quote(),
                Some(&TdxCollateral {
                    root_ca_crl_der: None,
                    ..c.clone()
                }),
                &roots,
                0,
                TEST_NOW,
            ),
            "Intel TDX collateral: Intel SGX Root CA CRL",
        );
        // The test PKI's CAs have cRLSign.
        for der in [&pki().root_der, &pki().pck_ca_der] {
            let ku = x509::parse_cert(der).unwrap().key_usage().unwrap().unwrap();
            assert!(ku.crl_sign() && ku.key_cert_sign());
        }
    }

    // -----------------------------------------------------------------
    // Collateral presence.

    #[test]
    fn missing_collateral_is_not_ready() {
        let q = good_quote();
        not_ready(
            verify_at(&q, None, &test_roots(), 0, TEST_NOW),
            "no Intel TDX collateral",
        );
        let c = pki().collateral();
        not_ready(
            verify(
                &q,
                &TdxCollateral {
                    tcb_info: None,
                    ..c.clone()
                },
            ),
            "Intel TDX collateral: TCB info",
        );
        not_ready(
            verify(
                &q,
                &TdxCollateral {
                    qe_identity: None,
                    ..c.clone()
                },
            ),
            "Intel TDX collateral: QE identity",
        );
        not_ready(
            verify(
                &q,
                &TdxCollateral {
                    pck_crl_der: None,
                    ..c.clone()
                },
            ),
            "Intel TDX collateral: PCK CRL",
        );
        not_ready(
            verify(
                &q,
                &TdxCollateral {
                    root_ca_crl_der: None,
                    ..c.clone()
                },
            ),
            "Intel TDX collateral: Intel SGX Root CA CRL",
        );
        not_ready(
            verify(&q, &TdxCollateral::default()),
            "TCB info, QE identity, PCK CRL, Intel SGX Root CA CRL",
        );
        // An empty issuer chain is a missing item too.
        let mut c2 = c.clone();
        c2.tcb_info.as_mut().unwrap().issuer_chain_der.clear();
        not_ready(
            verify(&q, &c2),
            "Intel TDX collateral: TCB info issuer chain",
        );
        let mut c2 = c.clone();
        c2.qe_identity.as_mut().unwrap().issuer_chain_der.clear();
        not_ready(
            verify(&q, &c2),
            "Intel TDX collateral: QE identity issuer chain",
        );
        // A forged quote fails whatever the collateral.
        let mut p = good_parts();
        p.signed[HEADER_LEN + 300] ^= 1;
        fails(
            verify_at(&p.encode(), None, &test_roots(), 0, TEST_NOW),
            "quote signature",
        );
    }

    /// [`TdxCollateral`] without the root CA CRL.
    fn without_root_crl(c: TdxCollateral) -> TdxCollateral {
        TdxCollateral {
            root_ca_crl_der: None,
            ..c
        }
    }

    /// The test collateral whose signed TCB info has one byte changed after
    /// signing (tcbEvaluationDataNumber 20 to 29).
    fn tampered_tcb_info() -> TdxCollateral {
        let mut c = pki().collateral();
        let body = &mut c.tcb_info.as_mut().unwrap().body;
        let needle = b"\"tcbEvaluationDataNumber\":20";
        let i = body
            .windows(needle.len())
            .position(|w| w == needle)
            .unwrap();
        body[i + needle.len() - 1] = b'9';
        c
    }

    /// A missing collateral item never masks a failure the available items
    /// show: every check whose inputs are present runs, the first failure
    /// wins, and NOT_READY remains only when nothing available fails.
    #[test]
    fn missing_collateral_never_masks_a_failure() {
        let q = good_quote();
        let c = pki().collateral();
        // Tampered, expired or OutOfDate TCB info with the root CA CRL
        // missing.
        fails(
            verify(&q, &without_root_crl(tampered_tcb_info())),
            "Intel's signature over the TCB info does not verify",
        );
        fails(
            verify(
                &q,
                &without_root_crl(with_tcb(|t| {
                    t.issue_date = intel_time(TEST_NOW - 40 * 86_400);
                    t.next_update = intel_time(TEST_NOW - 10 * 86_400);
                })),
            ),
            "TCB info expired at its nextUpdate",
        );
        fails(
            verify(
                &q,
                &without_root_crl(with_tcb(|t| {
                    t.tcb_levels[0].tcb_status = "OutOfDate".into()
                })),
            ),
            "the TCB is not up to date: platform OutOfDate",
        );
        // The PCK CRL revoking the PCK leaf, with the root CA CRL missing.
        fails(
            verify(
                &q,
                &without_root_crl(TdxCollateral {
                    pck_crl_der: Some(pki().pck_crl(&[tdx_serial::PCK_LEAF])),
                    ..c.clone()
                }),
            ),
            "(serial 03) is revoked by the PCK CRL",
        );
        // The root CA CRL revoking the PCK CA, with the PCK CRL missing; or
        // revoking the TCB signing certificate that signed the QE identity,
        // with the TCB info missing (the signers used are covered).
        fails(
            verify(
                &q,
                &TdxCollateral {
                    root_ca_crl_der: Some(pki().root_ca_crl(&[tdx_serial::PCK_CA])),
                    pck_crl_der: None,
                    ..c.clone()
                },
            ),
            "(serial 02) is revoked by the Intel SGX Root CA CRL",
        );
        fails(
            verify(
                &q,
                &TdxCollateral {
                    root_ca_crl_der: Some(pki().root_ca_crl(&[tdx_serial::TCB_SIGNING])),
                    tcb_info: None,
                    ..c.clone()
                },
            ),
            "(serial 04) is revoked by the Intel SGX Root CA CRL",
        );
        // A malformed CRL with the other CRL missing.
        fails(
            verify(
                &q,
                &without_root_crl(TdxCollateral {
                    pck_crl_der: Some(vec![0x30, 0x00]),
                    ..c.clone()
                }),
            ),
            "PCK CRL does not parse",
        );
        // A QE identity that does not match the QE, or whose QE level is
        // not UpToDate, with the TCB info missing; a platform level that is
        // not UpToDate with the QE identity missing: a known status that is
        // not UpToDate FAILs even if another is unknown.
        fails(
            verify(
                &q,
                &TdxCollateral {
                    tcb_info: None,
                    ..with_qe(|i| i.mrsigner = "00".repeat(32))
                },
            ),
            "QE MRSIGNER",
        );
        fails(
            verify(
                &q,
                &TdxCollateral {
                    tcb_info: None,
                    ..with_qe(|i| i.tcb_levels[0].tcb_status = "Revoked".into())
                },
            ),
            "the TCB is not up to date: QE (ISVSVN 4) Revoked",
        );
        fails(
            verify(
                &q,
                &TdxCollateral {
                    qe_identity: None,
                    ..with_tcb(|t| t.tcb_levels[0].tcb_status = "OutOfDate".into())
                },
            ),
            "the TCB is not up to date: platform OutOfDate; TDX module TDX_01 (ISVSVN 15) UpToDate",
        );
        // A TCB info below the minimum with the QE identity missing.
        fails(
            verify_at(
                &q,
                Some(&TdxCollateral {
                    qe_identity: None,
                    ..c.clone()
                }),
                &test_roots(),
                21,
                TEST_NOW,
            ),
            "TCB info tcbEvaluationDataNumber 20 is below the minimum 21",
        );
        // An item without its issuer chain counts as missing; the other
        // items are still checked.
        let mut no_chain = TdxCollateral {
            pck_crl_der: Some(pki().pck_crl(&[tdx_serial::PCK_LEAF])),
            ..c.clone()
        };
        no_chain.tcb_info.as_mut().unwrap().issuer_chain_der.clear();
        fails(verify(&q, &no_chain), "revoked by the PCK CRL");
        // Nothing available fails: NOT_READY, naming every missing item.
        not_ready(
            verify(&q, &without_root_crl(c.clone())),
            "Intel TDX collateral: Intel SGX Root CA CRL",
        );
        let mut c2 = without_root_crl(c.clone());
        c2.qe_identity.as_mut().unwrap().issuer_chain_der.clear();
        match verify(&q, &c2) {
            Err(VerifyError::MissingCollateral(m)) => assert_eq!(
                m,
                "Intel TDX collateral: QE identity issuer chain, Intel SGX Root CA CRL"
            ),
            other => panic!("{other:?}"),
        }
        // Several failures: the first in the fixed order (g, h, root CA
        // CRL, PCK CRL, status) is reported, every time.
        let several = without_root_crl(TdxCollateral {
            pck_crl_der: Some(pki().pck_crl(&[tdx_serial::PCK_LEAF])),
            ..with_tcb(|t| t.tcb_levels[0].tcb_status = "OutOfDate".into())
        });
        let first = format!("{:?}", verify(&q, &several));
        assert!(first.contains("revoked by the PCK CRL"), "{first}");
        assert!(!first.contains("OutOfDate"), "{first}");
        for _ in 0..3 {
            assert_eq!(format!("{:?}", verify(&q, &several)), first);
        }
    }

    /// Without a pinned root the checks that need only the quote still
    /// run: a forged or debug quote FAILs; a good one is NOT_READY. No
    /// collateral item can be authenticated without the root, so a change
    /// only Intel's signature shows (a tampered byte) is NOT_READY; what
    /// the items show on their own is checked
    /// (`unauthenticated_items_are_still_checked`).
    #[test]
    fn missing_pinned_root_never_masks_a_failure() {
        let c = pki().collateral();
        let no_root = |q: &[u8], c: Option<&TdxCollateral>| verify_at(q, c, &[], 0, TEST_NOW);
        let mut p = good_parts();
        p.signed[HEADER_LEN + 200] ^= 1;
        fails(
            no_root(&p.encode(), Some(&c)),
            "quote signature does not verify",
        );
        fails(
            no_root(&p.encode(), None),
            "quote signature does not verify",
        );
        let debug = pki().tdx_quote(&rd(), |q| q[TD_ATTRIBUTES_OFFSET] |= 1);
        fails(no_root(&debug, Some(&c)), "debuggable");
        let mut p = good_parts();
        p.qe_report[0x102] ^= 1;
        fails(
            no_root(&p.encode(), None),
            "QE report signature does not verify with the PCK key",
        );
        fails(
            no_root(&with_pem(test_pem(&[b"\x30\x00"])), Some(&c)),
            "PCK certificate chain",
        );
        let other = test_p256_cert(
            &test_intel_name("Intel SGX PCK Certificate X"),
            &test_intel_name(cn::PCK_PLATFORM_CA),
            tdx_serial::PCK_LEAF,
            pki().pck_key(),
            test_leaf_extensions(vec![default_sgx_ext()]),
            FAR,
            pki().pck_ca_key(),
        );
        fails(
            no_root(&with_pem(test_pem(&[&other, &pki().pck_ca_der])), None),
            "PCK leaf has CN",
        );
        // A good quote: NOT_READY, naming the root and missing collateral.
        not_ready(
            no_root(&good_quote(), Some(&c)),
            "no pinned Intel SGX Root CA",
        );
        match no_root(&good_quote(), None) {
            Err(VerifyError::MissingCollateral(m)) => assert_eq!(
                m,
                "no pinned Intel SGX Root CA; no Intel TDX collateral (TCB info, QE identity, PCK CRL, Intel SGX Root CA CRL)"
            ),
            other => panic!("{other:?}"),
        }
        match no_root(&good_quote(), Some(&without_root_crl(tampered_tcb_info()))) {
            Err(VerifyError::MissingCollateral(m)) => assert_eq!(
                m,
                "no pinned Intel SGX Root CA; Intel TDX collateral: Intel SGX Root CA CRL"
            ),
            other => panic!("{other:?}"),
        }
        // With the root, the same tampered collateral FAILs.
        fails(
            verify(&good_quote(), &without_root_crl(tampered_tcb_info())),
            "does not verify",
        );
    }

    /// An item that cannot be authenticated (its issuer chain or the
    /// pinned root missing) is still checked, all but what needs the
    /// missing input: a failure it shows on its own FAILs, whatever is
    /// missing; only an item with nothing wrong but its authentication is
    /// NOT_READY (review 6, finding 1).
    #[test]
    fn unauthenticated_items_are_still_checked() {
        let q = good_quote();
        let c = pki().collateral();
        let no_root = |q: &[u8], c: Option<&TdxCollateral>| verify_at(q, c, &[], 0, TEST_NOW);
        let no_chains = |mut c: TdxCollateral| {
            for sj in [&mut c.tcb_info, &mut c.qe_identity].into_iter().flatten() {
                sj.issuer_chain_der.clear();
            }
            c
        };
        fn body(sj: &mut Option<SignedJson>, b: &[u8]) {
            sj.as_mut().unwrap().body = b.to_vec();
        }

        // a. The PCK leaf and its issuer in the quote, without a pinned
        // root: their validity windows at now.
        let expired_leaf = leaf(
            cn::PCK_LEAF,
            cn::PCK_PLATFORM_CA,
            pki().pck_ca_key(),
            test_leaf_extensions(vec![default_sgx_ext()]),
            TEST_NOW - 1,
        );
        let q_leaf = with_pem(test_pem(&[&expired_leaf, &pki().pck_ca_der]));
        fails(no_root(&q_leaf, None), "PCK certificate chain: ");
        fails(no_root(&q_leaf, Some(&c)), "expired at");
        // With the root the same leaf FAILs the same way.
        fails(verify(&q_leaf, &c), "expired at");
        let expired_ca = test_p256_cert(
            &test_intel_name(cn::PCK_PLATFORM_CA),
            &test_intel_name("Intel SGX Root CA"),
            tdx_serial::PCK_CA,
            pki().pck_ca_key(),
            test_ca_extensions(Some(0)),
            TEST_NOW - 1,
            pki().root_key(),
        );
        let q_ca = with_pem(test_pem(&[&pki().pck_leaf_der, &expired_ca]));
        fails(no_root(&q_ca, None), "Intel SGX PCK Platform CA");
        fails(no_root(&q_ca, None), "expired at");
        fails(verify(&q_ca, &c), "expired at");
        // A valid copy of the issuer next to the expired one suffices.
        not_ready(
            no_root(
                &with_pem(test_pem(&[
                    &pki().pck_leaf_der,
                    &expired_ca,
                    &pki().pck_ca_der,
                ])),
                None,
            ),
            "no pinned Intel SGX Root CA",
        );
        // Not yet valid.
        fails(verify_at(&q, None, &[], 0, 0), "not valid before");
        // The leaf alone (no issuer in the quote): its own window only.
        not_ready(
            no_root(&with_pem(test_pem(&[&pki().pck_leaf_der])), None),
            "no pinned Intel SGX Root CA",
        );

        // b. Signed JSON without its issuer chain, or without the pinned
        // root: everything but Intel's signature.
        let tcb_unsigned = |edit: &dyn Fn(&mut TdxCollateral)| {
            let mut c = no_chains(pki().collateral());
            edit(&mut c);
            c
        };
        type Edit = fn(&mut TdxCollateral);
        let edits: [(Edit, &str); 5] = [
            (
                |c| body(&mut c.tcb_info, b"not json"),
                "TCB info: expected ident",
            ),
            (
                |c| body(&mut c.tcb_info, &[0xff, 0xfe]),
                "TCB info is not UTF-8",
            ),
            (
                |c| body(&mut c.tcb_info, &vec![b' '; MAX_COLLATERAL_JSON_LEN + 1]),
                "TCB info of 262145 bytes exceeds",
            ),
            (
                |c| body(&mut c.qe_identity, b"not json"),
                "QE identity: expected ident",
            ),
            // The QE identity's body (and key) in the TCB info's place.
            (
                |c| c.tcb_info = c.qe_identity.clone(),
                "missing field `tcbInfo`",
            ),
        ];
        for (edit, want) in edits {
            fails(verify(&q, &tcb_unsigned(&edit)), want);
            // The same body without the pinned root FAILs, and so it does
            // with everything (the chain changes nothing).
            let mut with_chains = pki().collateral();
            edit(&mut with_chains);
            fails(no_root(&q, Some(&with_chains)), want);
            fails(verify(&q, &with_chains), want);
        }
        // The signature's form: 128 hex digits holding a valid r||s.
        let sig_edit = |f: &dyn Fn(&str) -> String| {
            let mut c = no_chains(pki().collateral());
            let sj = c.tcb_info.as_mut().unwrap();
            let text = String::from_utf8(sj.body.clone()).unwrap();
            let i = text.find("\"signature\":\"").unwrap() + 13;
            let sig = text[i..i + 128].to_string();
            sj.body = text.replacen(&sig, &f(&sig), 1).into_bytes();
            c
        };
        fails(
            verify(&q, &sig_edit(&|s| s[2..].to_string())),
            "TCB info signature: 126 hex digits",
        );
        fails(
            verify(&q, &sig_edit(&|s| format!("zz{}", &s[2..]))),
            "TCB info signature: not hex",
        );
        fails(
            verify(&q, &sig_edit(&|_| "0".repeat(128))),
            "TCB info signature: invalid ECDSA signature",
        );
        // A wrong but well-formed signature cannot be told without the
        // chain: NOT_READY.
        not_ready(
            verify(&q, &sig_edit(&|s| format!("{}00", &s[..126]))),
            "Intel TDX collateral: TCB info issuer chain, QE identity issuer chain",
        );
        // Typed fields, id, version, dates, the evaluation data number, the
        // comparisons with the quote and the statuses.
        let unsigned_tcb =
            |edit: &dyn Fn(&mut crate::test_support::TestTcbInfo)| no_chains(with_tcb(|t| edit(t)));
        let unsigned_qe = |edit: &dyn Fn(&mut crate::test_support::TestQeIdentity)| {
            no_chains(with_qe(|i| edit(i)))
        };
        for (c, want) in [
            (
                unsigned_tcb(&|t| {
                    t.issue_date = intel_time(TEST_NOW - 40 * 86_400);
                    t.next_update = intel_time(TEST_NOW - 10 * 86_400);
                }),
                "TCB info expired at its nextUpdate",
            ),
            (
                unsigned_tcb(&|t| t.issue_date = "2026-13-01T00:00:00Z".into()),
                "TCB info issueDate",
            ),
            (
                unsigned_tcb(&|t| t.id = "SGX".into()),
                "TCB info id \"SGX\"",
            ),
            (unsigned_tcb(&|t| t.version = 2), "TCB info version 2"),
            (unsigned_tcb(&|t| t.fmspc = "00".repeat(6)), "is for FMSPC"),
            (
                unsigned_tcb(&|t| t.tcb_levels[0].tcb_status = "OutOfDate".into()),
                "the TCB is not up to date: platform OutOfDate",
            ),
            (
                unsigned_qe(&|i| {
                    i.issue_date = intel_time(TEST_NOW - 40 * 86_400);
                    i.next_update = intel_time(TEST_NOW - 10 * 86_400);
                }),
                "QE identity expired at its nextUpdate",
            ),
            (
                unsigned_qe(&|i| i.mrsigner = "00".repeat(32)),
                "QE MRSIGNER",
            ),
            (unsigned_qe(&|i| i.miscselect = "0".into()), "miscselect"),
        ] {
            fails(verify(&q, &c), want);
            fails(no_root(&q, Some(&c)), want);
        }
        fails(
            verify_at(&q, Some(&no_chains(c.clone())), &test_roots(), 21, TEST_NOW),
            "QE identity tcbEvaluationDataNumber 20 is below the minimum 21",
        );
        fails(
            verify_at(&q, Some(&c), &[], 21, TEST_NOW),
            "QE identity tcbEvaluationDataNumber 20 is below the minimum 21",
        );

        // c. A CRL without its issuer (no pinned root): DER, version,
        // algorithm, dates and critical extensions.
        for (crl, want) in [
            (vec![0x30, 0x00], "does not parse"),
            (
                pki().crl(
                    &test_intel_name("Intel SGX Root CA"),
                    pki().root_key(),
                    &[],
                    TEST_NOW - 40 * 86_400,
                    TEST_NOW - 1,
                ),
                "expired at its nextUpdate",
            ),
            (
                pki().crl(
                    &test_intel_name("Intel SGX Root CA"),
                    pki().root_key(),
                    &[],
                    TEST_NOW + 1,
                    TEST_NOW + 86_400,
                ),
                "is not valid before",
            ),
        ] {
            let root_crl = TdxCollateral {
                root_ca_crl_der: Some(crl.clone()),
                ..c.clone()
            };
            fails(no_root(&q, Some(&root_crl)), "Intel SGX Root CA CRL");
            fails(no_root(&q, Some(&root_crl)), want);
            fails(verify(&q, &root_crl), want);
            let pck_crl = TdxCollateral {
                pck_crl_der: Some(crl),
                ..c.clone()
            };
            fails(no_root(&q, Some(&pck_crl)), "PCK CRL");
            fails(no_root(&q, Some(&pck_crl)), want);
        }
        // What needs the issuer is not checked without it: the issuer's
        // name, the signature and the revocation entries.
        for crl in [
            pki().pck_crl(&[tdx_serial::PCK_LEAF]),
            pki().root_ca_crl(&[tdx_serial::PCK_CA]),
        ] {
            let swapped = TdxCollateral {
                root_ca_crl_der: Some(crl.clone()),
                pck_crl_der: Some(crl),
                ..c.clone()
            };
            not_ready(no_root(&q, Some(&swapped)), "no pinned Intel SGX Root CA");
            fails(verify(&q, &swapped), "Intel SGX Root CA CRL");
        }

        // Nothing wrong but the authentication: NOT_READY, naming what is
        // missing.
        match verify(&q, &no_chains(c.clone())) {
            Err(VerifyError::MissingCollateral(m)) => assert_eq!(
                m,
                "Intel TDX collateral: TCB info issuer chain, QE identity issuer chain"
            ),
            other => panic!("{other:?}"),
        }
        match no_root(&q, Some(&no_chains(c.clone()))) {
            Err(VerifyError::MissingCollateral(m)) => assert_eq!(
                m,
                "no pinned Intel SGX Root CA; Intel TDX collateral: TCB info issuer chain, QE identity issuer chain"
            ),
            other => panic!("{other:?}"),
        }
        not_ready(
            verify(&q, &no_chains(tampered_tcb_info())),
            "TCB info issuer chain",
        );
        not_ready(no_root(&q, Some(&c)), "no pinned Intel SGX Root CA");
    }

    // -----------------------------------------------------------------
    // g. QE identity.

    /// Signs `text` (the exact value bytes) with the test TCB signing key.
    fn signed_raw(key: &str, text: &str) -> SignedJson {
        let sig: p256::ecdsa::Signature = pki().tcb_key().sign(text.as_bytes());
        SignedJson {
            body: format!(
                "{{\"{key}\":{text},\"signature\":\"{}\"}}",
                hex::encode(sig.to_bytes())
            )
            .into_bytes(),
            issuer_chain_der: vec![pki().tcb_signing_der.clone(), pki().root_der.clone()],
        }
    }

    fn with_qe(edit: impl FnOnce(&mut crate::test_support::TestQeIdentity)) -> TdxCollateral {
        pki().collateral_with_qe_identity(edit)
    }

    fn with_qe_body(sj: SignedJson) -> TdxCollateral {
        TdxCollateral {
            qe_identity: Some(sj),
            ..pki().collateral()
        }
    }

    #[test]
    fn qe_identity_checks() {
        let q = good_quote();
        let v = |c: TdxCollateral| verify(&q, &c);
        fails(v(with_qe(|i| i.id = "QE".into())), "QE identity id \"QE\"");
        fails(
            v(with_qe(|i| i.version = 3)),
            "QE identity version 3, expected 2",
        );
        fails(
            v(with_qe(|i| i.next_update = intel_time(TEST_NOW))),
            "QE identity expired at its nextUpdate",
        );
        fails(
            v(with_qe(|i| i.issue_date = intel_time(TEST_NOW + 1))),
            "QE identity is issued in the future",
        );
        fails(
            v(with_qe(|i| i.issue_date = "2026-10-05".into())),
            "is not YYYY-MM-DDThh:mm:ssZ",
        );
        fails(
            verify_at(&q, Some(&pki().collateral()), &test_roots(), 21, TEST_NOW),
            "QE identity tcbEvaluationDataNumber 20 is below the minimum 21",
        );
        fails(
            v(with_qe(|i| i.miscselect = "01000000".into())),
            "QE MISCSELECT",
        );
        // Masked bits are ignored; expected bits outside the mask fail.
        v(with_qe(|i| {
            i.miscselect_mask = "00000000".into();
            i.attributes = "0".repeat(32);
            i.attributes_mask = "0".repeat(32);
        }))
        .unwrap();
        fails(
            v(with_qe(|i| i.attributes_mask = "0".repeat(32))),
            "QE ATTRIBUTES",
        );
        fails(
            v(with_qe(|i| i.attributes = format!("13{}", "0".repeat(30)))),
            "QE ATTRIBUTES",
        );
        fails(v(with_qe(|i| i.mrsigner = "00".repeat(32))), "QE MRSIGNER");
        fails(v(with_qe(|i| i.isvprodid = 3)), "QE ISVPRODID 2 differs");
        fails(
            v(with_qe(|i| i.tcb_levels.retain(|l| l.tcb.isvsvn > 4))),
            "QE ISVSVN 4 is below every TCB level",
        );
        fails(
            v(with_qe(|i| i.tcb_levels.clear())),
            "below every TCB level",
        );
        fails(
            v(with_qe(|i| {
                i.tcb_levels[0].tcb_status = "OutOfDate".into();
                i.tcb_levels[0].advisory_ids = vec!["INTEL-SA-00001".into()];
            })),
            "QE (ISVSVN 4) OutOfDate (INTEL-SA-00001)",
        );
        // A higher QE level wins only if the QE meets it: levels are
        // searched in order.
        v(with_qe(|i| {
            i.tcb_levels.insert(
                0,
                crate::test_support::TestIsvTcbLevel {
                    tcb: crate::test_support::TestIsvSvn { isvsvn: 9 },
                    tcb_date: "2026-01-01T00:00:00Z".into(),
                    tcb_status: "UpToDate".into(),
                    advisory_ids: Vec::new(),
                },
            );
            i.tcb_levels[1].tcb_status = "UpToDate".into();
        }))
        .unwrap();
        // Hex fields.
        fails(
            v(with_qe(|i| i.mrsigner.pop().map(drop).unwrap())),
            "63 hex digits",
        );
        fails(v(with_qe(|i| i.mrsigner = "zz".repeat(32))), "not hex");
        fails(v(with_qe(|i| i.miscselect = "0000".into())), "miscselect");
        // Lowercase hex is accepted.
        v(with_qe(|i| i.mrsigner = i.mrsigner.to_lowercase())).unwrap();
    }

    #[test]
    fn signed_json_rules() {
        let q = good_quote();
        let qe = serde_json::to_value(pki().qe_identity()).unwrap();
        let v = |c: TdxCollateral| verify(&q, &c);
        // Unknown fields, inside and around the signed value, are ignored.
        let mut extra = qe.clone();
        extra["futureField"] = serde_json::json!({"a": [1, 2]});
        v(with_qe_body(pki().sign_json("enclaveIdentity", &extra))).unwrap();
        let mut sj = pki().sign_json("enclaveIdentity", &qe);
        let text = String::from_utf8(sj.body.clone()).unwrap();
        sj.body = text.replacen("{", "{\"note\":\"x\", ", 1).into_bytes();
        v(with_qe_body(sj)).unwrap();
        // The signature covers the exact bytes: a pretty-printed value
        // signed as such verifies; the same value re-encoded does not.
        let pretty = serde_json::to_string_pretty(&qe).unwrap();
        let sj = signed_raw("enclaveIdentity", &pretty);
        v(with_qe_body(sj.clone())).unwrap();
        let compact = String::from_utf8(sj.body.clone())
            .unwrap()
            .replace(&pretty, &serde_json::to_string(&qe).unwrap());
        fails(
            v(with_qe_body(SignedJson {
                body: compact.into_bytes(),
                ..sj.clone()
            })),
            "Intel's signature over the QE identity does not verify",
        );
        // Whitespace outside the signed value does not matter.
        let spaced = String::from_utf8(sj.body.clone()).unwrap().replacen(
            "\"enclaveIdentity\":",
            " \"enclaveIdentity\" :\n",
            1,
        );
        v(with_qe_body(SignedJson {
            body: spaced.into_bytes(),
            ..sj.clone()
        }))
        .unwrap();
        // Duplicate keys: top level and inside the value.
        let body = String::from_utf8(pki().sign_json("enclaveIdentity", &qe).body).unwrap();
        let value = serde_json::to_string(&qe).unwrap();
        let dup_top = body.replacen(
            "\"signature\"",
            &format!("\"enclaveIdentity\":{value},\"signature\""),
            1,
        );
        fails(
            v(with_qe_body(SignedJson {
                body: dup_top.into_bytes(),
                ..sj.clone()
            })),
            "duplicate field `enclaveIdentity`",
        );
        let dup_sig = format!("{},\"signature\":\"00\"}}", &body[..body.len() - 1]);
        fails(
            v(with_qe_body(SignedJson {
                body: dup_sig.into_bytes(),
                ..sj.clone()
            })),
            "duplicate field `signature`",
        );
        let inner_dup = value.replacen("\"id\":\"TD_QE\"", "\"id\":\"TD_QE\",\"id\":\"TD_QE\"", 1);
        fails(
            v(with_qe_body(signed_raw("enclaveIdentity", &inner_dup))),
            "duplicate field `id`",
        );
        // Types of the fields used are strict.
        let mut wrong = qe.clone();
        wrong["isvprodid"] = serde_json::json!("2");
        fails(
            v(with_qe_body(pki().sign_json("enclaveIdentity", &wrong))),
            "invalid type",
        );
        let mut wrong = qe.clone();
        wrong.as_object_mut().unwrap().remove("mrsigner");
        fails(
            v(with_qe_body(pki().sign_json("enclaveIdentity", &wrong))),
            "missing field `mrsigner`",
        );
        // The envelope: wrong key, not JSON, not UTF-8, too big.
        fails(
            v(with_qe_body(pki().sign_json("tcbInfo", &qe))),
            "missing field `enclaveIdentity`",
        );
        let raw = |body: Vec<u8>| with_qe_body(SignedJson { body, ..sj.clone() });
        fails(v(raw(b"not json".to_vec())), "QE identity");
        fails(v(raw(vec![0xff, 0xfe])), "QE identity is not UTF-8");
        fails(v(raw(vec![b' '; MAX_COLLATERAL_JSON_LEN + 1])), "exceeds");
        // The signature: length, hex, value, signer.
        let tamper_sig = |f: &dyn Fn(&str) -> String| {
            let body = String::from_utf8(pki().sign_json("enclaveIdentity", &qe).body).unwrap();
            let i = body.find("\"signature\":\"").unwrap() + 13;
            let sig = &body[i..i + 128];
            raw(body.replacen(sig, &f(sig), 1).into_bytes())
        };
        fails(v(tamper_sig(&|s| s[2..].to_string())), "126 hex digits");
        fails(v(tamper_sig(&|s| format!("zz{}", &s[2..]))), "not hex");
        fails(
            v(tamper_sig(&|s| format!("{}00", &s[..126]))),
            "does not verify",
        );
        fails(
            v(tamper_sig(&|_| "0".repeat(128))),
            "invalid ECDSA signature",
        );
    }

    #[test]
    fn tcb_signing_chain_rules() {
        let q = good_quote();
        let c = pki().collateral();
        let with_chain = |chain: Vec<Vec<u8>>| {
            let mut c = c.clone();
            c.tcb_info.as_mut().unwrap().issuer_chain_der = chain;
            c
        };
        // The root copy in the chain is optional and never trusted.
        verify(&q, &with_chain(vec![pki().tcb_signing_der.clone()])).unwrap();
        fails(
            verify(&q, &with_chain(vec![pki().tcb_signing_der.clone(); 4])),
            "at most 3",
        );
        fails(
            verify(&q, &with_chain(vec![vec![0x30, 0]])),
            "TCB info issuer chain",
        );
        // Signed by a certificate that is not the TCB signing one.
        let root_cn = "Intel SGX Root CA";
        let wrong_cn = test_p256_cert(
            &test_intel_name("Intel SGX TCB Signing X"),
            &test_intel_name(root_cn),
            4,
            pki().tcb_key(),
            test_leaf_extensions(Vec::new()),
            FAR,
            pki().root_key(),
        );
        fails(
            verify(&q, &with_chain(vec![wrong_cn])),
            "TCB info signer has CN",
        );
        // A TCB signing certificate issued by another root.
        let fake = test_p256_key("fake-intel-root");
        let other = test_p256_cert(
            &test_intel_name(cn::TCB_SIGNING),
            &test_intel_name(root_cn),
            4,
            pki().tcb_key(),
            test_leaf_extensions(Vec::new()),
            FAR,
            &fake,
        );
        fails(
            verify(&q, &with_chain(vec![other])),
            "TCB info issuer chain",
        );
        // The PCK CA cannot sign collateral (it is not issued by the root
        // directly through max 0 intermediates, and its CN differs).
        fails(
            verify(
                &q,
                &with_chain(vec![pki().pck_leaf_der.clone(), pki().pck_ca_der.clone()]),
            ),
            "TCB info issuer chain",
        );
        // An expired TCB signing certificate.
        let expired = test_p256_cert(
            &test_intel_name(cn::TCB_SIGNING),
            &test_intel_name(root_cn),
            4,
            pki().tcb_key(),
            test_leaf_extensions(Vec::new()),
            TEST_NOW - 1,
            pki().root_key(),
        );
        fails(verify(&q, &with_chain(vec![expired])), "expired");
        // The signer must be an end-entity signing certificate.
        let ca_signer = test_p256_cert(
            &test_intel_name(cn::TCB_SIGNING),
            &test_intel_name(root_cn),
            4,
            pki().tcb_key(),
            test_ca_extensions(None),
            FAR,
            pki().root_key(),
        );
        fails(
            verify(&q, &with_chain(vec![ca_signer])),
            "the TCB info signer is a CA certificate",
        );
        use x509_cert::ext::pkix::{KeyUsage, KeyUsages};
        let ku = Extension {
            extn_id: ObjectIdentifier::new_unwrap("2.5.29.15"),
            critical: true,
            extn_value: OctetString::new(
                KeyUsage(KeyUsages::KeyEncipherment.into())
                    .to_der()
                    .unwrap(),
            )
            .unwrap(),
        };
        let no_ds = test_p256_cert(
            &test_intel_name(cn::TCB_SIGNING),
            &test_intel_name(root_cn),
            4,
            pki().tcb_key(),
            vec![ku.clone()],
            FAR,
            pki().root_key(),
        );
        fails(
            verify(&q, &with_chain(vec![no_ds])),
            "keyUsage lacks digitalSignature",
        );
        // The same rule for the PCK leaf.
        let no_ds_leaf = leaf(
            cn::PCK_LEAF,
            cn::PCK_PLATFORM_CA,
            pki().pck_ca_key(),
            vec![ku, default_sgx_ext()],
            FAR,
        );
        fails(
            verify(&with_pem(test_pem(&[&no_ds_leaf, &pki().pck_ca_der])), &c),
            "the PCK leaf: keyUsage lacks digitalSignature",
        );
    }

    // -----------------------------------------------------------------
    // h. TCB info.

    fn with_tcb(edit: impl FnOnce(&mut crate::test_support::TestTcbInfo)) -> TdxCollateral {
        pki().collateral_with_tcb_info(edit)
    }

    fn quote_tee(tee: [u8; 16]) -> Vec<u8> {
        pki().tdx_quote(&rd(), |q| {
            q[TEE_TCB_SVN_OFFSET..TEE_TCB_SVN_OFFSET + 16].copy_from_slice(&tee)
        })
    }

    fn tee(v: &[u8]) -> [u8; 16] {
        let mut t = [0u8; 16];
        t[..v.len()].copy_from_slice(v);
        t
    }

    #[test]
    fn tcb_info_fields() {
        let q = good_quote();
        let v = |c: TdxCollateral| verify(&q, &c);
        fails(v(with_tcb(|t| t.id = "SGX".into())), "TCB info id \"SGX\"");
        fails(
            v(with_tcb(|t| t.version = 2)),
            "TCB info version 2, expected 3",
        );
        // Only tcbType 0 (component-by-component comparison) is defined;
        // another composition is never compared as if it were type 0.
        fails(
            v(with_tcb(|t| t.tcb_type = 1)),
            "TCB info tcbType 1, expected 0",
        );
        fails(
            v(with_tcb(|t| t.fmspc = "00806f050001".into())),
            "TCB info is for FMSPC 00806f050001",
        );
        v(with_tcb(|t| t.fmspc = t.fmspc.to_uppercase())).unwrap();
        fails(
            v(with_tcb(|t| t.fmspc = "00806f05".into())),
            "fmspc: 8 hex digits",
        );
        fails(
            v(with_tcb(|t| t.pce_id = "0100".into())),
            "is for PCE-ID 0100",
        );
        fails(
            v(with_tcb(|t| t.next_update = intel_time(TEST_NOW))),
            "TCB info expired at its nextUpdate",
        );
        fails(
            v(with_tcb(|t| t.issue_date = intel_time(TEST_NOW + 1))),
            "TCB info is issued in the future",
        );
        fails(
            v(with_tcb(|t| t.issue_date = "2026-02-30T00:00:00Z".into())),
            "is not YYYY-MM-DDThh:mm:ssZ",
        );
        // Below the minimum only when one is set.
        v(with_tcb(|t| t.tcb_evaluation_data_number = 19)).unwrap();
        fails(
            verify_at(
                &q,
                Some(&with_tcb(|t| t.tcb_evaluation_data_number = 19)),
                &test_roots(),
                20,
                TEST_NOW,
            ),
            "TCB info tcbEvaluationDataNumber 19 is below the minimum 20",
        );
        // tdxModule: MRSIGNER and masked attributes are the module's
        // reference when TEE_TCB_SVN[1] == 0 ...
        let q0 = quote_tee(tee(&[15, 0, 10]));
        fails(
            verify(&q0, &with_tcb(|t| t.tdx_module.mrsigner = "1".repeat(96))),
            "differs from the TCB info tdxModule mrsigner",
        );
        fails(
            verify(
                &q0,
                &with_tcb(|t| t.tdx_module.attributes = "0100000000000000".into()),
            ),
            "do not equal the TCB info tdxModule attributes",
        );
        verify(
            &q0,
            &with_tcb(|t| t.tdx_module.attributes_mask = "0".repeat(16)),
        )
        .unwrap();
        // ... but not for a versioned module (the good quote has
        // TEE_TCB_SVN[1] = 1): its identity TDX_01 is (see
        // versioned_module_reference).
        v(with_tcb(|t| t.tdx_module.mrsigner = "1".repeat(96))).unwrap();
        v(with_tcb(|t| {
            t.tdx_module.attributes = "0100000000000000".into()
        }))
        .unwrap();
        // tdxModule must be well-formed whatever the module version.
        for q in [&q, &q0] {
            fails(
                verify(q, &with_tcb(|t| t.tdx_module.mrsigner = "0".repeat(95))),
                "TCB info tdxModule mrsigner: 95 hex digits",
            );
            fails(
                verify(q, &with_tcb(|t| t.tdx_module.attributes = "zz".repeat(8))),
                "TCB info tdxModule attributes: not hex",
            );
            fails(
                verify(
                    q,
                    &with_tcb(|t| t.tdx_module.attributes_mask = "0".repeat(18)),
                ),
                "TCB info tdxModule attributesMask: 18 hex digits",
            );
        }
        // Component counts and types.
        fails(
            v(with_tcb(|t| {
                t.tcb_levels[1].tcb.sgxtcbcomponents.pop();
            })),
            "TCB level 1 has 15 SGX and 16 TDX components",
        );
        fails(
            v(with_tcb(|t| {
                t.tcb_levels[0]
                    .tcb
                    .tdxtcbcomponents
                    .push(crate::test_support::TestSvn { svn: 0 })
            })),
            "TCB level 0 has 16 SGX and 17 TDX components",
        );
        let info = serde_json::to_value(pki().tcb_info()).unwrap();
        let signed = |edit: &dyn Fn(&mut serde_json::Value)| {
            let mut i = info.clone();
            edit(&mut i);
            TdxCollateral {
                tcb_info: Some(pki().sign_json("tcbInfo", &i)),
                ..pki().collateral()
            }
        };
        fails(
            v(signed(&|i| {
                i["tcbLevels"][0]["tcb"]["sgxtcbcomponents"][0]["svn"] = 256.into()
            })),
            "invalid value",
        );
        fails(
            v(signed(&|i| {
                i.as_object_mut().unwrap().remove("tdxModule");
            })),
            "missing field `tdxModule`",
        );
        fails(
            v(signed(&|i| i["tcbLevels"][0]["tcbStatus"] = 1.into())),
            "invalid type",
        );
        fails(
            v(signed(&|i| {
                i.as_object_mut().unwrap().remove("tcbType");
            })),
            "missing field `tcbType`",
        );
        // A duplicate key deep inside the signed value (a level's status,
        // a level's PCESVN, a module level's ISVSVN) is refused, even when
        // Intel's signature covers it: a last-wins reader would see
        // UpToDate where a first-wins reader sees OutOfDate.
        let compact = serde_json::to_string(&pki().tcb_info()).unwrap();
        for (from, to, field) in [
            (
                "\"tcbStatus\":\"UpToDate\"",
                "\"tcbStatus\":\"OutOfDate\",\"tcbStatus\":\"UpToDate\"",
                "tcbStatus",
            ),
            ("\"pcesvn\":", "\"pcesvn\":0,\"pcesvn\":", "pcesvn"),
            ("\"isvsvn\":", "\"isvsvn\":0,\"isvsvn\":", "isvsvn"),
            (
                "\"advisoryIDs\":",
                "\"advisoryIDs\":[],\"advisoryIDs\":",
                "advisoryIDs",
            ),
        ] {
            let dup = compact.replacen(from, to, 1);
            assert_ne!(dup, compact, "{field}");
            fails(
                v(TdxCollateral {
                    tcb_info: Some(signed_raw("tcbInfo", &dup)),
                    ..pki().collateral()
                }),
                &format!("duplicate field `{field}`"),
            );
        }
        // Unknown fields are ignored; no module identities is fine while
        // TEE_TCB_SVN[1] is 0.
        v(signed(&|i| i["somethingNew"] = "x".into())).unwrap();
        let q0 = quote_tee(tee(&[15, 0, 10]));
        verify(
            &q0,
            &signed(&|i| {
                i.as_object_mut().unwrap().remove("tdxModuleIdentities");
            }),
        )
        .unwrap();
        // A TCB info signature is not a QE identity signature.
        let mut c = pki().collateral();
        c.tcb_info = c.qe_identity.clone();
        fails(v(c), "missing field `tcbInfo`");
    }

    #[test]
    fn tcb_level_selection() {
        let c = pki().collateral();
        // TEE_TCB_SVN[1] > 0: indices 0 and 1 of tdxtcbcomponents are not
        // compared (the module is matched through its identity).
        let q = good_quote();
        let high01 = with_tcb(|t| {
            t.tcb_levels[0].tcb.tdxtcbcomponents[0].svn = 99;
            t.tcb_levels[0].tcb.tdxtcbcomponents[1].svn = 99;
        });
        assert_eq!(
            verify(&q, &high01).unwrap().tdx_module_id.as_deref(),
            Some("TDX_01")
        );
        // TEE_TCB_SVN[1] == 0: all 16 are compared and no module identity
        // is used.
        let q0 = quote_tee(tee(&[15, 0, 10]));
        let r = verify(&q0, &c).unwrap();
        assert_eq!(r.tdx_module_id, None);
        fails(verify(&q0, &high01), "platform OutOfDate");
        fails(
            verify(
                &q0,
                &with_tcb(|t| t.tcb_levels[0].tcb.tdxtcbcomponents[0].svn = 16),
            ),
            "platform OutOfDate (INTEL-SA-01245, INTEL-SA-01312)",
        );
        // TEE_TCB_SVN[2] (late microcode) below both levels: no level.
        fails(
            verify(&quote_tee(tee(&[15, 1, 7])), &c),
            "no TCB level of the TCB info matches the platform",
        );
        // SGX components and PCESVN of the PCK certificate.
        fails(
            verify(
                &q,
                &with_tcb(|t| t.tcb_levels[0].tcb.sgxtcbcomponents[0].svn = 10),
            ),
            "platform OutOfDate",
        );
        fails(
            verify(&q, &with_tcb(|t| t.tcb_levels[0].tcb.pcesvn = 12)),
            "platform OutOfDate",
        );
        fails(
            verify(
                &q,
                &with_tcb(|t| {
                    for l in &mut t.tcb_levels {
                        l.tcb.pcesvn = 12;
                    }
                }),
            ),
            "no TCB level",
        );
        // The first matching level in Intel's order is used.
        fails(
            verify(&q, &with_tcb(|t| t.tcb_levels.reverse())),
            "platform OutOfDate",
        );
        fails(
            verify(&q, &with_tcb(|t| t.tcb_levels.clear())),
            "no TCB level",
        );
    }

    #[test]
    fn tdx_module_identity() {
        let c = pki().collateral();
        // TEE_TCB_SVN[1] = 2: no identity TDX_02.
        fails(
            verify(&quote_tee(tee(&[15, 2, 10])), &c),
            "no TDX module identity TDX_02 (TEE_TCB_SVN[1] = 2)",
        );
        // The id uses two uppercase hex digits.
        let q = quote_tee(tee(&[15, 0x0a, 10]));
        let add = |id: &'static str| {
            with_tcb(move |t| {
                let mut m = t.tdx_module_identities[0].clone();
                m.id = id.into();
                t.tdx_module_identities.push(m);
            })
        };
        assert_eq!(
            verify(&q, &add("TDX_0A")).unwrap().tdx_module_id.as_deref(),
            Some("TDX_0A")
        );
        fails(verify(&q, &add("TDX_0a")), "no TDX module identity TDX_0A");
        fails(verify(&q, &add("TDX_10")), "no TDX module identity TDX_0A");
        // Exactly one identity per id.
        let q = good_quote();
        fails(
            verify(
                &q,
                &with_tcb(|t| {
                    let m = t.tdx_module_identities[1].clone();
                    t.tdx_module_identities.push(m);
                }),
            ),
            "lists TDX module identity TDX_01 twice",
        );
        // The identity's MRSIGNER and masked attributes.
        fails(
            verify(
                &q,
                &with_tcb(|t| t.tdx_module_identities[1].mrsigner = "2".repeat(96)),
            ),
            "differs from the TDX module identity TDX_01 mrsigner",
        );
        fails(
            verify(
                &q,
                &with_tcb(|t| t.tdx_module_identities[1].attributes = "8000000000000000".into()),
            ),
            "TDX module identity TDX_01 attributes",
        );
        // Another identity's mismatch does not matter.
        verify(
            &q,
            &with_tcb(|t| t.tdx_module_identities[0].mrsigner = "2".repeat(96)),
        )
        .unwrap();
        // Module ISVSVN (TEE_TCB_SVN[0]) levels.
        fails(
            verify(&quote_tee(tee(&[8, 1, 10])), &c),
            "TDX module TDX_01 (ISVSVN 8) OutOfDate (INTEL-SA-01192)",
        );
        fails(
            verify(&quote_tee(tee(&[5, 1, 10])), &c),
            "TDX module TDX_01 ISVSVN 5 is below every TCB level of its identity",
        );
        verify(&quote_tee(tee(&[11, 1, 10])), &c).unwrap();
    }

    /// The TDX module's reference follows Intel's QVL: for a versioned
    /// module (`TEE_TCB_SVN[1] > 0`) MRSIGNERSEAM and the masked
    /// SEAMATTRIBUTES are compared with the selected identity `TDX_<n>`
    /// only, not with the TCB info's legacy `tdxModule`; for
    /// `TEE_TCB_SVN[1] == 0` with `tdxModule`.
    #[test]
    fn versioned_module_reference() {
        const MRSIGNERSEAM: usize = HEADER_LEN + 64;
        const SEAMATTRIBUTES: usize = HEADER_LEN + 112;
        let signer = [0x5a; 48];
        let attrs = [0x01, 0, 0, 0, 0, 0, 0, 0x80];
        let quote = |version: u8| {
            pki().tdx_quote(&rd(), |q| {
                q[TEE_TCB_SVN_OFFSET + 1] = version;
                q[MRSIGNERSEAM..MRSIGNERSEAM + 48].copy_from_slice(&signer);
                q[SEAMATTRIBUTES..SEAMATTRIBUTES + 8].copy_from_slice(&attrs);
            })
        };
        let (v1, v0) = (quote(1), quote(0));
        assert_eq!(parse_quote(&v1).unwrap().body.mr_signer_seam, signer);
        assert_eq!(parse_quote(&v1).unwrap().body.seam_attributes, attrs);
        // TDX_01 (index 1) names the quote's module; tdxModule keeps the
        // test values (zero), which differ.
        let identity = with_tcb(|t| {
            t.tdx_module_identities[1].mrsigner = hex::encode(signer);
            t.tdx_module_identities[1].attributes = hex::encode(attrs);
        });
        let legacy = with_tcb(|t| {
            t.tdx_module.mrsigner = hex::encode(signer);
            t.tdx_module.attributes = hex::encode(attrs);
        });
        let r = verify(&v1, &identity).unwrap();
        assert_eq!(r.tdx_module_id.as_deref(), Some("TDX_01"));
        // The legacy tdxModule matching does not stand in for the identity.
        fails(
            verify(&v1, &legacy),
            "differs from the TDX module identity TDX_01 mrsigner",
        );
        // The identity's attributes and mask decide.
        fails(
            verify(
                &v1,
                &with_tcb(|t| {
                    t.tdx_module_identities[1].mrsigner = hex::encode(signer);
                    t.tdx_module_identities[1].attributes = "0100000000000000".into();
                }),
            ),
            "do not equal the TDX module identity TDX_01 attributes",
        );
        verify(
            &v1,
            &with_tcb(|t| {
                t.tdx_module_identities[1].mrsigner = hex::encode(signer);
                t.tdx_module_identities[1].attributes = "0100000000000000".into();
                t.tdx_module_identities[1].attributes_mask = "FF00000000000000".into();
            }),
        )
        .unwrap();
        // TEE_TCB_SVN[1] == 0: tdxModule is the reference, the identities
        // are not used.
        let r = verify(&v0, &legacy).unwrap();
        assert_eq!(r.tdx_module_id, None);
        fails(
            verify(&v0, &identity),
            "differs from the TCB info tdxModule mrsigner",
        );
    }

    #[test]
    fn every_status_but_up_to_date_fails() {
        let q = good_quote();
        for status in [
            "SWHardeningNeeded",
            "ConfigurationNeeded",
            "ConfigurationAndSWHardeningNeeded",
            "OutOfDate",
            "OutOfDateConfigurationNeeded",
            "Revoked",
            "upToDate",
            "",
            "SomethingNew",
        ] {
            let c = with_tcb(|t| {
                t.tcb_levels[0].tcb_status = status.into();
                t.tcb_levels[0].advisory_ids =
                    vec!["INTEL-SA-01111".into(), "INTEL-SA-02222".into()];
            });
            fails(
                verify(&q, &c),
                &format!(
                    "the TCB is not up to date: platform {status} (INTEL-SA-01111, INTEL-SA-02222); TDX module TDX_01 (ISVSVN 15) UpToDate; QE (ISVSVN 4) UpToDate"
                ),
            );
            let c =
                with_tcb(|t| t.tdx_module_identities[1].tcb_levels[0].tcb_status = status.into());
            fails(
                verify(&q, &c),
                &format!("TDX module TDX_01 (ISVSVN 15) {status}"),
            );
        }
        // Every component is listed, also when several are not up to date.
        let mut c = with_tcb(|t| t.tcb_levels[0].tcb_status = "SWHardeningNeeded".into());
        c.qe_identity = with_qe(|i| i.tcb_levels[0].tcb_status = "Revoked".into()).qe_identity;
        fails(
            verify(&q, &c),
            "platform SWHardeningNeeded; TDX module TDX_01 (ISVSVN 15) UpToDate; QE (ISVSVN 4) Revoked",
        );
    }

    #[test]
    fn intel_time_format() {
        assert_eq!(parse_time("1970-01-01T00:00:00Z", "t").unwrap(), 0);
        assert_eq!(
            parse_time("2026-10-09T12:00:00Z", "t").unwrap(),
            1_791_547_200
        );
        assert_eq!(intel_time(1_791_547_200), "2026-10-09T12:00:00Z");
        for bad in [
            "2026-10-09T12:00:00",
            "2026-10-09T12:00:00.000Z",
            "2026-10-09 12:00:00Z",
            "2026-13-09T12:00:00Z",
            "2026-02-30T12:00:00Z",
            "2026-10-09T24:00:00Z",
            "2026-1a-09T12:00:00Z",
            "+026-10-09T12:00:00Z",
            "",
        ] {
            assert!(parse_time(bad, "t").is_err(), "{bad}");
        }
    }

    // -----------------------------------------------------------------
    // Real hardware: a quote captured on a GCP C3 TDX VM with Intel PCS
    // collateral fetched a minute later (tests/data/gcp-tdx-2026-10-09).

    /// 2026-10-09T12:00:00Z, half an hour after the capture.
    const REAL_NOW: u64 = 1_791_547_200;

    macro_rules! real {
        ($f:literal) => {
            include_bytes!(concat!("../../tests/data/gcp-tdx-2026-10-09/", $f))
        };
    }

    fn real_collateral() -> TdxCollateral {
        let chain = |pem: &[u8]| parse_pem_chain(pem).unwrap();
        TdxCollateral {
            tcb_info: Some(SignedJson {
                body: real!("tcb-info.json").to_vec(),
                issuer_chain_der: chain(real!("tcb-info-issuer-chain.pem")),
            }),
            qe_identity: Some(SignedJson {
                body: real!("qe-identity.json").to_vec(),
                issuer_chain_der: chain(real!("qe-identity-issuer-chain.pem")),
            }),
            pck_crl_der: Some(real!("pck-crl-platform.der").to_vec()),
            root_ca_crl_der: Some(real!("intel-root-ca-crl.der").to_vec()),
        }
    }

    fn real_roots() -> Vec<Vec<u8>> {
        crate::TrustAnchors::builtin_for(vopenshell_protocol::Platform::GcpTdx)
            .unwrap()
            .intel_sgx_roots_der
    }

    fn verify_real(
        quote: &[u8],
        c: &TdxCollateral,
        min: u32,
        now: u64,
    ) -> Result<TdxClaims, VerifyError> {
        verify_at(quote, Some(c), &real_roots(), min, now)
    }

    /// The full DCAP verification of the real sample with the real pinned
    /// Intel SGX Root CA passes, with the facts measured on the VM.
    #[test]
    fn real_gcp_tdx_sample_verifies() {
        let quote = real!("quote.bin");
        let c = verify_real(quote, &real_collateral(), 20, REAL_NOW).unwrap();
        assert_eq!(c.quote_version, 4);
        assert_eq!(c.tcb_status, "UpToDate");
        assert_eq!(c.fmspc_hex(), "00806f050000");
        assert_eq!(c.pce_id, [0, 0]);
        assert_eq!(c.pck_ca, PckCa::Platform);
        assert_eq!(c.tdx_module_id.as_deref(), Some("TDX_01"));
        assert_eq!(c.tcb_info_evaluation_data_number, 20);
        assert_eq!(c.qe_identity_evaluation_data_number, 20);
        assert_eq!(c.body.td_attributes, 0x1000_0000);
        assert_eq!(c.body.td_attributes & TD_ATTR_DEBUG, 0, "debug off");
        assert_eq!(c.body.xfam, 0x6_02e7);
        assert_eq!(c.body.tee_tcb_svn, tee(&[0x0f, 0x01, 0x0a]));
        assert_eq!(c.body.mr_signer_seam, [0; 48]);
        assert_eq!(c.body.seam_attributes, [0; 8]);
        assert_eq!(c.body.report_data, [b'A'; 64]);
        assert_eq!(c.body.rtmr[3], [0; 48]);
        assert_eq!(
            hex::encode(c.body.mr_td),
            "c1ee9c16e3afc506cfe042c5b846a368528f3b37618eafb27469bc114cf914e9222c91618470e7f2b28ac360968270a5"
        );
        assert_eq!(
            c.pck_chain_sha256[2].to_hex(),
            crate::anchors::INTEL_SGX_ROOT_SHA256
        );
        assert_eq!(
            c.tcb_signing_chain_sha256[0].to_hex(),
            "c0575e76d0303b61d09cde8cbdb70db34a74f38318300d7c0e6ba8cf4bf45aea"
        );
        assert_eq!(quote.len(), 4935);
        let parsed = parse_quote(quote).unwrap();
        assert_eq!(parsed.qe_auth_data.len(), 32);
        assert_eq!(parsed.qe_report.isv_prod_id, 2);
        // The PCK information for collateral URLs.
        let info = quote_pck_info(quote).unwrap();
        assert_eq!(info.fmspc_hex(), "00806f050000");
        assert_eq!(info.ca.pcs_name(), "platform");
    }

    #[test]
    fn real_gcp_tdx_sample_tampered() {
        let quote = real!("quote.bin");
        let c = real_collateral();
        // A flipped byte in the TD report body, the signature, the QE
        // report and the PCK leaf in the embedded PEM chain.
        let pem_start = SIG_DATA_OFFSET + 134 + QE_REPORT_LEN + 64 + 2 + 32 + 6;
        assert!(quote[pem_start..].starts_with(b"-----BEGIN CERTIFICATE-----\n"));
        for at in [
            HEADER_LEN + 200,
            SIG_DATA_OFFSET + 3,
            SIG_DATA_OFFSET + 134 + 0x80,
            pem_start + 28 + 300,
        ] {
            let mut q = quote.to_vec();
            q[at] ^= 1;
            assert!(
                matches!(verify_real(&q, &c, 20, REAL_NOW), Err(VerifyError::Tdx(_))),
                "byte {at}"
            );
        }
        // The root copy at the end of the embedded chain is never used: a
        // changed copy (still a well-formed certificate) changes nothing.
        let mut q = quote.to_vec();
        let at = q.len() - 100;
        q[at] ^= 1;
        verify_real(&q, &c, 20, REAL_NOW).unwrap();
        // After the collateral's nextUpdate (2026-11-08 ~10:30 UTC).
        let later = 1_794_135_600; // 2026-11-08T11:00:00Z
        fails(
            verify_real(quote, &c, 20, later),
            "expired at its nextUpdate",
        );
        // A removed CRL is missing collateral.
        not_ready(
            verify_real(
                quote,
                &TdxCollateral {
                    pck_crl_der: None,
                    ..c.clone()
                },
                20,
                REAL_NOW,
            ),
            "PCK CRL",
        );
        not_ready(
            verify_real(
                quote,
                &TdxCollateral {
                    root_ca_crl_der: None,
                    ..c.clone()
                },
                20,
                REAL_NOW,
            ),
            "Intel SGX Root CA CRL",
        );
        // One byte of Intel's signed TCB info changed.
        let mut t = c.clone();
        let body = &mut t.tcb_info.as_mut().unwrap().body;
        let i = body.windows(8).position(|w| w == b"UpToDate").unwrap();
        body[i] = b'u';
        fails(verify_real(quote, &t, 20, REAL_NOW), "does not verify");
        // Collateral swapped between TCB info and QE identity.
        let mut t = c.clone();
        std::mem::swap(&mut t.tcb_info, &mut t.qe_identity);
        fails(verify_real(quote, &t, 20, REAL_NOW), "missing field");
        // The PCK CRL in the root CRL's place.
        let t = TdxCollateral {
            root_ca_crl_der: c.pck_crl_der.clone(),
            ..c.clone()
        };
        fails(verify_real(quote, &t, 20, REAL_NOW), "is issued by");
        // A newer evaluation data number is required.
        fails(
            verify_real(quote, &c, 21, REAL_NOW),
            "is below the minimum 21",
        );
        // Only the pinned root: the test root does not accept it.
        fails(
            verify_at(quote, Some(&c), &test_roots(), 20, REAL_NOW),
            "PCK certificate chain",
        );
        // Before Intel issued this collateral.
        fails(
            verify_real(quote, &c, 20, 1_791_500_000),
            "issued in the future",
        );
    }

    /// The review rules on the real sample: it still passes, UpToDate, at
    /// 2026-10-09T12:00:00Z; Intel's root and PCK Platform CA allow CRL
    /// signing; the module (TEE_TCB_SVN[1] = 1) is matched through its
    /// identity TDX_01; its MRTD is not zero; and a missing collateral item
    /// does not mask a failure of the others.
    #[test]
    fn real_gcp_tdx_sample_meets_the_review_rules() {
        let quote = real!("quote.bin");
        let c = real_collateral();
        let r = verify_real(quote, &c, 20, REAL_NOW).unwrap();
        assert_eq!(r.tcb_status, UP_TO_DATE);
        assert_eq!(r.tdx_module_id.as_deref(), Some("TDX_01"));
        assert_eq!(r.body.tee_tcb_svn[1], 1);
        assert!(r.body.mr_td.iter().any(|&b| b != 0));
        // Intel's CRL issuers have keyUsage with cRLSign (and keyCertSign).
        let roots = real_roots();
        let chain = parse_pem_chain(real!("pck-crl-issuer-chain.pem")).unwrap();
        let embedded = parse_pem_chain(&parse_quote(quote).unwrap().pck_chain_pem).unwrap();
        for der in [&roots[0], &chain[0], &chain[1], &embedded[1]] {
            let cert = x509::parse_cert(der).unwrap();
            let ku = cert.key_usage().unwrap().expect("keyUsage");
            assert!(ku.crl_sign() && ku.key_cert_sign(), "{}", cert.subject());
        }
        // Intel's TCB info has both a legacy tdxModule and TDX_01.
        let info: serde_json::Value = serde_json::from_slice(real!("tcb-info.json")).unwrap();
        assert!(info["tcbInfo"]["tdxModule"]["mrsigner"].is_string());
        assert!(
            info["tcbInfo"]["tdxModuleIdentities"]
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m["id"] == "TDX_01")
        );
        // Missing collateral does not mask a failure of what is there.
        let mut t = without_root_crl(c.clone());
        let body = &mut t.tcb_info.as_mut().unwrap().body;
        let i = body.windows(8).position(|w| w == b"UpToDate").unwrap();
        body[i] = b'u';
        fails(verify_real(quote, &t, 20, REAL_NOW), "does not verify");
        fails(
            verify_real(
                quote,
                &TdxCollateral {
                    pck_crl_der: None,
                    ..c.clone()
                },
                21,
                REAL_NOW,
            ),
            "is below the minimum 21",
        );
        fails(
            verify_real(quote, &without_root_crl(c.clone()), 20, 1_794_135_600),
            "expired at its nextUpdate",
        );
        not_ready(
            verify_real(quote, &without_root_crl(c.clone()), 20, REAL_NOW),
            "Intel TDX collateral: Intel SGX Root CA CRL",
        );
        // An item that cannot be authenticated is still checked (review 6,
        // finding 1): a TCB info body that is not JSON, without its issuer
        // chain, FAILs as it does with it; without the pinned root, expired
        // collateral FAILs; with nothing wrong, NOT_READY.
        let mut t = c.clone();
        let sj = t.tcb_info.as_mut().unwrap();
        sj.body = b"not json".to_vec();
        fails(
            verify_real(quote, &t, 20, REAL_NOW),
            "TCB info: expected ident",
        );
        sj_clear_chain(&mut t);
        fails(
            verify_real(quote, &t, 20, REAL_NOW),
            "TCB info: expected ident",
        );
        let no_root = |c: &TdxCollateral, now: u64| verify_at(quote, Some(c), &[], 20, now);
        fails(no_root(&c, 1_794_135_600), "expired at its nextUpdate");
        fails(no_root(&t, REAL_NOW), "TCB info: expected ident");
        not_ready(no_root(&c, REAL_NOW), "no pinned Intel SGX Root CA");
        let mut t = c.clone();
        sj_clear_chain(&mut t);
        not_ready(
            verify_real(quote, &t, 20, REAL_NOW),
            "Intel TDX collateral: TCB info issuer chain",
        );
    }

    /// Removes the TCB info's issuer chain.
    fn sj_clear_chain(c: &mut TdxCollateral) {
        c.tcb_info.as_mut().unwrap().issuer_chain_der.clear();
    }

    /// The README of the real sample lists the SHA-256 of every file.
    #[test]
    fn real_gcp_tdx_sample_provenance() {
        let readme = include_str!("../../tests/data/gcp-tdx-2026-10-09/README.md");
        let files: [(&str, &[u8]); 8] = [
            ("quote.bin", real!("quote.bin")),
            ("tcb-info.json", real!("tcb-info.json")),
            (
                "tcb-info-issuer-chain.pem",
                real!("tcb-info-issuer-chain.pem"),
            ),
            ("qe-identity.json", real!("qe-identity.json")),
            (
                "qe-identity-issuer-chain.pem",
                real!("qe-identity-issuer-chain.pem"),
            ),
            ("pck-crl-platform.der", real!("pck-crl-platform.der")),
            (
                "pck-crl-issuer-chain.pem",
                real!("pck-crl-issuer-chain.pem"),
            ),
            ("intel-root-ca-crl.der", real!("intel-root-ca-crl.der")),
        ];
        for (name, bytes) in files {
            let line = format!("{}  {name}", vopenshell_protocol::sha256(bytes).to_hex());
            assert!(readme.contains(&line), "README lacks {line}");
        }
        // The PCK CRL issuer chain is the PCK Platform CA and the root,
        // the CA that signed the CRL and issued the quote's PCK leaf.
        let chain = parse_pem_chain(real!("pck-crl-issuer-chain.pem")).unwrap();
        assert_eq!(chain.len(), 2);
        assert_eq!(
            vopenshell_protocol::sha256(&chain[1]).to_hex(),
            crate::anchors::INTEL_SGX_ROOT_SHA256
        );
        let quote = parse_quote(real!("quote.bin")).unwrap();
        let embedded = parse_pem_chain(&quote.pck_chain_pem).unwrap();
        assert_eq!(embedded[1], chain[0]);
    }
}
