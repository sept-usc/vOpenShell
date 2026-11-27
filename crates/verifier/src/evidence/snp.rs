// SPDX-License-Identifier: Apache-2.0

//! SEV-SNP attestation report verification.
//!
//! Uses `sev` for report decoding and `x509-cert`, `rsa` and `p384` for
//! profile-specific certificate/signature verification (no platform I/O):
//! - parse the 1184-byte report (versions 2 to 5);
//! - the VCEK must chain VCEK -> ASK -> ARK to a pinned AMD chain
//!   ([`crate::anchors::AmdChain`]), the VCEK and the ASK signed with
//!   RSASSA-PSS SHA-384 (no other RSA algorithm), be valid at
//!   `now`, carry a P-384 key, a product name of the chain's product line,
//!   a hwID equal to CHIP_ID and TCB extensions equal to REPORTED_TCB;
//! - the report signature is ECDSA P-384 with SHA-384 over bytes
//!   `0x000..0x2a0`, `r` and `s` little-endian in 72-byte fields;
//! - signature algorithm 1, VCEK signing key (not VLEK), `MASK_CHIP_KEY`
//!   clear (the report is signed by the VCEK), and CHIP_ID not masked by
//!   the host's `MASK_CHIP_ID` setting (all zero; the VCEK could not be
//!   identified);
//! - Milan and Genoa only: their TCB_VERSION layout (byte 0 boot loader,
//!   1 TEE, 6 SNP, 7 microcode) and 64-byte hwID are what this module
//!   decodes. Turin (another TCB layout with an FMC SPL, an 8-byte hwID)
//!   is refused until it has its own decoder;
//! - guest policy: debug **not** allowed, migration agent not allowed;
//! - VMPL equals `expected_vmpl`;
//! - REPORTED, CURRENT, COMMITTED and LAUNCH TCB each meet the floor;
//! - for report version 3 and later, the CPUID family/model belongs to the
//!   product line ([`product_from_cpuid`]);
//! - the VCEK is not a CA certificate (basicConstraints absent or `cA`
//!   false);
//! - `REPORT_DATA` equals the expected rd (constant-time), checked by
//!   [`verify_snp_report`] (the platform profile reports it as a separate
//!   claim using [`verify_snp_report_core`]).
//!
//! On GCE the MEASUREMENT covers only Google's firmware; it is reported but
//! not used as code identity (that comes from vTPM PCRs).

use sev::firmware::guest::AttestationReport;
use sev::parser::ByteParser as _;
use subtle::ConstantTimeEq;
use vopenshell_protocol::evidence::SNP_REPORT_LEN;
use vopenshell_protocol::{Digest32, Digest64, TcbVersion};

use crate::anchors::{AmdChain, AmdProduct};
use crate::der_lite::{self, tag};
use crate::error::VerifyError;
use crate::x509::{self, ParsedCert};

/// Number of signed bytes at the start of the report.
pub const SNP_SIGNED_LEN: usize = 0x2a0;

/// GUID of the VCEK entry in an extended-report certificate table
/// (`63da758d-e664-4564-adc5-f4b93be8accd`, RFC 4122 byte order).
pub const VCEK_GUID: [u8; 16] = [
    0x63, 0xda, 0x75, 0x8d, 0xe6, 0x64, 0x45, 0x64, 0xad, 0xc5, 0xf4, 0xb9, 0x3b, 0xe8, 0xac, 0xcd,
];

/// Guest policy bit: a migration agent may be associated.
pub const POLICY_MIGRATE_MA: u64 = 1 << 18;
/// Guest policy bit: debugging is allowed.
pub const POLICY_DEBUG: u64 = 1 << 19;

/// AMD VCEK certificate extension OIDs.
pub mod vcek_oid {
    use const_oid::ObjectIdentifier as O;

    /// `productName` (IA5String, for example `Milan-B0`).
    pub const PRODUCT_NAME: O = O::new_unwrap("1.3.6.1.4.1.3704.1.2");
    /// `blSPL`.
    pub const BL_SPL: O = O::new_unwrap("1.3.6.1.4.1.3704.1.3.1");
    /// `teeSPL`.
    pub const TEE_SPL: O = O::new_unwrap("1.3.6.1.4.1.3704.1.3.2");
    /// `snpSPL`.
    pub const SNP_SPL: O = O::new_unwrap("1.3.6.1.4.1.3704.1.3.3");
    /// `ucodeSPL`.
    pub const UCODE_SPL: O = O::new_unwrap("1.3.6.1.4.1.3704.1.3.8");
    /// `hwID` (raw CHIP_ID bytes).
    pub const HWID: O = O::new_unwrap("1.3.6.1.4.1.3704.1.4");
}

/// What the report must satisfy.
#[derive(Debug, Clone)]
pub struct SnpPolicy {
    /// rd recomputed by the verifier.
    pub expected_report_data: Digest64,
    /// Required VMPL (on GCE: `vopenshell_protocol::evidence::GCE_SNP_REPORT_VMPL`).
    pub expected_vmpl: u32,
    /// Minimum TCB (applied to REPORTED, CURRENT, COMMITTED and LAUNCH TCB).
    pub min_tcb: TcbVersion,
    /// Accepted AMD chains (pinned ARK/ASK per product line).
    pub chains: Vec<AmdChain>,
    /// Current time, unix seconds (VCEK, ASK and ARK validity).
    pub now_unix: u64,
}

/// Facts established by a verified report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnpClaims {
    /// Report format version.
    pub report_version: u32,
    /// Product line whose ARK/ASK verified the VCEK.
    pub product: AmdProduct,
    /// VMPL in the report.
    pub vmpl: u32,
    /// Guest policy debug bit (always false on success).
    pub debug_allowed: bool,
    /// Guest policy.
    pub policy: u64,
    /// MEASUREMENT, lowercase hex (48 bytes).
    pub measurement_hex: String,
    /// CHIP_ID, lowercase hex (64 bytes).
    pub chip_id_hex: String,
    /// REPORTED_TCB.
    pub reported_tcb: TcbVersion,
    /// REPORT_DATA.
    pub report_data: Digest64,
    /// SHA-256 of the raw report (the value bound into qd).
    pub report_sha256: Digest32,
    /// SHA-256 of the VCEK, ASK and ARK (DER), in that order.
    pub vcek_chain_sha256: Vec<Digest32>,
}

/// The fields of an SNP attestation report this verifier uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnpReport {
    /// `VERSION`.
    pub version: u32,
    /// `GUEST_SVN`.
    pub guest_svn: u32,
    /// `POLICY`.
    pub policy: u64,
    /// `VMPL`.
    pub vmpl: u32,
    /// `SIGNATURE_ALGO`.
    pub signature_algo: u32,
    /// `CURRENT_TCB` (raw).
    pub current_tcb: [u8; 8],
    /// `PLATFORM_INFO`.
    pub platform_info: u64,
    /// Flags word at 0x48: bit 0 `AUTHOR_KEY_EN`, bit 1 `MASK_CHIP_KEY`,
    /// bits 2..4 `SIGNING_KEY` (0 = VCEK, 1 = VLEK).
    pub flags: u32,
    /// `REPORT_DATA`.
    pub report_data: [u8; 64],
    /// `MEASUREMENT`.
    pub measurement: [u8; 48],
    /// `HOST_DATA`.
    pub host_data: [u8; 32],
    /// `REPORTED_TCB` (raw).
    pub reported_tcb: [u8; 8],
    /// CPUID family, model and stepping (version 3 and later).
    pub cpuid_fms: Option<(u8, u8, u8)>,
    /// `CHIP_ID`.
    pub chip_id: [u8; 64],
    /// `COMMITTED_TCB` (raw).
    pub committed_tcb: [u8; 8],
    /// `LAUNCH_TCB` (raw).
    pub launch_tcb: [u8; 8],
    /// Signature `R`, little-endian, zero-padded to 72 bytes.
    pub sig_r: [u8; 72],
    /// Signature `S`, little-endian, zero-padded to 72 bytes.
    pub sig_s: [u8; 72],
}

fn err(msg: impl Into<String>) -> VerifyError {
    VerifyError::Snp(msg.into())
}

fn arr<const N: usize>(raw: &[u8], off: usize) -> [u8; N] {
    raw[off..off + N]
        .try_into()
        .expect("bounds checked by length")
}

fn u32le(raw: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(arr(raw, off))
}

/// Parses a raw report. Refuses wrong lengths/versions, unknown CPUID
/// generations and nonzero ABI-reserved padding (`sev` decoding rules).
pub fn parse_report(raw: &[u8]) -> Result<SnpReport, VerifyError> {
    if raw.len() != SNP_REPORT_LEN {
        return Err(err(format!(
            "report is {} bytes, expected {SNP_REPORT_LEN}",
            raw.len()
        )));
    }
    let version = u32le(raw, 0x00);
    if !(2..=5).contains(&version) {
        return Err(err(format!("unsupported report version {version}")));
    }
    let report = AttestationReport::from_bytes(raw).map_err(|e| {
        err(format!(
            "report decoding (including CPUID generation and reserved padding): {e}"
        ))
    })?;
    Ok(SnpReport {
        version: report.version,
        guest_svn: report.guest_svn,
        policy: report.policy.into(),
        vmpl: report.vmpl,
        signature_algo: report.sig_algo,
        // Keep the raw TCB fields, including reserved bytes, for faithful
        // report display and the existing Milan/Genoa profile decoder.
        current_tcb: arr(raw, 0x38),
        platform_info: report.plat_info.into(),
        flags: report.key_info.into(),
        report_data: report.report_data,
        measurement: report.measurement,
        host_data: report.host_data,
        reported_tcb: arr(raw, 0x180),
        cpuid_fms: report
            .cpuid_fam_id
            .zip(report.cpuid_mod_id)
            .zip(report.cpuid_step)
            .map(|((family, model), stepping)| (family, model, stepping)),
        chip_id: report.chip_id,
        committed_tcb: arr(raw, 0x1e0),
        launch_tcb: arr(raw, 0x1f0),
        sig_r: *report.signature.r(),
        sig_s: *report.signature.s(),
    })
}

/// True for the product lines whose TCB_VERSION layout and hwID length
/// this module decodes (Milan, Genoa).
pub fn tcb_layout_supported(product: AmdProduct) -> bool {
    matches!(product, AmdProduct::Milan | AmdProduct::Genoa)
}

/// Decodes a raw TCB_VERSION in the Milan/Genoa layout (byte 0 boot
/// loader, byte 1 TEE, byte 6 SNP, byte 7 microcode).
pub fn tcb_from_raw(raw: &[u8; 8]) -> TcbVersion {
    TcbVersion {
        bootloader: raw[0],
        tee: raw[1],
        snp: raw[6],
        microcode: raw[7],
    }
}

/// The product line of a CPUID family and model (report version 3 and
/// later), or `None` for any other value: Milan family 19h models
/// 00h-0Fh, Genoa 19h models 10h-1Fh and A0h-AFh, Turin 1Ah models
/// 00h-11h. The client uses the same table to pick the KDS product.
pub fn product_from_cpuid(family: u8, model: u8) -> Option<AmdProduct> {
    match (family, model) {
        (0x19, 0x00..=0x0f) => Some(AmdProduct::Milan),
        (0x19, 0x10..=0x1f) | (0x19, 0xa0..=0xaf) => Some(AmdProduct::Genoa),
        (0x1a, 0x00..=0x11) => Some(AmdProduct::Turin),
        _ => None,
    }
}

fn product_matches_cpuid(product: AmdProduct, fms: (u8, u8, u8)) -> bool {
    product_from_cpuid(fms.0, fms.1) == Some(product)
}

fn ext_uint(
    vcek: &ParsedCert,
    oid: &const_oid::ObjectIdentifier,
    what: &str,
) -> Result<u64, VerifyError> {
    let ext = vcek
        .extension(oid)
        .ok_or_else(|| err(format!("VCEK lacks the {what} extension")))?;
    let int = der_lite::single(ext.extn_value.as_bytes(), tag::INTEGER, what).map_err(err)?;
    der_lite::uint_u64(int.value, what).map_err(err)
}

/// Verifies the VCEK against the accepted chains; returns the product line,
/// the VCEK and the chain hashes.
fn verify_vcek(
    vcek_der: &[u8],
    chains: &[AmdChain],
    now_unix: u64,
) -> Result<(AmdProduct, ParsedCert, Vec<Digest32>), VerifyError> {
    if chains.is_empty() {
        return Err(VerifyError::MissingCollateral(
            "no accepted AMD ARK/ASK chain".into(),
        ));
    }
    let vcek = x509::parse_cert(vcek_der).map_err(|e| err(format!("VCEK: {e}")))?;
    // AMD's VCEKs carry neither basicConstraints nor keyUsage; a VCEK that
    // claims to be a CA is refused.
    if vcek
        .basic_constraints()
        .map_err(|e| err(format!("VCEK: {e}")))?
        .is_some_and(|bc| bc.ca)
    {
        return Err(err("VCEK is a CA certificate"));
    }
    // AMD signs VCEKs and ASKs with RSASSA-PSS SHA-384 only; the chain
    // check would also verify a PKCS#1 v1.5 or another PSS hash.
    if !x509::is_rsassa_pss_sha384(&vcek.cert.signature_algorithm) {
        return Err(err(format!(
            "VCEK: signature algorithm {} is not RSASSA-PSS with SHA-384",
            vcek.cert.signature_algorithm.oid
        )));
    }
    let mut errors = Vec::new();
    for chain in chains {
        if !tcb_layout_supported(chain.product) {
            errors.push(format!(
                "{}: not supported (no TCB decoder for this product)",
                chain.product.kds_name()
            ));
            continue;
        }
        let ark = x509::parse_cert(&chain.ark_der).map_err(|e| err(format!("ARK: {e}")))?;
        let ask = x509::parse_cert(&chain.ask_der).map_err(|e| err(format!("ASK: {e}")))?;
        if !x509::is_rsassa_pss_sha384(&ask.cert.signature_algorithm) {
            errors.push(format!(
                "{}: ASK signature algorithm {} is not RSASSA-PSS with SHA-384",
                chain.product.kds_name(),
                ask.cert.signature_algorithm.oid
            ));
            continue;
        }
        match x509::build_chain(
            &vcek,
            std::slice::from_ref(&ask),
            std::slice::from_ref(&ark),
            now_unix,
            1,
        ) {
            Ok(path) if path.len() == 3 => return Ok((chain.product, vcek, path)),
            Ok(_) => errors.push(format!(
                "{}: VCEK not issued by the ASK",
                chain.product.kds_name()
            )),
            Err(e) => errors.push(format!("{}: {e}", chain.product.kds_name())),
        }
    }
    Err(err(format!(
        "VCEK does not chain to a pinned AMD root: {}",
        errors.join("; ")
    )))
}

/// Verifies a raw report against a VCEK (DER) and everything in `policy`
/// except `expected_report_data`, which the caller compares. Returns the
/// verified facts, including REPORT_DATA.
pub fn verify_snp_report_core(
    report: &[u8],
    vcek_der: &[u8],
    policy: &SnpPolicy,
) -> Result<SnpClaims, VerifyError> {
    let rep = parse_report(report)?;
    if rep.signature_algo != 1 {
        return Err(err(format!(
            "signature algorithm {} is not ECDSA P-384 with SHA-384",
            rep.signature_algo
        )));
    }
    let signing_key = (rep.flags >> 2) & 0x7;
    if signing_key != 0 {
        return Err(err(format!(
            "report signed by key type {signing_key}; only VCEK-signed reports are supported"
        )));
    }
    if rep.flags & 0x2 != 0 {
        return Err(err(
            "MASK_CHIP_KEY is set: the report is not signed by the VCEK",
        ));
    }
    if rep.chip_id.iter().all(|b| *b == 0) {
        return Err(err(
            "CHIP_ID is masked (MASK_CHIP_ID); the VCEK cannot be identified",
        ));
    }

    // VCEK chain and binding to this chip and TCB.
    let (product, vcek, chain_sha256) = verify_vcek(vcek_der, &policy.chains, policy.now_unix)?;
    if !tcb_layout_supported(product) {
        return Err(err(format!(
            "{} reports are not supported (no TCB decoder for this product)",
            product.kds_name()
        )));
    }
    let key = x509::p384_key(vcek.spki()).map_err(|e| err(format!("VCEK key: {e}")))?;
    let name_ext = vcek
        .extension(&vcek_oid::PRODUCT_NAME)
        .ok_or_else(|| err("VCEK lacks the productName extension"))?;
    let name = der_lite::single(
        name_ext.extn_value.as_bytes(),
        tag::IA5_STRING,
        "productName",
    )
    .map_err(err)?;
    let name = String::from_utf8_lossy(name.value);
    let base = name.split('-').next().unwrap_or_default();
    if base != product.kds_name() {
        return Err(err(format!(
            "VCEK product {name:?} is not {}",
            product.kds_name()
        )));
    }
    let hwid = vcek
        .extension(&vcek_oid::HWID)
        .ok_or_else(|| err("VCEK lacks the hwID extension"))?;
    if !bool::from(hwid.extn_value.as_bytes().ct_eq(&rep.chip_id)) {
        return Err(err("VCEK hwID does not equal the report's CHIP_ID"));
    }
    let tcb_ext = [
        (vcek_oid::BL_SPL, 0usize, "blSPL"),
        (vcek_oid::TEE_SPL, 1, "teeSPL"),
        (vcek_oid::SNP_SPL, 6, "snpSPL"),
        (vcek_oid::UCODE_SPL, 7, "ucodeSPL"),
    ];
    for (oid, idx, what) in tcb_ext {
        if ext_uint(&vcek, &oid, what)? != u64::from(rep.reported_tcb[idx]) {
            return Err(err(format!("VCEK {what} does not equal REPORTED_TCB")));
        }
    }

    // Report signature.
    if rep.sig_r[48..].iter().any(|b| *b != 0) || rep.sig_s[48..].iter().any(|b| *b != 0) {
        return Err(err("signature R/S padding is not zero"));
    }
    let mut rs = [0u8; 96];
    for i in 0..48 {
        rs[i] = rep.sig_r[47 - i];
        rs[48 + i] = rep.sig_s[47 - i];
    }
    let sig =
        p384::ecdsa::Signature::from_slice(&rs).map_err(|_| err("malformed report signature"))?;
    signature::Verifier::verify(&key, &report[..SNP_SIGNED_LEN], &sig)
        .map_err(|_| err("report signature does not verify with the VCEK"))?;

    // Policy, now that the report is authentic.
    if rep.policy & POLICY_DEBUG != 0 {
        return Err(err("guest policy allows debugging"));
    }
    if rep.policy & POLICY_MIGRATE_MA != 0 {
        return Err(err("guest policy allows a migration agent"));
    }
    if rep.vmpl != policy.expected_vmpl {
        return Err(err(format!(
            "VMPL {} differs from the expected {}",
            rep.vmpl, policy.expected_vmpl
        )));
    }
    if let Some(fms) = rep.cpuid_fms
        && !product_matches_cpuid(product, fms)
    {
        return Err(err(format!(
            "CPUID family/model {:02x}/{:02x} is not {}",
            fms.0,
            fms.1,
            product.kds_name()
        )));
    }
    for (raw, what) in [
        (&rep.reported_tcb, "REPORTED_TCB"),
        (&rep.current_tcb, "CURRENT_TCB"),
        (&rep.committed_tcb, "COMMITTED_TCB"),
        (&rep.launch_tcb, "LAUNCH_TCB"),
    ] {
        let tcb = tcb_from_raw(raw);
        if !tcb.meets(&policy.min_tcb) {
            return Err(err(format!(
                "{what} {tcb:?} is below the floor {:?}",
                policy.min_tcb
            )));
        }
    }

    Ok(SnpClaims {
        report_version: rep.version,
        product,
        vmpl: rep.vmpl,
        debug_allowed: false,
        policy: rep.policy,
        measurement_hex: hex::encode(rep.measurement),
        chip_id_hex: hex::encode(rep.chip_id),
        reported_tcb: tcb_from_raw(&rep.reported_tcb),
        report_data: Digest64(rep.report_data),
        report_sha256: vopenshell_protocol::sha256(report),
        vcek_chain_sha256: chain_sha256,
    })
}

/// Verifies a raw report against a VCEK (DER) and the full policy,
/// including `REPORT_DATA == expected_report_data`.
pub fn verify_snp_report(
    report: &[u8],
    vcek_der: &[u8],
    policy: &SnpPolicy,
) -> Result<SnpClaims, VerifyError> {
    let claims = verify_snp_report_core(report, vcek_der, policy)?;
    if !report_data_matches(&claims.report_data, &policy.expected_report_data) {
        return Err(err("REPORT_DATA does not equal the recomputed rd"));
    }
    Ok(claims)
}

/// Constant-time comparison of REPORT_DATA with the expected rd.
pub fn report_data_matches(actual: &Digest64, expected: &Digest64) -> bool {
    actual.0.ct_eq(&expected.0).into()
}

/// Extracts the VCEK (DER) from an extended-report certificate table
/// (entries of `GUID[16] || offset u32le || length u32le`, terminated by an
/// all-zero entry; offsets relative to the table start; VCEK GUID
/// [`VCEK_GUID`]). Returns `Ok(None)` if absent. Fails on a malformed table
/// or a duplicate VCEK entry.
pub fn vcek_from_cert_table(table: &[u8]) -> Result<Option<Vec<u8>>, VerifyError> {
    const ENTRY: usize = 24;
    const MAX_ENTRIES: usize = 64;
    let mut entries = Vec::new();
    let mut i = 0usize;
    loop {
        let e = table
            .get(i * ENTRY..(i + 1) * ENTRY)
            .ok_or_else(|| err("certificate table has no terminator"))?;
        if e[..16].iter().all(|b| *b == 0) {
            break;
        }
        if i >= MAX_ENTRIES {
            return Err(err("certificate table has too many entries"));
        }
        let guid: [u8; 16] = e[..16].try_into().expect("16 bytes");
        let offset = u32::from_le_bytes(e[16..20].try_into().expect("4 bytes")) as usize;
        let length = u32::from_le_bytes(e[20..24].try_into().expect("4 bytes")) as usize;
        entries.push((guid, offset, length));
        i += 1;
    }
    let header_len = (entries.len() + 1) * ENTRY;
    let mut vcek = None;
    for (guid, offset, length) in entries {
        let end = offset
            .checked_add(length)
            .filter(|&end| offset >= header_len && length > 0 && end <= table.len())
            .ok_or_else(|| err("certificate table entry out of bounds"))?;
        if guid == VCEK_GUID {
            if vcek.is_some() {
                return Err(err("certificate table has two VCEK entries"));
            }
            vcek = Some(table[offset..end].to_vec());
        }
    }
    Ok(vcek)
}

/// The AMD KDS URL for this report's VCEK:
/// `https://kdsintf.amd.com/vcek/v1/{product}/{chip_id hex}?blSPL=..&teeSPL=..&snpSPL=..&ucodeSPL=..`
/// from REPORTED_TCB. Pure string building; the client does the fetch.
pub fn kds_vcek_url(report: &[u8], product: AmdProduct) -> Result<String, VerifyError> {
    if product == AmdProduct::Turin {
        return Err(err("Turin VCEK URLs are not supported"));
    }
    let rep = parse_report(report)?;
    let tcb = tcb_from_raw(&rep.reported_tcb);
    Ok(format!(
        "https://kdsintf.amd.com/vcek/v1/{}/{}?blSPL={}&teeSPL={}&snpSPL={}&ucodeSPL={}",
        product.kds_name(),
        hex::encode(rep.chip_id),
        tcb.bootloader,
        tcb.tee,
        tcb.snp,
        tcb.microcode
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{TEST_NOW, TestPki};
    use vopenshell_protocol::evidence::GCE_SNP_REPORT_VMPL;

    fn policy(pki: &TestPki, rd: Digest64) -> SnpPolicy {
        SnpPolicy {
            expected_report_data: rd,
            expected_vmpl: GCE_SNP_REPORT_VMPL,
            min_tcb: TcbVersion {
                bootloader: 3,
                tee: 0,
                snp: 8,
                microcode: 115,
            },
            chains: vec![pki.amd_chain()],
            now_unix: TEST_NOW,
        }
    }

    fn set_policy_bits(r: &mut [u8], bits: u64) {
        let p = u64::from_le_bytes(r[8..16].try_into().unwrap()) | bits;
        r[8..16].copy_from_slice(&p.to_le_bytes());
    }

    #[test]
    fn good_report_verifies() {
        let pki = TestPki::get();
        let rd = Digest64([0x5a; 64]);
        let report = pki.snp_report(&rd, |_| {});
        let c = verify_snp_report(&report, &pki.vcek_der, &policy(pki, rd)).unwrap();
        assert_eq!(c.report_version, 5);
        assert_eq!(c.product, AmdProduct::Milan);
        assert_eq!(c.vmpl, 0);
        assert!(!c.debug_allowed);
        assert_eq!(c.vcek_chain_sha256.len(), 3);
        assert_eq!(c.report_sha256, vopenshell_protocol::sha256(&report));
        assert_eq!(c.report_data, rd);
    }

    #[test]
    fn report_decoder_enforces_supported_versions_and_reserved_padding() {
        let pki = TestPki::get();
        for version in 2u32..=5 {
            let mut raw = pki.snp_report(&Digest64([0x5a; 64]), |_| {});
            raw[..4].copy_from_slice(&version.to_le_bytes());
            if version == 2 {
                raw[0x188..0x18b].fill(0);
            }
            assert_eq!(parse_report(&raw).unwrap().version, version);
            raw.push(0);
            assert!(
                parse_report(&raw)
                    .unwrap_err()
                    .to_string()
                    .contains("bytes")
            );
        }
        let mut raw = pki.snp_report(&Digest64([0x5a; 64]), |_| {});
        raw[0x4c] = 1;
        assert!(
            parse_report(&raw)
                .unwrap_err()
                .to_string()
                .contains("reserved padding")
        );
        raw[0x4c] = 0;
        raw[0x188..0x18b].copy_from_slice(&[0xff, 0xff, 0xff]);
        assert!(
            parse_report(&raw)
                .unwrap_err()
                .to_string()
                .contains("CPUID")
        );
    }

    #[test]
    fn rejects_tampering_and_policy_violations() {
        let pki = TestPki::get();
        let rd = Digest64([0x5a; 64]);
        let pol = policy(pki, rd);
        let check = |report: &[u8], needle: &str| {
            let e = verify_snp_report(report, &pki.vcek_der, &pol)
                .unwrap_err()
                .to_string();
            assert!(e.contains(needle), "{e} does not contain {needle}");
        };
        // Bad signature: flip a signed byte after signing.
        let mut r = pki.snp_report(&rd, |_| {});
        r[0x90] ^= 1;
        check(&r, "signature does not verify");
        // Flip a signature byte.
        let mut r = pki.snp_report(&rd, |_| {});
        r[0x2a0] ^= 1;
        check(&r, "signature");
        // Wrong report data (validly signed).
        let other = pki.snp_report(&Digest64([1; 64]), |_| {});
        check(&other, "REPORT_DATA");
        // debug=1 (validly signed).
        let r = pki.snp_report(&rd, |r| set_policy_bits(r, POLICY_DEBUG));
        check(&r, "debugging");
        let r = pki.snp_report(&rd, |r| set_policy_bits(r, POLICY_MIGRATE_MA));
        check(&r, "migration agent");
        // VMPL 1 (a less privileged level) instead of 0.
        let r = pki.snp_report(&rd, |r| r[0x30..0x34].copy_from_slice(&1u32.to_le_bytes()));
        check(&r, "VMPL");
        // Current TCB below the floor (reported TCB still matches the VCEK).
        let r = pki.snp_report(&rd, |r| r[0x38 + 7] = 100);
        check(&r, "CURRENT_TCB");
        // VLEK signing key type.
        let r = pki.snp_report(&rd, |r| r[0x48] |= 1 << 2);
        check(&r, "only VCEK");
        // MASK_CHIP_KEY (the report is not VCEK-signed).
        let r = pki.snp_report(&rd, |r| r[0x48] |= 1 << 1);
        check(&r, "MASK_CHIP_KEY");
        // MASK_CHIP_ID: an all-zero CHIP_ID.
        let r = pki.snp_report(&rd, |r| r[0x1a0..0x1e0].fill(0));
        check(&r, "MASK_CHIP_ID");
        // Chip ID differs from the VCEK hwID.
        let r = pki.snp_report(&rd, |r| r[0x1a0] ^= 0xff);
        check(&r, "hwID");
        // Reported TCB differs from the VCEK TCB extensions.
        let r = pki.snp_report(&rd, |r| r[0x180] = 9);
        check(&r, "blSPL");
        // Non-Milan CPUID.
        let r = pki.snp_report(&rd, |r| r[0x188] = 0x1a);
        check(&r, "CPUID");
        // A Milan-signed report with a CPUID model outside every table
        // range.
        let r = pki.snp_report(&rd, |r| r[0x189] = 0xb0);
        check(&r, "CPUID");
        // Length and version.
        check(&r[..100], "bytes");
        let r = pki.snp_report(&rd, |r| r[0] = 1);
        check(&r, "version");
    }

    #[test]
    fn rejects_wrong_vcek_and_chain() {
        let pki = TestPki::get();
        let rd = Digest64([0x5a; 64]);
        let report = pki.snp_report(&rd, |_| {});
        let mut pol = policy(pki, rd);
        // The real AMD Milan chain does not sign the test VCEK.
        pol.chains = crate::TrustAnchors::builtin().unwrap().amd_chains;
        let e = verify_snp_report(&report, &pki.vcek_der, &pol).unwrap_err();
        assert!(e.to_string().contains("does not chain"), "{e}");
        // No chain at all: missing collateral (NOT_READY), never a pass.
        pol.chains.clear();
        assert!(
            verify_snp_report(&report, &pki.vcek_der, &pol)
                .unwrap_err()
                .is_not_ready()
        );
        // Expired VCEK.
        let mut pol = policy(pki, rd);
        pol.now_unix = 32_503_680_000; // year 3000
        assert!(verify_snp_report(&report, &pki.vcek_der, &pol).is_err());
        // Garbage VCEK.
        let pol = policy(pki, rd);
        assert!(verify_snp_report(&report, b"not a certificate", &pol).is_err());
        // A VCEK for another chip (the test ASK used as a "VCEK").
        assert!(verify_snp_report(&report, &pki.amd_chain().ask_der, &pol).is_err());
        // The right key, chip and TCB, correctly signed by the ASK, but in
        // a certificate that claims to be a CA.
        let e = verify_snp_report(&report, &pki.vcek_ca_der, &pol).unwrap_err();
        assert!(e.to_string().contains("VCEK is a CA"), "{e}");
        // Audit A69: the right key, chip and TCB, validly signed by the
        // test ASK, but with RSASSA-PKCS1-v1_5 SHA-384 or RSASSA-PSS
        // SHA-256 instead of AMD's RSASSA-PSS SHA-384.
        for (der, oid) in pki
            .vcek_other_alg_der
            .iter()
            .zip(["1.2.840.113549.1.1.12", "1.2.840.113549.1.1.10"])
        {
            let vcek = x509::parse_cert(der).unwrap();
            let ask = x509::parse_cert(&pki.amd_chain().ask_der).unwrap();
            x509::verify_issued_by(&vcek, &ask).unwrap();
            let e = verify_snp_report(&report, der, &pol).unwrap_err();
            assert_eq!(
                e.to_string(),
                format!("SNP: VCEK: signature algorithm {oid} is not RSASSA-PSS with SHA-384"),
            );
        }
        // An ASK signed by the ARK with RSASSA-PKCS1-v1_5 SHA-384 (the
        // VCEK still chains through it by name and key).
        let mut pol_pkcs1 = policy(pki, rd);
        pol_pkcs1.chains[0].ask_der = pki.ask_pkcs1_der.clone();
        let ask = x509::parse_cert(&pki.ask_pkcs1_der).unwrap();
        let ark = x509::parse_cert(&pki.amd_chain().ark_der).unwrap();
        x509::verify_issued_by(&ask, &ark).unwrap();
        let e = verify_snp_report(&report, &pki.vcek_der, &pol_pkcs1).unwrap_err();
        assert!(
            e.to_string().contains(
                "Milan: ASK signature algorithm 1.2.840.113549.1.1.12 is not RSASSA-PSS with SHA-384"
            ),
            "{e}"
        );
        // A chain configured as Turin is refused (no Turin TCB decoder).
        let mut pol = policy(pki, rd);
        pol.chains[0].product = AmdProduct::Turin;
        let e = verify_snp_report(&report, &pki.vcek_der, &pol).unwrap_err();
        assert!(e.to_string().contains("not supported"), "{e}");
    }

    /// The public AMD Milan vectors of the `sev` crate (8.0.0,
    /// `tests/certs_data/report_milan.hex` and `vcek_milan.der`, Apache-2.0)
    /// verify through the pinned real AMD Milan ARK/ASK, exercising the
    /// x509 strictness rules and the VCEK extension formats on a real AMD
    /// certificate.
    #[test]
    fn real_amd_milan_vectors() {
        let hex_text = include_str!("../../tests/data/sev-8.0.0/report_milan.hex");
        let report: Vec<u8> = hex::decode(
            hex_text
                .chars()
                .filter(|c| c.is_ascii_hexdigit())
                .collect::<String>(),
        )
        .unwrap();
        let vcek = include_bytes!("../../tests/data/sev-8.0.0/vcek_milan.der");
        let rep = parse_report(&report).unwrap();
        let anchors = crate::TrustAnchors::builtin().unwrap();
        // Inside the VCEK's validity (2023-2030).
        let now = 1_760_000_000;
        let pol = SnpPolicy {
            expected_report_data: Digest64(rep.report_data),
            expected_vmpl: rep.vmpl,
            min_tcb: TcbVersion::default(),
            chains: anchors.accepted_amd_chains(),
            now_unix: now,
        };
        let c = verify_snp_report(&report, vcek, &pol).unwrap();
        assert_eq!(c.product, AmdProduct::Milan);
        assert!(!c.debug_allowed);
        assert_eq!(c.vcek_chain_sha256.len(), 3);
        // A flipped signed byte breaks the signature.
        let mut bad = report.clone();
        bad[0x90] ^= 1;
        assert!(verify_snp_report(&bad, vcek, &pol).is_err());
    }

    #[test]
    fn cpuid_table() {
        assert_eq!(product_from_cpuid(0x19, 0x01), Some(AmdProduct::Milan));
        assert_eq!(product_from_cpuid(0x19, 0x11), Some(AmdProduct::Genoa));
        assert_eq!(product_from_cpuid(0x19, 0xa0), Some(AmdProduct::Genoa));
        assert_eq!(product_from_cpuid(0x19, 0xaf), Some(AmdProduct::Genoa));
        assert_eq!(product_from_cpuid(0x19, 0xb0), None);
        assert_eq!(product_from_cpuid(0x19, 0x20), None);
        assert_eq!(product_from_cpuid(0x1a, 0x02), Some(AmdProduct::Turin));
        assert_eq!(product_from_cpuid(0x1a, 0x12), None);
        assert_eq!(product_from_cpuid(0x17, 0x31), None);
    }

    #[test]
    fn cert_table() {
        let vcek = vec![0x30, 0x03, 0x02, 0x01, 0x07];
        let other = vec![0xaa; 7];
        let mut table = Vec::new();
        let header = 3 * 24;
        table.extend_from_slice(&[0x11; 16]);
        table.extend_from_slice(&(header as u32).to_le_bytes());
        table.extend_from_slice(&(other.len() as u32).to_le_bytes());
        table.extend_from_slice(&VCEK_GUID);
        table.extend_from_slice(&((header + other.len()) as u32).to_le_bytes());
        table.extend_from_slice(&(vcek.len() as u32).to_le_bytes());
        table.extend_from_slice(&[0u8; 24]);
        table.extend_from_slice(&other);
        table.extend_from_slice(&vcek);
        assert_eq!(vcek_from_cert_table(&table).unwrap(), Some(vcek.clone()));
        // Absent.
        let mut no_vcek = table.clone();
        no_vcek[24..40].copy_from_slice(&[0x22; 16]);
        assert_eq!(vcek_from_cert_table(&no_vcek).unwrap(), None);
        // Out of bounds.
        let mut oob = table.clone();
        oob[44..48].copy_from_slice(&1000u32.to_le_bytes());
        assert!(vcek_from_cert_table(&oob).is_err());
        // Offset into the header.
        let mut hdr = table.clone();
        hdr[40..44].copy_from_slice(&0u32.to_le_bytes());
        assert!(vcek_from_cert_table(&hdr).is_err());
        // Duplicate VCEK.
        let mut dup = table.clone();
        dup[..16].copy_from_slice(&VCEK_GUID);
        assert!(vcek_from_cert_table(&dup).is_err());
        // No terminator.
        assert!(vcek_from_cert_table(&table[..48]).is_err());
    }

    #[test]
    fn kds_url() {
        let pki = TestPki::get();
        let report = pki.snp_report(&Digest64([0; 64]), |_| {});
        let url = kds_vcek_url(&report, AmdProduct::Milan).unwrap();
        assert!(url.starts_with("https://kdsintf.amd.com/vcek/v1/Milan/"));
        assert!(
            url.ends_with("?blSPL=4&teeSPL=0&snpSPL=29&ucodeSPL=222"),
            "{url}"
        );
        assert!(url.contains(&hex::encode(pki.chip_id)));
        assert!(kds_vcek_url(&report, AmdProduct::Turin).is_err());
    }
}
