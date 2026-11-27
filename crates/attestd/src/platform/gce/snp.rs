// SPDX-License-Identifier: Apache-2.0

//! SEV-SNP guest reports through `/dev/sev-guest` (the request needs
//! feature `snp`; the report checks are always built and tested).
//!
//! attestd requests a plain report (`SNP_GET_REPORT`) with
//! `REPORT_DATA = rd`. It never requests the extended report: the `sev`
//! crate parses the host-supplied certificate table with unchecked
//! pointer arithmetic (entries are read until a zero GUID and each
//! offset/length is dereferenced without a bound), so a malformed or
//! hostile table would make attestd read out of bounds and could leak heap
//! bytes into the evidence. The verifier gets the VCEK from AMD KDS
//! instead (the client fetches and caches it for the report's CHIP_ID and
//! REPORTED_TCB) and pins ARK and ASK. There is no fallback between
//! request kinds: the Linux `sev-guest` driver disables the VMPCK after a
//! failed guest request, so a retry could not recover anyway.
//!
//! The report is checked here before it is used: length, version, VMPL
//! and REPORT_DATA.

use vopenshell_protocol::Digest64;
use vopenshell_protocol::evidence::SNP_REPORT_LEN;

/// Offset of the VERSION field (u32 little endian).
pub const VERSION_OFFSET: usize = 0x00;
/// Offset of the VMPL field (u32 little endian).
pub const VMPL_OFFSET: usize = 0x30;
/// Offset of REPORT_DATA (64 bytes).
pub const REPORT_DATA_OFFSET: usize = 0x50;

fn u32_le(report: &[u8], offset: usize) -> u32 {
    let mut b = [0u8; 4];
    b.copy_from_slice(&report[offset..offset + 4]);
    u32::from_le_bytes(b)
}

/// Checks a raw report (AMD SEV-SNP ABI, ATTESTATION_REPORT): exactly
/// [`SNP_REPORT_LEN`] bytes, version at least 2, VMPL equal to `vmpl`,
/// REPORT_DATA equal to `rd`.
pub fn check_report(report: &[u8], rd: &Digest64, vmpl: u32) -> anyhow::Result<()> {
    anyhow::ensure!(
        report.len() == SNP_REPORT_LEN,
        "SNP report is {} bytes, expected {SNP_REPORT_LEN}",
        report.len()
    );
    let version = u32_le(report, VERSION_OFFSET);
    anyhow::ensure!(version >= 2, "unsupported SNP report version {version}");
    let got_vmpl = u32_le(report, VMPL_OFFSET);
    anyhow::ensure!(
        got_vmpl == vmpl,
        "SNP report VMPL is {got_vmpl}, requested {vmpl}"
    );
    anyhow::ensure!(
        report[REPORT_DATA_OFFSET..REPORT_DATA_OFFSET + 64] == rd.0,
        "SNP report does not carry the requested REPORT_DATA"
    );
    Ok(())
}

/// Requests a plain report with `REPORT_DATA = rd` at `vmpl` and checks
/// it. The evidence carries no certificate table and no VCEK (see the
/// module docs).
#[cfg(feature = "snp")]
pub fn request_report(
    rd: &Digest64,
    vmpl: u32,
) -> anyhow::Result<vopenshell_protocol::SnpEvidence> {
    use sev::firmware::guest::Firmware;
    use vopenshell_protocol::Base64Bytes;

    const MESSAGE_VERSION: u32 = 1;
    let mut fw = Firmware::open().map_err(|e| anyhow::anyhow!("opening /dev/sev-guest: {e}"))?;
    let report = fw
        .get_report(Some(MESSAGE_VERSION), Some(rd.0), Some(vmpl))
        .map_err(|e| anyhow::anyhow!("requesting an SNP report: {e}"))?;
    check_report(&report, rd, vmpl)?;
    Ok(vopenshell_protocol::SnpEvidence {
        report_b64: Base64Bytes::new(report),
        vmpl,
        cert_table_b64: None,
        vcek_der_b64: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(version: u32, vmpl: u32, rd: &Digest64) -> Vec<u8> {
        let mut r = vec![0u8; SNP_REPORT_LEN];
        r[VERSION_OFFSET..VERSION_OFFSET + 4].copy_from_slice(&version.to_le_bytes());
        r[VMPL_OFFSET..VMPL_OFFSET + 4].copy_from_slice(&vmpl.to_le_bytes());
        r[REPORT_DATA_OFFSET..REPORT_DATA_OFFSET + 64].copy_from_slice(&rd.0);
        r
    }

    #[test]
    fn report_checks() {
        let rd = Digest64([0x3c; 64]);
        assert!(check_report(&report(2, 1, &rd), &rd, 1).is_ok());
        assert!(check_report(&report(3, 1, &rd), &rd, 1).is_ok());
        assert!(check_report(&report(1, 1, &rd), &rd, 1).is_err());
        assert!(check_report(&report(2, 0, &rd), &rd, 1).is_err());
        assert!(check_report(&report(2, 1, &Digest64([0; 64])), &rd, 1).is_err());
        let mut short = report(2, 1, &rd);
        short.pop();
        assert!(check_report(&short, &rd, 1).is_err());
        assert!(check_report(&[], &rd, 1).is_err());
    }
}
