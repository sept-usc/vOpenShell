// SPDX-License-Identifier: Apache-2.0

//! The TD firmware's CC event log (gce-tdx), read once at start.
//!
//! Linux exposes the ACPI CCEL table as `/sys/firmware/acpi/tables/CCEL`
//! and the log area it names as `/sys/firmware/acpi/tables/data/CCEL`
//! (both mode 0400 root; `CONFIG_ACPI`; present on GCE C3 under Linux 6.12
//! and 7.0 when probed on 2026-10-14). [`load`] reads them once, when
//! [`super::GcePlatform`] opens on gce-tdx:
//!
//! 1. the table, at most 57 bytes read, must be exactly
//!    [`ACPI_TABLE_LEN`] (56) bytes with signature `CCEL`, header length
//!    56, a byte sum of zero, CC type [`CC_TYPE_TDX`] (2) at offset 36,
//!    and a log area length (`LAML`, u64 at offset 40) of 1 to
//!    [`MAX_LAML`] bytes;
//! 2. the log area, at most `LAML` + 1 bytes read, must be exactly `LAML`
//!    bytes;
//! 3. [`vopenshell_protocol::ccel::used_len`] finds the end of the last
//!    event (the rest must be the `0xFF` filler), the used log must be at
//!    most [`MAX_CCEL_BYTES`], and [`vopenshell_protocol::ccel::parse`]
//!    must accept it.
//!
//! Any problem is logged as a warning and the log is left out of evidence;
//! attestd still starts. No claim needs the log to pass, and a missing log
//! never makes a claim pass: the verifier reports its absence as INFO and
//! appraises the RTMRs from the quote. On Linux 6.12 the log is static
//! after ExitBootServices, so evidence requests read nothing more and the
//! ledger lock is not held for any of this.
//!
//! attestd does not replay the log against a quote: the verifier does, and
//! a log that does not replay fails its check there. The log carries no
//! secret; its event data includes boot variable contents and load
//! addresses.

use std::io::Read as _;
use std::path::Path;

use vopenshell_protocol::Base64Bytes;
use vopenshell_protocol::ccel::{self, Ccel};
use vopenshell_protocol::evidence::MAX_CCEL_BYTES;

/// Length of the ACPI CCEL table: the 36-byte ACPI header, CC type,
/// subtype, a reserved u16, `LAML` (u64) and `LASA` (u64).
pub const ACPI_TABLE_LEN: usize = 56;
/// CC type of Intel TDX in the CCEL table.
pub const CC_TYPE_TDX: u8 = 2;
/// Largest log area attestd reads. GCE C3 has 256 KiB (`LAML` 0x40000).
pub const MAX_LAML: u64 = 1024 * 1024;

/// Offset of the CC type in the table.
const CC_TYPE_OFFSET: usize = 36;
/// Offset of `LAML` in the table.
const LAML_OFFSET: usize = 40;

/// Reads the CC event log ([`read`]). On any problem it logs a warning and
/// returns `None`: the log is then left out of evidence, and attestd
/// starts as before.
pub fn load(table: &Path, data: &Path) -> Option<Base64Bytes> {
    match read(table, data) {
        Ok((log, ccel)) => {
            tracing::info!(
                ccel_sha256 = %vopenshell_protocol::sha256(log.as_slice()),
                bytes = log.len(),
                events = ccel.events().len(),
                "TD CC event log loaded; evidence carries it when a client asks"
            );
            Some(log)
        }
        Err(e) => {
            tracing::warn!(
                error = %format!("{e:#}"),
                table = %table.display(),
                data = %data.display(),
                "TD CC event log unusable; evidence will not carry it"
            );
            None
        }
    }
}

/// Reads and checks the table and the log area (module docs, steps 1-3)
/// and returns the used log, exactly as evidence carries it, with its
/// parse.
pub fn read(table: &Path, data: &Path) -> anyhow::Result<(Base64Bytes, Ccel)> {
    let t = read_bounded(table, ACPI_TABLE_LEN + 1)?;
    let laml = check_table(&t)?;
    let area = read_bounded(data, laml + 1)?;
    anyhow::ensure!(
        area.len() == laml,
        "{} is {} bytes, but the CCEL table gives a log area of {laml} bytes",
        data.display(),
        area.len()
    );
    let used = ccel::used_len(&area)?;
    anyhow::ensure!(
        used <= MAX_CCEL_BYTES,
        "the CC event log is {used} bytes, more than the {MAX_CCEL_BYTES}-byte evidence limit"
    );
    let log = &area[..used];
    let parsed = ccel::parse(log)?;
    Ok((Base64Bytes::new(log.to_vec()), parsed))
}

/// Checks the ACPI CCEL table (module docs, step 1) and returns `LAML`.
pub fn check_table(t: &[u8]) -> anyhow::Result<usize> {
    anyhow::ensure!(
        t.len() == ACPI_TABLE_LEN,
        "the CCEL table is {} bytes, not {ACPI_TABLE_LEN}",
        t.len()
    );
    anyhow::ensure!(
        &t[..4] == b"CCEL",
        "the ACPI table signature is {:?}, not \"CCEL\"",
        String::from_utf8_lossy(&t[..4])
    );
    let length = u32::from_le_bytes([t[4], t[5], t[6], t[7]]);
    anyhow::ensure!(
        length as usize == ACPI_TABLE_LEN,
        "the CCEL table header gives a length of {length}, not {ACPI_TABLE_LEN}"
    );
    let sum = t.iter().fold(0u8, |a, &b| a.wrapping_add(b));
    anyhow::ensure!(
        sum == 0,
        "the CCEL table checksum is wrong (byte sum {sum:#04x})"
    );
    let cc_type = t[CC_TYPE_OFFSET];
    anyhow::ensure!(
        cc_type == CC_TYPE_TDX,
        "the CCEL table's CC type is {cc_type}, not {CC_TYPE_TDX} (Intel TDX)"
    );
    let mut laml = [0u8; 8];
    laml.copy_from_slice(&t[LAML_OFFSET..LAML_OFFSET + 8]);
    let laml = u64::from_le_bytes(laml);
    anyhow::ensure!(
        (1..=MAX_LAML).contains(&laml),
        "the CCEL table gives a log area of {laml} bytes, not 1 to {MAX_LAML}"
    );
    // At most MAX_LAML, so the conversion cannot fail.
    Ok(usize::try_from(laml)?)
}

/// Reads at most `limit` bytes of `path`.
fn read_bounded(path: &Path, limit: usize) -> anyhow::Result<Vec<u8>> {
    let f = std::fs::File::open(path)
        .map_err(|e| anyhow::anyhow!("opening {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    f.take(limit as u64)
        .read_to_end(&mut buf)
        .map_err(|e| anyhow::anyhow!("reading {}: {e}", path.display()))?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TestDir;
    use vopenshell_protocol::ccel::{EV_EFI_ACTION, EV_PLATFORM_CONFIG_FLAGS, LogEvent};

    /// The CCEL table of the GCE C3 probe VMs (2026-10-14; also committed
    /// as `crates/protocol/tests/data/ccel/acpi-ccel-table.bin`).
    const C3_TABLE: &str = "4343454c3800000001e8494e54454c2045444b3220202020020000002020202013000001\
                            02000000000004000000000000f05bbf00000000";

    fn c3_table() -> Vec<u8> {
        hex::decode(C3_TABLE).unwrap()
    }

    /// `t` with byte `at` set to `v` and the checksum fixed.
    fn table_with(at: usize, v: u8) -> Vec<u8> {
        let mut t = c3_table();
        t[at] = v;
        t[9] = 0;
        let sum = t.iter().fold(0u8, |a, &b| a.wrapping_add(b));
        t[9] = 0u8.wrapping_sub(sum);
        t
    }

    fn log() -> Vec<u8> {
        ccel::encode(&[
            LogEvent::measured(1, EV_PLATFORM_CONFIG_FLAGS, b"ACPI DATA"),
            LogEvent::measured(2, EV_EFI_ACTION, b"Exit Boot Services Invocation"),
        ])
    }

    /// A log area of `laml` bytes: `log`, then 0xFF.
    fn area(log: &[u8], laml: usize) -> Vec<u8> {
        let mut a = log.to_vec();
        a.resize(laml, 0xFF);
        a
    }

    struct Files {
        dir: TestDir,
    }

    impl Files {
        fn new(table: &[u8], data: &[u8]) -> Self {
            let dir = TestDir::new("ccel");
            std::fs::write(dir.path().join("table"), table).unwrap();
            std::fs::write(dir.path().join("data"), data).unwrap();
            Self { dir }
        }

        fn table(&self) -> std::path::PathBuf {
            self.dir.path().join("table")
        }

        fn data(&self) -> std::path::PathBuf {
            self.dir.path().join("data")
        }

        fn read(&self) -> anyhow::Result<(Base64Bytes, Ccel)> {
            read(&self.table(), &self.data())
        }

        fn load(&self) -> Option<Base64Bytes> {
            load(&self.table(), &self.data())
        }
    }

    #[test]
    fn the_c3_table_passes() {
        assert_eq!(check_table(&c3_table()).unwrap(), 0x40000);
    }

    /// A good table and log area: the used log is carried, without the
    /// filler.
    #[test]
    fn a_good_log_is_loaded() {
        let f = Files::new(&c3_table(), &area(&log(), 0x40000));
        let (bytes, parsed) = f.read().unwrap();
        assert_eq!(bytes.as_slice(), log());
        assert_eq!(parsed.events().len(), 2);
        assert_eq!(f.load(), Some(Base64Bytes::new(log())));
    }

    /// The committed probe log of a c3-standard-4 VM in its whole area.
    #[test]
    fn a_real_c3_log_is_loaded() {
        let probe = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../protocol/tests/data/ccel/gce-c3-ubuntu-20261014/c3-standard-4.ccel");
        let real = std::fs::read(probe).unwrap();
        let f = Files::new(&c3_table(), &area(&real, 0x40000));
        let (bytes, parsed) = f.read().unwrap();
        assert_eq!(bytes.as_slice(), real);
        assert_eq!(bytes.len(), 43_347);
        assert_eq!(parsed.events().len(), 111);
    }

    /// Each problem is refused by `read` with its reason, and `load` then
    /// omits the log instead of failing.
    #[test]
    fn a_bad_table_or_log_area_omits_the_log() {
        let good = area(&log(), 0x40000);
        let mut bad_sum = c3_table();
        bad_sum[20] ^= 1;
        let mut tail = good.clone();
        tail[0x40000 - 1] = 0;
        let mut zero_filler = log();
        zero_filler.resize(0x40000, 0);
        // A used log over the evidence limit, in a larger area.
        let big_events: Vec<Vec<u8>> = (0..300).map(|_| vec![0x41; 1000]).collect();
        let big_log = ccel::encode(
            &big_events
                .iter()
                .map(|d| LogEvent::measured(3, 0xD, d))
                .collect::<Vec<_>>(),
        );
        assert!(big_log.len() > MAX_CCEL_BYTES);
        let mut big_table = c3_table();
        big_table[42] = 0x08; // LAML 0x80000
        big_table[9] = 0;
        let sum = big_table.iter().fold(0u8, |a, &b| a.wrapping_add(b));
        big_table[9] = 0u8.wrapping_sub(sum);
        let cases: Vec<(&str, Vec<u8>, Vec<u8>, &str)> = vec![
            (
                "short table",
                c3_table()[..36].to_vec(),
                good.clone(),
                "36 bytes, not 56",
            ),
            (
                "long table",
                [c3_table(), vec![0]].concat(),
                good.clone(),
                "57 bytes, not 56",
            ),
            (
                "signature",
                table_with(0, b'X'),
                good.clone(),
                "not \"CCEL\"",
            ),
            (
                "header length",
                table_with(4, 60),
                good.clone(),
                "length of 60",
            ),
            ("checksum", bad_sum, good.clone(), "checksum"),
            ("CC type", table_with(36, 1), good.clone(), "CC type is 1"),
            (
                "zero LAML",
                table_with(42, 0),
                good.clone(),
                "log area of 0 bytes",
            ),
            (
                "LAML over 1 MiB",
                table_with(46, 1),
                good.clone(),
                "not 1 to 1048576",
            ),
            (
                "short area",
                c3_table(),
                good[..0x40000 - 1].to_vec(),
                "262143 bytes, but the CCEL table gives a log area of 262144",
            ),
            (
                "long area",
                c3_table(),
                [good.clone(), vec![0xFF]].concat(),
                "262145 bytes",
            ),
            (
                "non-0xFF tail",
                c3_table(),
                tail,
                "0xFF filler at offset 262143",
            ),
            ("zero filler", c3_table(), zero_filler, "CC event log"),
            (
                "not a log",
                c3_table(),
                vec![0xFF; 0x40000],
                "Spec ID event has PCR index",
            ),
            (
                "oversize",
                big_table,
                area(&big_log, 0x80000),
                "more than the 262144-byte evidence limit",
            ),
        ];
        for (what, table, data, want) in cases {
            let f = Files::new(&table, &data);
            let e = format!("{:#}", f.read().unwrap_err());
            assert!(e.contains(want), "{what}: {e}");
            assert_eq!(f.load(), None, "{what}");
        }
        // Missing files.
        let f = Files::new(&c3_table(), &good);
        std::fs::remove_file(f.data()).unwrap();
        assert!(format!("{:#}", f.read().unwrap_err()).contains("opening"));
        assert_eq!(f.load(), None);
        std::fs::remove_file(f.table()).unwrap();
        assert_eq!(f.load(), None);
    }
}
