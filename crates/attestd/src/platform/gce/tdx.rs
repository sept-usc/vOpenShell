// SPDX-License-Identifier: Apache-2.0

//! Intel TDX quotes through configfs-tsm (the request needs feature `tdx`;
//! the quote checks are always built and tested).
//!
//! attestd asks the kernel's configfs-tsm interface
//! (`/sys/kernel/config/tsm/report`, Linux 6.7 and later) for a TDX quote
//! with `REPORTDATA = rd`. The guest driver turns the TDREPORT into a quote
//! through the host's quote generation service (GetQuote). There is no
//! other request path and no fallback: `/dev/tdx_guest` only returns a
//! TDREPORT, which is MAC'd by the CPU and cannot be verified remotely,
//! and an ioctl would need `unsafe` code. configfs-tsm is plain file I/O.
//!
//! One request (`request_quote`, feature `tdx`):
//! 1. `mkdir <tsm_dir>/vopenshell-<16 random hex>`; a guard removes the
//!    entry (`rmdir`) on every path;
//! 2. `provider` must be [`TSM_PROVIDER_TDX`];
//! 3. read `generation` (g0);
//! 4. write exactly the 64 bytes of rd to `inblob` (opened for writing
//!    without create or truncate) and close it: configfs applies a binary
//!    attribute when the last reference to the open file is released and
//!    ignores the result, so a rejected write is not reported to userspace;
//! 5. `generation` must become g0 + 1, which proves the kernel took this
//!    write and no other writer used the entry. It is polled for up to
//!    200 ms (`INBLOB_APPLY_WAIT`): a child that attestd forks meanwhile
//!    (`docker` or `systemctl` for `live`) shares the open file until it
//!    execs (the descriptor is close-on-exec), which delays the release;
//! 6. read `outblob`, at most [`MAX_TDX_QUOTE_LEN`] + 1 bytes, which must
//!    be non-empty and within the bound (this is where the GetQuote request
//!    runs; it can take seconds);
//! 7. `generation` must be unchanged, so the quote is for this inblob;
//! 8. [`quote_from_outblob`]: remove all-zero padding after the quote's
//!    declared end, then [`check_quote`].
//!
//! Requests are serialized in the process (the kernel also has a single
//! quote lock, and evidence is assembled under the ledger lock).
//! `privlevel` and `auxblob` are SEV-only and are not used.
//!
//! The checks here are a sanity check of attestd's own output, not an
//! appraisal: the verifier verifies the quote signature, the QE report, the
//! PCK chain to the pinned Intel root, the Intel collateral and the TD
//! attributes policy.

use subtle::ConstantTimeEq as _;
use vopenshell_protocol::Digest64;
use vopenshell_protocol::evidence::MAX_TDX_QUOTE_LEN;

/// The configfs-tsm `provider` of the Linux TDX guest driver.
pub const TSM_PROVIDER_TDX: &str = "tdx_guest";

/// The only accepted quote version (Intel TDX DCAP quote v4).
pub const QUOTE_VERSION: u16 = 4;
/// Attestation key type: ECDSA-256 with P-256.
pub const ATT_KEY_TYPE_ECDSA_P256: u16 = 2;
/// TEE type of a TDX quote.
pub const TEE_TYPE_TDX: u32 = 0x0000_0081;

/// Offset of the quote version (u16 little endian).
pub const VERSION_OFFSET: usize = 0;
/// Offset of the attestation key type (u16 little endian).
pub const ATT_KEY_TYPE_OFFSET: usize = 2;
/// Offset of the TEE type (u32 little endian).
pub const TEE_TYPE_OFFSET: usize = 4;
/// Offset of the TD report body (after the 48-byte header).
pub const TD_REPORT_OFFSET: usize = 48;
/// Offsets of TD_ATTRIBUTES (u64 little endian, at TD report body offset
/// 120) and REPORTDATA (64 bytes, at body offset 520), shared with the
/// verifier and the client.
pub use vopenshell_protocol::ccel::{REPORT_DATA_OFFSET, TD_ATTRIBUTES_OFFSET};
/// Offset of the signature data length (u32 little endian), right after
/// the 584-byte TD report body.
pub const SIG_DATA_LEN_OFFSET: usize = 0x278;
/// Offset of the signature data. A quote is exactly this many bytes plus
/// the signature data length.
pub const SIG_DATA_OFFSET: usize = 0x27C;
/// TD_ATTRIBUTES.DEBUG.
pub const TD_ATTRIBUTES_DEBUG: u64 = 1;

fn le<const N: usize>(bytes: &[u8], offset: usize) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes[offset..offset + N]);
    out
}

/// The length a quote declares for itself: [`SIG_DATA_OFFSET`] plus the
/// signature data length. `bytes` must be at least [`SIG_DATA_OFFSET`]
/// bytes long.
fn declared_len(bytes: &[u8]) -> usize {
    SIG_DATA_OFFSET.saturating_add(u32::from_le_bytes(le(bytes, SIG_DATA_LEN_OFFSET)) as usize)
}

/// Checks a raw quote: at most [`MAX_TDX_QUOTE_LEN`] bytes, version 4,
/// attestation key type 2, TEE type 0x81, a non-empty signature data whose
/// length makes the quote exactly `0x27C + length` bytes, REPORTDATA equal
/// to `rd` (compared in constant time) and the TD_ATTRIBUTES DEBUG bit
/// clear.
pub fn check_quote(quote: &[u8], rd: &Digest64) -> anyhow::Result<()> {
    anyhow::ensure!(
        quote.len() <= MAX_TDX_QUOTE_LEN,
        "TDX quote is {} bytes, more than the {MAX_TDX_QUOTE_LEN}-byte limit",
        quote.len()
    );
    anyhow::ensure!(
        quote.len() >= SIG_DATA_OFFSET,
        "TDX quote is {} bytes, shorter than its {SIG_DATA_OFFSET}-byte header, TD report \
         and signature data length",
        quote.len()
    );
    let version = u16::from_le_bytes(le(quote, VERSION_OFFSET));
    anyhow::ensure!(
        version == QUOTE_VERSION,
        "unsupported TDX quote version {version} (only {QUOTE_VERSION} is accepted)"
    );
    let key_type = u16::from_le_bytes(le(quote, ATT_KEY_TYPE_OFFSET));
    anyhow::ensure!(
        key_type == ATT_KEY_TYPE_ECDSA_P256,
        "TDX quote attestation key type is {key_type}, expected {ATT_KEY_TYPE_ECDSA_P256} \
         (ECDSA P-256)"
    );
    let tee_type = u32::from_le_bytes(le(quote, TEE_TYPE_OFFSET));
    anyhow::ensure!(
        tee_type == TEE_TYPE_TDX,
        "quote TEE type is {tee_type:#x}, expected {TEE_TYPE_TDX:#x} (TDX)"
    );
    let declared = declared_len(quote);
    anyhow::ensure!(
        declared > SIG_DATA_OFFSET,
        "TDX quote has no signature data"
    );
    anyhow::ensure!(
        quote.len() == declared,
        "TDX quote is {} bytes, but its signature data length makes it {declared}",
        quote.len()
    );
    anyhow::ensure!(
        bool::from(quote[REPORT_DATA_OFFSET..REPORT_DATA_OFFSET + 64].ct_eq(&rd.0)),
        "TDX quote does not carry the requested REPORTDATA"
    );
    let attributes = u64::from_le_bytes(le(quote, TD_ATTRIBUTES_OFFSET));
    anyhow::ensure!(
        attributes & TD_ATTRIBUTES_DEBUG == 0,
        "TDX quote is from a debug TD (TD_ATTRIBUTES {attributes:#018x})"
    );
    Ok(())
}

/// Turns a configfs-tsm `outblob` into the quote the evidence carries and
/// checks it ([`check_quote`]).
///
/// The host may return the quote in a larger zero-filled buffer: a probe
/// on a GCE C3 VM read a 4935-byte quote followed by zero bytes. Bytes
/// after the quote's declared end ([`SIG_DATA_OFFSET`] plus the signature
/// data length) must all be zero and are removed, so the evidence (and qd)
/// carry exactly the quote. A non-zero byte there, or an outblob shorter
/// than the declared quote, is an error.
pub fn quote_from_outblob(mut outblob: Vec<u8>, rd: &Digest64) -> anyhow::Result<Vec<u8>> {
    anyhow::ensure!(
        outblob.len() <= MAX_TDX_QUOTE_LEN,
        "the configfs-tsm outblob is {} bytes, more than the {MAX_TDX_QUOTE_LEN}-byte limit",
        outblob.len()
    );
    anyhow::ensure!(
        outblob.len() >= SIG_DATA_OFFSET,
        "the configfs-tsm outblob is {} bytes, shorter than a TDX quote's \
         {SIG_DATA_OFFSET}-byte header, TD report and signature data length",
        outblob.len()
    );
    let declared = declared_len(&outblob);
    anyhow::ensure!(
        outblob.len() >= declared,
        "the configfs-tsm outblob is {} bytes, shorter than the {declared}-byte quote it declares",
        outblob.len()
    );
    anyhow::ensure!(
        outblob[declared..].iter().all(|&b| b == 0),
        "the configfs-tsm outblob has non-zero bytes after the quote's declared end \
         ({declared} bytes)"
    );
    outblob.truncate(declared);
    check_quote(&outblob, rd)?;
    Ok(outblob)
}

#[cfg(feature = "tdx")]
pub use configfs::{probe, request_quote};

#[cfg(feature = "tdx")]
mod configfs {
    use std::fs::{File, OpenOptions};
    use std::io::{self, Read as _, Write as _};
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    use vopenshell_protocol::Digest64;
    use vopenshell_protocol::evidence::MAX_TDX_QUOTE_LEN;

    use super::{TSM_PROVIDER_TDX, quote_from_outblob};

    /// How long a request waits for `generation` to advance after the
    /// inblob write (module docs, step 5).
    pub(super) const INBLOB_APPLY_WAIT: std::time::Duration = std::time::Duration::from_millis(200);
    /// Interval of the `generation` polls after the inblob write.
    const INBLOB_APPLY_POLL: std::time::Duration = std::time::Duration::from_millis(5);

    /// Name prefix of attestd's report entries.
    pub(super) const ENTRY_PREFIX: &str = "vopenshell-";
    /// Bound for the text attributes (`provider`, `generation`).
    const MAX_TEXT_ATTR_LEN: usize = 64;

    /// Serializes configfs-tsm use in this process.
    static REQUEST_LOCK: Mutex<()> = Mutex::new(());

    /// File operations on a configfs-tsm report directory: real configfs
    /// ([`Configfs`]) in production. Tests substitute a fake that emulates
    /// the kernel's `generation` counter on a temporary directory, which a
    /// plain file system cannot do.
    pub(super) trait TsmFs {
        /// `mkdir`: configfs creates the entry with its attributes.
        fn create_dir(&self, path: &Path) -> io::Result<()>;
        /// `rmdir`: configfs releases the entry.
        fn remove_dir(&self, path: &Path) -> io::Result<()>;
        /// Reads at most `limit` bytes of an attribute.
        fn read(&self, path: &Path, limit: usize) -> io::Result<Vec<u8>>;
        /// Writes `data` to an existing attribute, then closes it. Never
        /// creates or truncates.
        fn write(&self, path: &Path, data: &[u8]) -> io::Result<()>;
    }

    /// The kernel's configfs.
    pub(super) struct Configfs;

    impl TsmFs for Configfs {
        fn create_dir(&self, path: &Path) -> io::Result<()> {
            std::fs::create_dir(path)
        }

        fn remove_dir(&self, path: &Path) -> io::Result<()> {
            std::fs::remove_dir(path)
        }

        fn read(&self, path: &Path, limit: usize) -> io::Result<Vec<u8>> {
            let mut buf = Vec::new();
            File::open(path)?.take(limit as u64).read_to_end(&mut buf)?;
            Ok(buf)
        }

        fn write(&self, path: &Path, data: &[u8]) -> io::Result<()> {
            let mut f = OpenOptions::new().write(true).open(path)?;
            f.write_all(data)?;
            // configfs applies a binary attribute on release: when the last
            // reference to the open file goes, which a forked child that has
            // not yet exec'd may still hold.
            drop(f);
            Ok(())
        }
    }

    /// A report entry, removed (`rmdir`) when dropped.
    struct Entry<'a, F: TsmFs> {
        fs: &'a F,
        path: PathBuf,
    }

    impl<'a, F: TsmFs> Entry<'a, F> {
        /// Creates `<tsm_dir>/vopenshell-<16 random hex>`.
        fn create(fs: &'a F, tsm_dir: &Path) -> anyhow::Result<Self> {
            let name = format!(
                "{ENTRY_PREFIX}{}",
                hex::encode(crate::auth::random_bytes::<8>()?)
            );
            let path = tsm_dir.join(name);
            fs.create_dir(&path).map_err(|e| {
                anyhow::anyhow!(
                    "creating the configfs-tsm report entry {}: {e}",
                    path.display()
                )
            })?;
            Ok(Self { fs, path })
        }

        fn attribute(&self, name: &str) -> PathBuf {
            self.path.join(name)
        }

        /// A text attribute without its trailing newline.
        fn read_text(&self, name: &str) -> anyhow::Result<String> {
            let path = self.attribute(name);
            let bytes = self
                .fs
                .read(&path, MAX_TEXT_ATTR_LEN + 1)
                .map_err(|e| anyhow::anyhow!("reading {}: {e}", path.display()))?;
            anyhow::ensure!(
                bytes.len() <= MAX_TEXT_ATTR_LEN,
                "{} is longer than {MAX_TEXT_ATTR_LEN} bytes",
                path.display()
            );
            let text = String::from_utf8(bytes)
                .map_err(|_| anyhow::anyhow!("{} is not UTF-8", path.display()))?;
            Ok(text.strip_suffix('\n').unwrap_or(&text).to_string())
        }

        fn check_provider(&self) -> anyhow::Result<()> {
            let provider = self.read_text("provider")?;
            anyhow::ensure!(
                provider == TSM_PROVIDER_TDX,
                "the configfs-tsm provider is {provider:?}, expected {TSM_PROVIDER_TDX:?}: \
                 not an Intel TDX guest"
            );
            Ok(())
        }

        fn generation(&self) -> anyhow::Result<u64> {
            let text = self.read_text("generation")?;
            parse_generation(&text)
                .ok_or_else(|| anyhow::anyhow!("malformed configfs-tsm generation {text:?}"))
        }

        fn write_inblob(&self, data: &[u8; 64]) -> anyhow::Result<()> {
            let path = self.attribute("inblob");
            self.fs
                .write(&path, data)
                .map_err(|e| anyhow::anyhow!("writing {}: {e}", path.display()))
        }

        fn read_outblob(&self) -> anyhow::Result<Vec<u8>> {
            let path = self.attribute("outblob");
            let blob = self.fs.read(&path, MAX_TDX_QUOTE_LEN + 1).map_err(|e| {
                anyhow::anyhow!(
                    "reading {} (the TDX GetQuote request failed): {e}",
                    path.display()
                )
            })?;
            anyhow::ensure!(!blob.is_empty(), "the configfs-tsm outblob is empty");
            anyhow::ensure!(
                blob.len() <= MAX_TDX_QUOTE_LEN,
                "the configfs-tsm outblob is more than {MAX_TDX_QUOTE_LEN} bytes"
            );
            Ok(blob)
        }
    }

    impl<F: TsmFs> Drop for Entry<'_, F> {
        fn drop(&mut self) {
            if let Err(e) = self.fs.remove_dir(&self.path) {
                tracing::warn!(entry = %self.path.display(), error = %e,
                    "cannot remove the configfs-tsm report entry");
            }
        }
    }

    /// A decimal `u64` as the kernel prints it (digits only).
    fn parse_generation(text: &str) -> Option<u64> {
        if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        text.parse().ok()
    }

    fn lock() -> std::sync::MutexGuard<'static, ()> {
        // The lock guards no data; a panic while it was held leaves
        // nothing inconsistent (the entry guard removed the entry).
        REQUEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Checks that `tsm_dir` is a configfs-tsm report directory whose
    /// provider is [`TSM_PROVIDER_TDX`], using a transient entry. Called
    /// at start-up, before GENESIS.
    pub fn probe(tsm_dir: &Path) -> anyhow::Result<()> {
        let _lock = lock();
        probe_with(&Configfs, tsm_dir)
    }

    /// Requests a quote with `REPORTDATA = rd` (see the module docs for the
    /// exact sequence) and returns it checked, without padding.
    pub fn request_quote(tsm_dir: &Path, rd: &Digest64) -> anyhow::Result<Vec<u8>> {
        let _lock = lock();
        request_quote_with(&Configfs, tsm_dir, rd)
    }

    pub(super) fn probe_with<F: TsmFs>(fs: &F, tsm_dir: &Path) -> anyhow::Result<()> {
        let check = || -> anyhow::Result<()> {
            let entry = Entry::create(fs, tsm_dir)?;
            entry.check_provider()?;
            entry.generation()?;
            Ok(())
        };
        check().map_err(|e| {
            anyhow::anyhow!(
                "configfs-tsm at {} cannot produce TDX quotes: {e:#} (an Intel TDX guest \
                 with configfs mounted, CONFIG_TSM_REPORTS and the tdx_guest driver is needed)",
                tsm_dir.display()
            )
        })
    }

    /// Reads `generation` until it differs from `g0`, for at most
    /// [`INBLOB_APPLY_WAIT`]; returns the last value read.
    fn wait_for_generation_change<F: TsmFs>(entry: &Entry<'_, F>, g0: u64) -> anyhow::Result<u64> {
        let deadline = std::time::Instant::now() + INBLOB_APPLY_WAIT;
        loop {
            let g = entry.generation()?;
            if g != g0 || std::time::Instant::now() >= deadline {
                return Ok(g);
            }
            std::thread::sleep(INBLOB_APPLY_POLL);
        }
    }

    pub(super) fn request_quote_with<F: TsmFs>(
        fs: &F,
        tsm_dir: &Path,
        rd: &Digest64,
    ) -> anyhow::Result<Vec<u8>> {
        let entry = Entry::create(fs, tsm_dir)?;
        entry.check_provider()?;
        let g0 = entry.generation()?;
        let expected = g0
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("configfs-tsm generation {g0} cannot advance"))?;
        entry.write_inblob(&rd.0)?;
        let g1 = wait_for_generation_change(&entry, g0)?;
        anyhow::ensure!(
            g1 != g0,
            "configfs-tsm generation is still {g0} {} ms after writing inblob, expected \
             {expected}: the kernel did not take the report data (it does not report a write \
             it rejects), or another process still holds the inblob file open",
            INBLOB_APPLY_WAIT.as_millis()
        );
        anyhow::ensure!(
            g1 == expected,
            "configfs-tsm generation is {g1} after writing inblob, expected {expected}: \
             another writer used the entry"
        );
        let outblob = entry.read_outblob()?;
        let g2 = entry.generation()?;
        anyhow::ensure!(
            g2 == g1,
            "configfs-tsm generation changed from {g1} to {g2} while the quote was read: the \
             quote may not be for this report data"
        );
        let quote = quote_from_outblob(outblob, rd)?;
        drop(entry);
        Ok(quote)
    }
}

/// A synthetic quote for tests: a valid header, `REPORTDATA = rd`,
/// SEPT_VE_DISABLE set, and `sig_len` bytes of filler signature data.
#[cfg(test)]
pub(crate) fn synthetic_quote(rd: &Digest64, sig_len: usize) -> Vec<u8> {
    let mut q = vec![0u8; SIG_DATA_OFFSET + sig_len];
    q[VERSION_OFFSET..VERSION_OFFSET + 2].copy_from_slice(&QUOTE_VERSION.to_le_bytes());
    q[ATT_KEY_TYPE_OFFSET..ATT_KEY_TYPE_OFFSET + 2]
        .copy_from_slice(&ATT_KEY_TYPE_ECDSA_P256.to_le_bytes());
    q[TEE_TYPE_OFFSET..TEE_TYPE_OFFSET + 4].copy_from_slice(&TEE_TYPE_TDX.to_le_bytes());
    q[TD_ATTRIBUTES_OFFSET..TD_ATTRIBUTES_OFFSET + 8].copy_from_slice(&(1u64 << 28).to_le_bytes());
    q[REPORT_DATA_OFFSET..REPORT_DATA_OFFSET + 64].copy_from_slice(&rd.0);
    q[SIG_DATA_LEN_OFFSET..SIG_DATA_LEN_OFFSET + 4]
        .copy_from_slice(&u32::try_from(sig_len).unwrap().to_le_bytes());
    for (i, b) in q[SIG_DATA_OFFSET..].iter_mut().enumerate() {
        *b = (i % 251) as u8 | 1;
    }
    q
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A quote from a GCE c3-standard-4 Confidential VM (Intel TDX,
    /// us-central1-a, 2026-10-09), read from configfs-tsm `outblob` with
    /// `REPORTDATA` = 64 x `A`. The outblob was copied over the serial
    /// console; the quote's own signature, the QE report signature by the
    /// embedded PCK certificate and the QE report data binding were checked
    /// after reassembly. The outblob carried zero bytes after the quote's
    /// declared 4935 bytes; this file holds the quote without them.
    const C3_QUOTE: &[u8] = include_bytes!("testdata/gcp-c3-tdx-quote.bin");

    fn set_u16(q: &mut [u8], off: usize, v: u16) {
        q[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn set_u32(q: &mut [u8], off: usize, v: u32) {
        q[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    #[test]
    fn shared_offsets_are_the_td_report_layout() {
        const {
            assert!(TD_ATTRIBUTES_OFFSET == TD_REPORT_OFFSET + 120);
            assert!(REPORT_DATA_OFFSET == TD_REPORT_OFFSET + 520);
            assert!(REPORT_DATA_OFFSET + 64 == SIG_DATA_LEN_OFFSET);
        }
    }

    #[test]
    fn real_c3_quote_passes() {
        let rd = Digest64([b'A'; 64]);
        assert_eq!(C3_QUOTE.len(), 4935);
        check_quote(C3_QUOTE, &rd).unwrap();
        // TD_ATTRIBUTES on C3: only SEPT_VE_DISABLE (bit 28).
        assert_eq!(
            u64::from_le_bytes(le(C3_QUOTE, TD_ATTRIBUTES_OFFSET)),
            0x1000_0000
        );
        let e = check_quote(C3_QUOTE, &Digest64([b'B'; 64])).unwrap_err();
        assert!(e.to_string().contains("REPORTDATA"), "{e}");
        // The outblob form: zero padding is removed.
        let mut outblob = C3_QUOTE.to_vec();
        outblob.resize(8000, 0);
        assert_eq!(quote_from_outblob(outblob, &rd).unwrap(), C3_QUOTE);
        assert_eq!(
            quote_from_outblob(C3_QUOTE.to_vec(), &rd).unwrap(),
            C3_QUOTE
        );
    }

    #[test]
    fn synthetic_quote_passes() {
        let rd = Digest64([0x3c; 64]);
        for sig_len in [1, 4299, MAX_TDX_QUOTE_LEN - SIG_DATA_OFFSET] {
            check_quote(&synthetic_quote(&rd, sig_len), &rd).unwrap();
        }
    }

    #[test]
    fn header_checks() {
        let rd = Digest64([0x3c; 64]);
        let good = synthetic_quote(&rd, 4299);
        let fails = |q: &[u8], what: &str| {
            let e = check_quote(q, &rd).unwrap_err().to_string();
            assert!(e.contains(what), "{what}: {e}");
        };
        for v in [0u16, 3, 5] {
            let mut q = good.clone();
            set_u16(&mut q, VERSION_OFFSET, v);
            fails(&q, "version");
        }
        for t in [0u16, 1, 3] {
            let mut q = good.clone();
            set_u16(&mut q, ATT_KEY_TYPE_OFFSET, t);
            fails(&q, "key type");
        }
        // SGX (0) and anything else.
        for t in [0u32, 0x80, 0x0100_0081] {
            let mut q = good.clone();
            set_u32(&mut q, TEE_TYPE_OFFSET, t);
            fails(&q, "TEE type");
        }
    }

    #[test]
    fn length_checks() {
        let rd = Digest64([0x3c; 64]);
        let good = synthetic_quote(&rd, 4299);
        let fails = |q: &[u8], what: &str| {
            let e = check_quote(q, &rd).unwrap_err().to_string();
            assert!(e.contains(what), "{what}: {e}");
        };
        // One byte more or less than the declared length.
        let mut q = good.clone();
        q.push(0);
        fails(&q, "signature data length makes it");
        let mut q = good.clone();
        q.pop();
        fails(&q, "signature data length makes it");
        // A declared length the quote does not have.
        let mut q = good.clone();
        set_u32(&mut q, SIG_DATA_LEN_OFFSET, u32::MAX);
        fails(&q, "signature data length makes it");
        // No signature data.
        fails(&synthetic_quote(&rd, 0), "no signature data");
        // Shorter than the fixed part.
        fails(&[], "shorter");
        fails(&good[..SIG_DATA_OFFSET - 1], "shorter");
        // Over the bound, even if self-consistent.
        let big = synthetic_quote(&rd, MAX_TDX_QUOTE_LEN - SIG_DATA_OFFSET + 1);
        fails(&big, "limit");
    }

    #[test]
    fn report_data_and_debug_checks() {
        let rd = Digest64([0x3c; 64]);
        let good = synthetic_quote(&rd, 100);
        // REPORTDATA: any differing byte, or a different rd.
        for i in [0, 31, 63] {
            let mut q = good.clone();
            q[REPORT_DATA_OFFSET + i] ^= 1;
            let e = check_quote(&q, &rd).unwrap_err().to_string();
            assert!(e.contains("REPORTDATA"), "{e}");
        }
        assert!(check_quote(&good, &Digest64([0; 64])).is_err());
        // DEBUG (bit 0) set fails; other attribute bits are left to the
        // verifier's policy.
        let mut q = good.clone();
        q[TD_ATTRIBUTES_OFFSET] |= 1;
        let e = check_quote(&q, &rd).unwrap_err().to_string();
        assert!(e.contains("debug TD"), "{e}");
        let mut q = good.clone();
        q[TD_ATTRIBUTES_OFFSET] = 0;
        q[TD_ATTRIBUTES_OFFSET + 3] = 0;
        check_quote(&q, &rd).unwrap();
    }

    #[test]
    fn outblob_padding() {
        let rd = Digest64([0x3c; 64]);
        let quote = synthetic_quote(&rd, 1000);
        // Exact, and zero padded up to the bound.
        assert_eq!(quote_from_outblob(quote.clone(), &rd).unwrap(), quote);
        let mut padded = quote.clone();
        padded.resize(MAX_TDX_QUOTE_LEN, 0);
        assert_eq!(quote_from_outblob(padded, &rd).unwrap(), quote);
        // A non-zero byte after the quote.
        let mut padded = quote.clone();
        padded.extend_from_slice(&[0, 0, 7, 0]);
        let e = quote_from_outblob(padded, &rd).unwrap_err().to_string();
        assert!(e.contains("non-zero"), "{e}");
        // Over the bound, truncated, too short, wrong rd.
        let mut padded = quote.clone();
        padded.resize(MAX_TDX_QUOTE_LEN + 1, 0);
        assert!(quote_from_outblob(padded, &rd).is_err());
        let mut short = quote.clone();
        short.pop();
        let e = quote_from_outblob(short, &rd).unwrap_err().to_string();
        assert!(e.contains("shorter than the"), "{e}");
        assert!(quote_from_outblob(vec![0; SIG_DATA_OFFSET - 1], &rd).is_err());
        assert!(quote_from_outblob(Vec::new(), &rd).is_err());
        assert!(quote_from_outblob(quote, &Digest64([0; 64])).is_err());
    }

    #[cfg(feature = "tdx")]
    mod configfs_requests {
        use std::cell::{Cell, RefCell};
        use std::io;
        use std::path::{Path, PathBuf};

        use super::super::configfs::{
            Configfs, ENTRY_PREFIX, INBLOB_APPLY_WAIT, TsmFs, probe_with, request_quote_with,
        };
        use super::super::*;
        use crate::testutil::TestDir;

        /// What the fake kernel returns as `outblob`, given the inblob.
        #[derive(Clone, Copy)]
        enum Outblob {
            /// A quote for the inblob, `pad` zero bytes appended.
            Quote { pad: usize },
            /// A quote for other report data.
            OtherReportData,
            /// Nothing.
            Empty,
            /// `n` bytes of zeros.
            Zeros(usize),
            /// The read fails (GetQuote failed).
            Fail,
        }

        /// A configfs-tsm report directory emulated on a temporary
        /// directory: `mkdir` creates the attributes, an inblob write
        /// advances `generation` by `bump_on_write`, and an outblob read
        /// returns a scripted quote (and can advance `generation`).
        struct FakeTsm {
            dir: TestDir,
            provider: &'static str,
            initial_generation: &'static str,
            bump_on_write: u64,
            bump_on_outblob_read: bool,
            outblob: Outblob,
            /// The inblob write is applied (and `generation` advanced) only
            /// at this many `generation` reads after it: a release delayed
            /// by a forked child holding the file. 0 applies it at once.
            apply_after_reads: usize,
            pending_apply: RefCell<Option<(PathBuf, usize)>>,
            created: RefCell<Vec<PathBuf>>,
            removed: RefCell<Vec<PathBuf>>,
            inblob_writes: RefCell<Vec<Vec<u8>>>,
            outblob_limits: RefCell<Vec<usize>>,
            generation_reads: Cell<usize>,
        }

        impl FakeTsm {
            fn new() -> Self {
                Self {
                    dir: TestDir::new("tsm"),
                    provider: "tdx_guest\n",
                    initial_generation: "0\n",
                    bump_on_write: 1,
                    bump_on_outblob_read: false,
                    outblob: Outblob::Quote { pad: 0 },
                    apply_after_reads: 0,
                    pending_apply: RefCell::default(),
                    created: RefCell::default(),
                    removed: RefCell::default(),
                    inblob_writes: RefCell::default(),
                    outblob_limits: RefCell::default(),
                    generation_reads: Cell::new(0),
                }
            }

            fn tsm_dir(&self) -> &Path {
                self.dir.path()
            }

            fn bump(&self, entry: &Path, by: u64) -> io::Result<()> {
                let path = entry.join("generation");
                let g: u64 = std::fs::read_to_string(&path)?.trim().parse().unwrap();
                std::fs::write(path, format!("{}\n", g + by))
            }

            /// Entries left in the directory.
            fn leftover(&self) -> usize {
                std::fs::read_dir(self.tsm_dir()).unwrap().count()
            }
        }

        impl TsmFs for FakeTsm {
            fn create_dir(&self, path: &Path) -> io::Result<()> {
                std::fs::create_dir(path)?;
                std::fs::write(path.join("provider"), self.provider)?;
                std::fs::write(path.join("generation"), self.initial_generation)?;
                std::fs::write(path.join("inblob"), b"")?;
                std::fs::write(path.join("outblob"), b"")?;
                self.created.borrow_mut().push(path.to_path_buf());
                Ok(())
            }

            fn remove_dir(&self, path: &Path) -> io::Result<()> {
                for name in ["provider", "generation", "inblob", "outblob"] {
                    std::fs::remove_file(path.join(name))?;
                }
                std::fs::remove_dir(path)?;
                self.removed.borrow_mut().push(path.to_path_buf());
                Ok(())
            }

            fn read(&self, path: &Path, limit: usize) -> io::Result<Vec<u8>> {
                if path.file_name().is_some_and(|n| n == "generation") {
                    self.generation_reads.set(self.generation_reads.get() + 1);
                    let due = match self.pending_apply.borrow_mut().as_mut() {
                        Some((entry, left)) => {
                            *left -= 1;
                            (*left == 0).then(|| entry.clone())
                        }
                        None => None,
                    };
                    if let Some(entry) = due {
                        self.pending_apply.replace(None);
                        self.bump(&entry, self.bump_on_write)?;
                    }
                }
                if path.file_name().is_none_or(|n| n != "outblob") {
                    return Configfs.read(path, limit);
                }
                self.outblob_limits.borrow_mut().push(limit);
                let entry = path.parent().unwrap();
                let inblob = std::fs::read(entry.join("inblob"))?;
                let mut blob = match self.outblob {
                    Outblob::Quote { pad } => {
                        let mut q = synthetic_quote(&Digest64(inblob.try_into().unwrap()), 4299);
                        q.resize(q.len() + pad, 0);
                        q
                    }
                    Outblob::OtherReportData => synthetic_quote(&Digest64([0xee; 64]), 4299),
                    Outblob::Empty => Vec::new(),
                    Outblob::Zeros(n) => vec![0; n],
                    Outblob::Fail => return Err(io::Error::from_raw_os_error(5)),
                };
                if self.bump_on_outblob_read {
                    self.bump(entry, 1)?;
                }
                blob.truncate(limit);
                Ok(blob)
            }

            fn write(&self, path: &Path, data: &[u8]) -> io::Result<()> {
                Configfs.write(path, data)?;
                if path.file_name().is_some_and(|n| n == "inblob") {
                    self.inblob_writes.borrow_mut().push(data.to_vec());
                    let entry = path.parent().unwrap();
                    if self.apply_after_reads == 0 {
                        self.bump(entry, self.bump_on_write)?;
                    } else {
                        self.pending_apply
                            .replace(Some((entry.to_path_buf(), self.apply_after_reads)));
                    }
                }
                Ok(())
            }
        }

        fn rd() -> Digest64 {
            Digest64(std::array::from_fn(|i| i as u8))
        }

        fn request(fake: &FakeTsm) -> anyhow::Result<Vec<u8>> {
            request_quote_with(fake, fake.tsm_dir(), &rd())
        }

        /// Runs a failing request and checks the entry was removed.
        fn request_fails(fake: &FakeTsm, what: &str) {
            let e = format!("{:#}", request(fake).unwrap_err());
            assert!(e.contains(what), "{what}: {e}");
            assert_eq!(fake.leftover(), 0, "entry left behind");
            assert_eq!(*fake.created.borrow(), *fake.removed.borrow());
        }

        #[test]
        fn request_succeeds_and_removes_the_entry() {
            let fake = FakeTsm::new();
            let quote = request(&fake).unwrap();
            check_quote(&quote, &rd()).unwrap();
            assert_eq!(quote, synthetic_quote(&rd(), 4299));
            // Exactly the 64 bytes of rd were written, once.
            assert_eq!(*fake.inblob_writes.borrow(), vec![rd().0.to_vec()]);
            // One uniquely named entry, removed afterwards.
            {
                let created = fake.created.borrow();
                assert_eq!(created.len(), 1);
                let name = created[0].file_name().unwrap().to_str().unwrap();
                let hex = name.strip_prefix(ENTRY_PREFIX).unwrap();
                assert_eq!(hex.len(), 16);
                assert!(
                    hex.bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                );
                assert_eq!(*fake.removed.borrow(), *created);
            }
            assert_eq!(fake.leftover(), 0);
            // The outblob read is bounded; generation was read three times.
            assert_eq!(*fake.outblob_limits.borrow(), vec![MAX_TDX_QUOTE_LEN + 1]);
            assert_eq!(fake.generation_reads.get(), 3);
            // A second request uses a fresh entry.
            request(&fake).unwrap();
            let created = fake.created.borrow();
            assert_eq!(created.len(), 2);
            assert_ne!(created[0], created[1]);
        }

        #[test]
        fn padded_outblob_is_trimmed() {
            let mut fake = FakeTsm::new();
            fake.outblob = Outblob::Quote { pad: 8000 - 4935 };
            assert_eq!(request(&fake).unwrap(), synthetic_quote(&rd(), 4299));
        }

        #[test]
        fn nonzero_initial_generation() {
            let mut fake = FakeTsm::new();
            fake.initial_generation = "41\n";
            request(&fake).unwrap();
        }

        #[test]
        fn wrong_provider_fails_before_writing() {
            for provider in ["sev_guest\n", "tdx_guest \n", "", "tdx_guest\n\n"] {
                let mut fake = FakeTsm::new();
                fake.provider = provider;
                request_fails(&fake, "provider");
                assert!(fake.inblob_writes.borrow().is_empty());
            }
        }

        #[test]
        fn generation_must_advance_by_one() {
            // The kernel dropped the write (e.g. -EBUSY on release): the
            // request waits for INBLOB_APPLY_WAIT, then fails.
            let mut fake = FakeTsm::new();
            fake.bump_on_write = 0;
            let start = std::time::Instant::now();
            request_fails(&fake, "still 0 200 ms after writing inblob, expected 1");
            assert!(start.elapsed() >= INBLOB_APPLY_WAIT);
            assert!(fake.generation_reads.get() > 3);
            assert!(fake.outblob_limits.borrow().is_empty());
            // Another writer used the entry in between: no wait.
            let mut fake = FakeTsm::new();
            fake.bump_on_write = 2;
            request_fails(&fake, "is 2 after writing inblob, expected 1");
            assert_eq!(fake.generation_reads.get(), 2);
            assert!(fake.outblob_limits.borrow().is_empty());
        }

        /// A forked child holding the inblob file delays the kernel's
        /// release of it: the request waits for `generation` to advance.
        #[test]
        fn delayed_inblob_release_is_awaited() {
            let mut fake = FakeTsm::new();
            fake.apply_after_reads = 4;
            let quote = request(&fake).unwrap();
            assert_eq!(quote, synthetic_quote(&rd(), 4299));
            // g0, four polls (the fourth sees g0 + 1), then g2.
            assert_eq!(fake.generation_reads.get(), 6);
            // A late write by another writer is still refused.
            let mut fake = FakeTsm::new();
            fake.apply_after_reads = 3;
            fake.bump_on_write = 2;
            request_fails(&fake, "is 2 after writing inblob, expected 1");
        }

        #[test]
        fn generation_must_not_change_during_the_read() {
            let mut fake = FakeTsm::new();
            fake.bump_on_outblob_read = true;
            request_fails(&fake, "changed from 1 to 2");
        }

        #[test]
        fn malformed_generation() {
            for g in [
                "",
                "x\n",
                "-1\n",
                "1 2\n",
                "+1\n",
                "99999999999999999999999\n",
            ] {
                let mut fake = FakeTsm::new();
                fake.initial_generation = g;
                request_fails(&fake, "generation");
            }
        }

        #[test]
        fn bad_outblobs() {
            for (outblob, what) in [
                (Outblob::Empty, "outblob is empty"),
                (Outblob::Fail, "GetQuote request failed"),
                (Outblob::OtherReportData, "REPORTDATA"),
                (Outblob::Zeros(100), "shorter than a TDX quote"),
                (Outblob::Zeros(MAX_TDX_QUOTE_LEN + 5), "more than"),
                (
                    Outblob::Quote {
                        pad: MAX_TDX_QUOTE_LEN,
                    },
                    "more than",
                ),
            ] {
                let mut fake = FakeTsm::new();
                fake.outblob = outblob;
                request_fails(&fake, what);
                assert_eq!(*fake.outblob_limits.borrow(), vec![MAX_TDX_QUOTE_LEN + 1]);
            }
        }

        #[test]
        fn missing_directory() {
            let fake = FakeTsm::new();
            let missing = fake.tsm_dir().join("absent");
            let e = request_quote_with(&fake, &missing, &rd()).unwrap_err();
            assert!(
                e.to_string()
                    .contains("creating the configfs-tsm report entry")
            );
            let e = probe_with(&fake, &missing).unwrap_err().to_string();
            assert!(e.contains("cannot produce TDX quotes"), "{e}");
            assert!(e.contains("creating the configfs-tsm report entry"), "{e}");
            assert!(fake.created.borrow().is_empty());
        }

        #[test]
        fn probe_checks_the_provider() {
            let fake = FakeTsm::new();
            probe_with(&fake, fake.tsm_dir()).unwrap();
            assert_eq!(fake.created.borrow().len(), 1);
            assert_eq!(fake.leftover(), 0);
            assert!(fake.inblob_writes.borrow().is_empty());
            let mut fake = FakeTsm::new();
            fake.provider = "sev_guest\n";
            let e = probe_with(&fake, fake.tsm_dir()).unwrap_err().to_string();
            assert!(e.contains("not an Intel TDX guest"), "{e}");
            assert_eq!(fake.leftover(), 0);
        }

        #[test]
        fn real_fs_on_a_plain_directory() {
            // A plain directory has no attributes: the request fails at the
            // provider and the entry is still removed.
            let dir = TestDir::new("tsm-os");
            let e = request_quote(dir.path(), &rd()).unwrap_err().to_string();
            assert!(e.contains("provider"), "{e}");
            assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
            assert!(probe(dir.path()).is_err());
            assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
            assert!(probe(&dir.path().join("absent")).is_err());
        }

        #[test]
        fn real_fs_write_and_read() {
            let dir = TestDir::new("tsm-io");
            // Writing never creates an attribute.
            let missing = dir.path().join("inblob");
            assert!(Configfs.write(&missing, &[1; 64]).is_err());
            assert!(!missing.exists());
            // Writing does not truncate (configfs has no file size; this is
            // what the open flags do on a plain file).
            std::fs::write(&missing, [9u8; 100]).unwrap();
            Configfs.write(&missing, &[1; 64]).unwrap();
            let back = std::fs::read(&missing).unwrap();
            assert_eq!(back.len(), 100);
            assert_eq!(&back[..64], &[1; 64]);
            // Reads are bounded.
            assert_eq!(Configfs.read(&missing, 10).unwrap().len(), 10);
            assert_eq!(Configfs.read(&missing, 1000).unwrap().len(), 100);
        }
    }
}
