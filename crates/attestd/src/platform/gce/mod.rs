// SPDX-License-Identifier: Apache-2.0

//! Google Cloud backends: SEV-SNP (`--platform gce`) and Intel TDX
//! (`--platform gce-tdx`), each with Google's vTPM.
//!
//! - vTPM ([`tpm`], feature `tpm`, tss-esapi), shared by both TEEs: the
//!   certified RSA AK is recreated from the template at NV `0x01c10001` in
//!   the Endorsement hierarchy and must match the certificate at NV
//!   `0x01c10000`; **no fallback** to an ephemeral or unendorsed key. PCR 8
//!   extend/read (the ledger stays in vTPM PCR 8 on TDX too); quote over
//!   `QUOTED_PCRS` (SHA-256) with qd, PCR values checked against the
//!   quote's digest.
//! - SNP ([`snp`], feature `snp`, sev): plain report (never the extended
//!   report, whose host-supplied certificate table the `sev` crate parses
//!   unsafely) with `REPORT_DATA = rd` at `GCE_SNP_REPORT_VMPL`, checked
//!   before use. The verifier gets the VCEK from AMD KDS.
//! - TDX ([`tdx`], feature `tdx`, configfs-tsm, no extra crate): a quote
//!   with `REPORTDATA = rd`, checked before use (version 4, TDX, length,
//!   REPORTDATA, debug off). The verifier verifies it against Intel's
//!   collateral. The TD firmware's CC event log ([`ccel`]) is read once at
//!   open; a problem with it omits it from evidence and never stops
//!   attestd.
//! - Metadata ([`metadata`]): owner key and access mode from the metadata
//!   server with `Metadata-Flavor: Google`. Missing or malformed values are
//!   fatal.
//!
//! One [`GcePlatform`] serves both TEEs ([`GceTee`]). The TEE report or
//! quote comes first and qd binds its exact bytes into the vTPM quote. The
//! TEE is checked before the vTPM is opened, so a wrong platform fails
//! before GENESIS. A TEE whose features (`tpm` and `snp`, or `tpm` and
//! `tdx`) were not built in cannot be opened.

pub mod akcert;
pub mod ccel;
pub mod metadata;
pub mod snp;
pub mod tdx;
pub mod tpm;

use vopenshell_protocol::Platform;

pub use imp::GcePlatform;

/// The TEE a [`GcePlatform`] attests with, next to Google's vTPM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GceTee {
    /// AMD SEV-SNP (`--platform gce`; features `tpm` and `snp`).
    Snp,
    /// Intel TDX through configfs-tsm (`--platform gce-tdx`; features `tpm`
    /// and `tdx`).
    Tdx,
}

impl GceTee {
    /// The platform whose evidence this TEE produces.
    pub fn platform(self) -> Platform {
        match self {
            GceTee::Snp => Platform::GcpSnp,
            GceTee::Tdx => Platform::GcpTdx,
        }
    }

    /// The `--platform` value that selects this TEE.
    pub fn flag(self) -> &'static str {
        match self {
            GceTee::Snp => "gce",
            GceTee::Tdx => "gce-tdx",
        }
    }

    /// The cargo feature this TEE needs besides `tpm`.
    pub fn feature(self) -> &'static str {
        match self {
            GceTee::Snp => "snp",
            GceTee::Tdx => "tdx",
        }
    }

    /// The error [`GcePlatform::open`] returns when this build lacks the
    /// TEE's features.
    pub fn not_built(self) -> anyhow::Error {
        let (feature, flag) = (self.feature(), self.flag());
        anyhow::anyhow!(
            "vopenshell-attestd was built without the `tpm` and `{feature}` features; \
             rebuild with --features tpm,{feature} for --platform {flag}"
        )
    }
}

#[cfg(feature = "tpm")]
mod imp {
    use std::io::Read as _;
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, MutexGuard};

    use vopenshell_protocol::evidence::MAX_EVENT_LOG_BYTES;
    use vopenshell_protocol::{
        Base64Bytes, Digest32, Digest64, LEDGER_PCR, Platform, SnpEvidence, TdxEvidence,
        TpmEvidence, compute_qd,
    };

    use super::{GceTee, tpm::Vtpm};
    use crate::config::GceConfig;
    use crate::platform::{AttestationPlatform, PlatformEvidence};

    /// The TEE half of a [`GcePlatform`] and its settings.
    #[derive(Debug)]
    enum Tee {
        Snp,
        Tdx {
            /// The configfs-tsm report directory.
            tsm_dir: PathBuf,
            /// The CC event log read at open, if usable ([`super::ccel`]).
            ccel: Option<Base64Bytes>,
        },
    }

    /// The GCE backend.
    #[derive(Debug)]
    pub struct GcePlatform {
        tee: Tee,
        tpm: Mutex<Vtpm>,
        ak_public_sha256: Digest32,
        event_log: PathBuf,
    }

    impl GcePlatform {
        /// Checks that this is a guest of `tee` (SNP: `/dev/sev-guest`
        /// exists; TDX: the configfs-tsm provider is `tdx_guest`, then the
        /// CC event log is read, or left out with a warning), then opens
        /// the TPM (loading and checking the certified AK).
        pub fn open(config: &GceConfig, tee: GceTee) -> anyhow::Result<Self> {
            let tee = match tee {
                GceTee::Snp => {
                    snp_probe()?;
                    Tee::Snp
                }
                GceTee::Tdx => {
                    tdx_probe(&config.tsm_report_dir)?;
                    Tee::Tdx {
                        tsm_dir: config.tsm_report_dir.clone(),
                        ccel: super::ccel::load(&config.ccel_table, &config.ccel_data),
                    }
                }
            };
            let vtpm = Vtpm::open(&config.tpm_tcti)?;
            let ak_public_sha256 = vopenshell_protocol::sha256(vtpm.ak_public());
            tracing::info!(ak_public_sha256 = %ak_public_sha256, "certified GCE AK loaded");
            Ok(Self {
                tee,
                tpm: Mutex::new(vtpm),
                ak_public_sha256,
                event_log: config.event_log.clone(),
            })
        }

        fn tpm(&self) -> anyhow::Result<MutexGuard<'_, Vtpm>> {
            self.tpm
                .lock()
                .map_err(|_| anyhow::anyhow!("TPM lock poisoned"))
        }

        /// The TCG event log, if readable and at most
        /// [`MAX_EVENT_LOG_BYTES`] (the evidence bundle's bound, which keeps
        /// the worst-case evidence within the line limit); otherwise it is
        /// omitted (the MVP does not appraise it).
        fn read_event_log(&self) -> Option<Base64Bytes> {
            let f = std::fs::File::open(&self.event_log).ok()?;
            let mut buf = Vec::new();
            match f.take(MAX_EVENT_LOG_BYTES as u64 + 1).read_to_end(&mut buf) {
                Ok(_) if buf.len() <= MAX_EVENT_LOG_BYTES => Some(Base64Bytes::new(buf)),
                Ok(_) => {
                    tracing::warn!("event log too large; omitted from evidence");
                    None
                }
                Err(e) => {
                    tracing::debug!(error = %e, "event log not readable; omitted from evidence");
                    None
                }
            }
        }

        /// The vTPM quote with `qd = compute_qd(rd, tee_report)`, plus the
        /// event log.
        fn vtpm_quote(&self, rd: &Digest64, tee_report: &[u8]) -> anyhow::Result<TpmEvidence> {
            let qd = compute_qd(rd, tee_report);
            let mut tpm_evidence = self.tpm()?.quote(&qd)?;
            tpm_evidence.event_log_b64 = self.read_event_log();
            Ok(tpm_evidence)
        }
    }

    impl AttestationPlatform for GcePlatform {
        fn kind(&self) -> Platform {
            match self.tee {
                Tee::Snp => GceTee::Snp.platform(),
                Tee::Tdx { .. } => GceTee::Tdx.platform(),
            }
        }

        fn read_ledger_pcr(&self) -> anyhow::Result<Digest32> {
            self.tpm()?.read_pcr(LEDGER_PCR)
        }

        fn extend_ledger_pcr(&self, digest: &Digest32) -> anyhow::Result<Digest32> {
            let mut tpm = self.tpm()?;
            tpm.extend_ledger_pcr(digest)?;
            tpm.read_pcr(LEDGER_PCR)
        }

        fn ak_public_sha256(&self) -> Digest32 {
            self.ak_public_sha256
        }

        fn collect_evidence(&self, rd: &Digest64) -> anyhow::Result<PlatformEvidence> {
            // The TEE report or quote first: qd binds its exact bytes into
            // the vTPM quote.
            match &self.tee {
                Tee::Snp => {
                    let snp = snp_report(rd)?;
                    let tpm = self.vtpm_quote(rd, snp.report_b64.as_slice())?;
                    Ok(PlatformEvidence::GcpSnp {
                        tpm: Box::new(tpm),
                        snp: Box::new(snp),
                    })
                }
                Tee::Tdx { tsm_dir, ccel } => {
                    let quote = tdx_quote(tsm_dir, rd)?;
                    let tpm = self.vtpm_quote(rd, &quote)?;
                    Ok(PlatformEvidence::GcpTdx {
                        tpm: Box::new(tpm),
                        tdx: Box::new(TdxEvidence {
                            quote_b64: Base64Bytes::new(quote),
                            ccel_b64: ccel.clone(),
                        }),
                    })
                }
            }
        }
    }

    #[cfg(feature = "snp")]
    fn snp_probe() -> anyhow::Result<()> {
        anyhow::ensure!(
            Path::new("/dev/sev-guest").exists(),
            "/dev/sev-guest is missing: not an SEV-SNP guest"
        );
        Ok(())
    }

    #[cfg(feature = "snp")]
    fn snp_report(rd: &Digest64) -> anyhow::Result<SnpEvidence> {
        super::snp::request_report(rd, vopenshell_protocol::evidence::GCE_SNP_REPORT_VMPL)
    }

    #[cfg(not(feature = "snp"))]
    fn snp_probe() -> anyhow::Result<()> {
        Err(GceTee::Snp.not_built())
    }

    #[cfg(not(feature = "snp"))]
    fn snp_report(_rd: &Digest64) -> anyhow::Result<SnpEvidence> {
        Err(GceTee::Snp.not_built())
    }

    #[cfg(feature = "tdx")]
    fn tdx_probe(tsm_dir: &Path) -> anyhow::Result<()> {
        super::tdx::probe(tsm_dir)
    }

    #[cfg(feature = "tdx")]
    fn tdx_quote(tsm_dir: &Path, rd: &Digest64) -> anyhow::Result<Vec<u8>> {
        super::tdx::request_quote(tsm_dir, rd)
    }

    #[cfg(not(feature = "tdx"))]
    fn tdx_probe(_tsm_dir: &Path) -> anyhow::Result<()> {
        Err(GceTee::Tdx.not_built())
    }

    #[cfg(not(feature = "tdx"))]
    fn tdx_quote(_tsm_dir: &Path, _rd: &Digest64) -> anyhow::Result<Vec<u8>> {
        Err(GceTee::Tdx.not_built())
    }
}

#[cfg(not(feature = "tpm"))]
mod imp {
    use vopenshell_protocol::{Digest32, Digest64};

    use super::GceTee;
    use crate::config::GceConfig;
    use crate::platform::{AttestationPlatform, PlatformEvidence};

    /// The GCE backend. This build lacks the `tpm` feature, so the type has
    /// no values and [`GcePlatform::open`] always fails.
    #[derive(Debug)]
    pub enum GcePlatform {}

    impl GcePlatform {
        /// Always fails: built without the `tpm` feature.
        pub fn open(_config: &GceConfig, tee: GceTee) -> anyhow::Result<Self> {
            Err(tee.not_built())
        }
    }

    impl AttestationPlatform for GcePlatform {
        fn kind(&self) -> vopenshell_protocol::Platform {
            match *self {}
        }
        fn read_ledger_pcr(&self) -> anyhow::Result<Digest32> {
            match *self {}
        }
        fn extend_ledger_pcr(&self, _digest: &Digest32) -> anyhow::Result<Digest32> {
            match *self {}
        }
        fn ak_public_sha256(&self) -> Digest32 {
            match *self {}
        }
        fn collect_evidence(&self, _rd: &Digest64) -> anyhow::Result<PlatformEvidence> {
            match *self {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tee_names() {
        assert_eq!(GceTee::Snp.platform(), Platform::GcpSnp);
        assert_eq!(GceTee::Tdx.platform(), Platform::GcpTdx);
        // The SNP message is unchanged from the SNP-only backend.
        assert_eq!(
            GceTee::Snp.not_built().to_string(),
            "vopenshell-attestd was built without the `tpm` and `snp` features; \
             rebuild with --features tpm,snp for --platform gce"
        );
        assert_eq!(
            GceTee::Tdx.not_built().to_string(),
            "vopenshell-attestd was built without the `tpm` and `tdx` features; \
             rebuild with --features tpm,tdx for --platform gce-tdx"
        );
    }

    /// Without the backend's features, opening fails with the rebuild hint
    /// (before touching any device).
    #[cfg(not(all(feature = "tpm", feature = "tdx")))]
    #[test]
    fn tdx_open_without_features_fails_clearly() {
        let config = crate::config::GceConfig {
            tpm_tcti: crate::config::TPM_TCTI.into(),
            metadata_addr: metadata::METADATA_ADDR.into(),
            metadata_timeout: std::time::Duration::from_secs(1),
            event_log: crate::config::EVENT_LOG_FILE.into(),
            tsm_report_dir: crate::config::TSM_REPORT_DIR.into(),
            ccel_table: crate::config::CCEL_TABLE_FILE.into(),
            ccel_data: crate::config::CCEL_DATA_FILE.into(),
        };
        let e = GcePlatform::open(&config, GceTee::Tdx).unwrap_err();
        assert!(
            e.to_string().contains("rebuild with --features tpm,tdx"),
            "{e}"
        );
    }

    #[cfg(not(all(feature = "tpm", feature = "snp")))]
    #[test]
    fn snp_open_without_features_fails_clearly() {
        let config = crate::config::GceConfig {
            tpm_tcti: crate::config::TPM_TCTI.into(),
            metadata_addr: metadata::METADATA_ADDR.into(),
            metadata_timeout: std::time::Duration::from_secs(1),
            event_log: crate::config::EVENT_LOG_FILE.into(),
            tsm_report_dir: crate::config::TSM_REPORT_DIR.into(),
            ccel_table: crate::config::CCEL_TABLE_FILE.into(),
            ccel_data: crate::config::CCEL_DATA_FILE.into(),
        };
        let e = GcePlatform::open(&config, GceTee::Snp).unwrap_err();
        assert!(
            e.to_string().contains("rebuild with --features tpm,snp"),
            "{e}"
        );
    }
}
