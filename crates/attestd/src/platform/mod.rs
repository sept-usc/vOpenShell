// SPDX-License-Identifier: Apache-2.0

//! Platform backends. Platform names appear only here (and in the
//! verifier's profiles).
//!
//! Trait methods are blocking; call them from `spawn_blocking`. Boot
//! readiness ([`crate::boot`]), the release ID and the owner settings are
//! resolved by [`crate::run`] from the configuration, not by the backend.

pub mod gce;
pub mod mock;

use std::path::Path;
use std::sync::Arc;

use vopenshell_protocol::{
    AccessMode, Digest32, Digest64, MockEvidence, Platform, SnpEvidence, TdxEvidence, TpmEvidence,
};

use crate::config::{Config, OwnerKeySource, PlatformKind, UNMEASURED_RELEASE};

/// Owner settings from the platform (GCE instance metadata
/// `vopenshell-owner-key`, `vopenshell-access`; mock: flags or a file).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerConfig {
    /// Raw Ed25519 public key (validated: a canonical, non-weak point).
    pub owner_pubkey: [u8; 32],
    /// Access mode, fixed for the boot.
    pub access: AccessMode,
}

/// Platform section of an evidence bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlatformEvidence {
    /// gcp-snp: SNP report and vTPM quote.
    GcpSnp {
        /// vTPM quote, AK and certificate.
        tpm: Box<TpmEvidence>,
        /// SNP report.
        snp: Box<SnpEvidence>,
    },
    /// gcp-tdx: TDX quote and vTPM quote.
    GcpTdx {
        /// vTPM quote, AK and certificate.
        tpm: Box<TpmEvidence>,
        /// TDX quote.
        tdx: Box<TdxEvidence>,
    },
    /// Mock signer output.
    Mock(MockEvidence),
}

impl PlatformEvidence {
    /// The PCR values the evidence reports (already checked by the backend
    /// against the signed quote).
    pub fn pcrs(&self) -> &std::collections::BTreeMap<u8, Digest32> {
        match self {
            PlatformEvidence::GcpSnp { tpm, .. } | PlatformEvidence::GcpTdx { tpm, .. } => {
                &tpm.pcrs
            }
            PlatformEvidence::Mock(m) => &m.pcrs,
        }
    }
}

/// A platform backend.
pub trait AttestationPlatform: Send + Sync + std::fmt::Debug {
    /// Which platform this is.
    fn kind(&self) -> Platform;

    /// Reads PCR 8 (SHA-256 bank).
    fn read_ledger_pcr(&self) -> anyhow::Result<Digest32>;

    /// Extends PCR 8 (SHA-256 bank) with `digest` and returns the value
    /// read back afterwards.
    fn extend_ledger_pcr(&self, digest: &Digest32) -> anyhow::Result<Digest32>;

    /// `SHA-256` of the AK public area bound into rd (gcp-snp, gcp-tdx:
    /// marshalled TPMT_PUBLIC of the certified vTPM AK; mock: the raw signer
    /// public key).
    fn ak_public_sha256(&self) -> Digest32;

    /// Produces the platform evidence for `rd`: the TEE report or quote
    /// with report data = rd first (SNP `REPORT_DATA`, TDX `REPORTDATA`),
    /// then the quote over `QUOTED_PCRS` with
    /// `qualifyingData = compute_qd(rd, <exact report or quote bytes>)`.
    /// Implementations check their own outputs (report data, extraData,
    /// PCR digest) before returning.
    fn collect_evidence(&self, rd: &Digest64) -> anyhow::Result<PlatformEvidence>;
}

/// Opens the configured backend. `gce` without the `tpm` and `snp`
/// features, or `gce-tdx` without the `tpm` and `tdx` features, is an
/// error; `mock` requires `--allow-mock` (checked in `Config::from_args`).
pub fn open(config: &Config) -> anyhow::Result<Arc<dyn AttestationPlatform>> {
    match config.platform {
        PlatformKind::Gce => Ok(Arc::new(gce::GcePlatform::open(
            &config.gce,
            gce::GceTee::Snp,
        )?)),
        PlatformKind::GceTdx => Ok(Arc::new(gce::GcePlatform::open(
            &config.gce,
            gce::GceTee::Tdx,
        )?)),
        PlatformKind::Mock => {
            let mock = config
                .mock
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("mock settings missing"))?;
            Ok(Arc::new(mock::MockPlatform::new(
                mock.state_dir.as_deref(),
            )?))
        }
    }
}

/// Resolves the owner key and access mode: GCE instance metadata, or the
/// mock flags. Any missing or malformed value is an error.
pub async fn owner_config(config: &Config) -> anyhow::Result<OwnerConfig> {
    match config.platform {
        PlatformKind::Gce | PlatformKind::GceTdx => {
            gce::metadata::fetch_owner_config(
                &config.gce.metadata_addr,
                config.gce.metadata_timeout,
            )
            .await
        }
        PlatformKind::Mock => {
            let mock = config
                .mock
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("mock settings missing"))?;
            let b64 = match &mock.owner_key {
                OwnerKeySource::Inline(v) => v.clone(),
                OwnerKeySource::File(path) => std::fs::read_to_string(path)
                    .map_err(|e| anyhow::anyhow!("reading {}: {e}", path.display()))?,
            };
            Ok(OwnerConfig {
                owner_pubkey: gce::metadata::parse_owner_key(&b64)?,
                access: mock.access,
            })
        }
    }
}

/// Resolves the release ID for GENESIS. On gce and gce-tdx it is the
/// dm-verity root hash from the (measured) kernel command line, or
/// `unmeasured` when the command line has none. On mock it is the
/// configured value.
///
/// `/etc/vopenshell/release.json` (if present) is only logged: it lives
/// inside the verity-protected root, so it cannot name that root's hash,
/// and the verifier compares GENESIS `release_id` with the manifest's
/// root hash.
pub fn release_id(config: &Config) -> anyhow::Result<String> {
    log_release_file(&config.release_file);
    match config.platform {
        PlatformKind::Mock => Ok(config
            .mock
            .as_ref()
            .map(|m| m.release_id.clone())
            .unwrap_or_else(|| UNMEASURED_RELEASE.to_string())),
        PlatformKind::Gce | PlatformKind::GceTdx => {
            let cmdline = std::fs::read_to_string(&config.cmdline_file)
                .map_err(|e| anyhow::anyhow!("reading {}: {e}", config.cmdline_file.display()))?;
            Ok(
                release_id_from_cmdline(&cmdline)?
                    .unwrap_or_else(|| UNMEASURED_RELEASE.to_string()),
            )
        }
    }
}

fn log_release_file(path: &Path) {
    const MAX: u64 = 64 * 1024;
    match std::fs::metadata(path) {
        Ok(meta) if meta.len() <= MAX => match std::fs::read(path) {
            Ok(bytes) => match serde_json::from_slice::<serde_json::Value>(&bytes) {
                Ok(v) => {
                    tracing::info!(file = %path.display(), release = %v, "release description")
                }
                Err(e) => {
                    tracing::warn!(file = %path.display(), error = %e, "release description is not JSON")
                }
            },
            Err(e) => {
                tracing::warn!(file = %path.display(), error = %e, "cannot read release description")
            }
        },
        Ok(_) => {
            tracing::warn!(file = %path.display(), "release description is too large; ignored")
        }
        Err(_) => tracing::debug!(file = %path.display(), "no release description"),
    }
}

/// Extracts the dm-verity `roothash=<hex>` (or, if absent, `usrhash=`) from
/// a kernel command line, lowercased. Returns `Ok(None)` if neither is
/// present, and an error if the value is not 32-64 bytes of hex or the key
/// appears more than once with different values.
pub fn release_id_from_cmdline(cmdline: &str) -> anyhow::Result<Option<String>> {
    for key in ["roothash", "usrhash"] {
        let prefix = format!("{key}=");
        let mut found: Option<String> = None;
        for token in cmdline.split_ascii_whitespace() {
            let Some(value) = token.strip_prefix(&prefix) else {
                continue;
            };
            let value = value.to_ascii_lowercase();
            let ok = (64..=128).contains(&value.len())
                && value.len() % 2 == 0
                && value.bytes().all(|b| b.is_ascii_hexdigit());
            anyhow::ensure!(ok, "malformed {key}= on the kernel command line");
            match &found {
                Some(prev) if *prev != value => {
                    anyhow::bail!("conflicting {key}= values on the kernel command line")
                }
                _ => found = Some(value),
            }
        }
        if found.is_some() {
            return Ok(found);
        }
    }
    Ok(None)
}

/// Reads the kernel boot ID (for log correlation only; the ledger's boot ID
/// is generated by attestd).
pub fn read_kernel_boot_id() -> anyhow::Result<vopenshell_protocol::BootId> {
    let s = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    Ok(vopenshell_protocol::BootId::from_uuid_str(&s)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmdline_release_id() {
        let h = "AB".repeat(32);
        let cmd = format!("BOOT_IMAGE=/vmlinuz ro roothash={h} quiet\n");
        assert_eq!(
            release_id_from_cmdline(&cmd).unwrap(),
            Some("ab".repeat(32))
        );
        // usrhash only if no roothash.
        let u = "cd".repeat(32);
        assert_eq!(
            release_id_from_cmdline(&format!("usrhash={u}")).unwrap(),
            Some(u.clone())
        );
        assert_eq!(
            release_id_from_cmdline(&format!("usrhash={u} roothash={h}")).unwrap(),
            Some("ab".repeat(32))
        );
        assert_eq!(release_id_from_cmdline("ro quiet").unwrap(), None);
        assert_eq!(release_id_from_cmdline("").unwrap(), None);
        // A key that merely contains the word is ignored.
        assert_eq!(
            release_id_from_cmdline(&format!("x.roothash={h}")).unwrap(),
            None
        );
        // Malformed values fail closed.
        assert!(release_id_from_cmdline("roothash=").is_err());
        assert!(release_id_from_cmdline("roothash=xyz").is_err());
        assert!(release_id_from_cmdline(&format!("roothash={}", "ab".repeat(31))).is_err());
        // Repeated identical values are fine; conflicting ones are not.
        assert!(release_id_from_cmdline(&format!("roothash={h} roothash={h}")).is_ok());
        assert!(release_id_from_cmdline(&format!("roothash={h} roothash={u}")).is_err());
    }
}
