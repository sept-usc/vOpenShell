// SPDX-License-Identifier: Apache-2.0

//! Local client state under `~/.vopenshell/` (or `$VOPENSHELL_HOME`):
//!
//! - `owner.key`: default owner private key (PKCS#8 PEM, 0600);
//! - `endpoints.json`: per endpoint, the boot IDs seen and the pin (boot
//!   ID and endpoint SPKI hash) of the last PASS;
//! - `collateral/`: cached VCEKs (`vcek/<chip id>/<tcb>.der`), AK
//!   intermediates fetched through AIA (`aia/<sha256(url)>.der`) and Intel
//!   TDX collateral from Intel PCS under `tdx/`: `tcb-info-<fmspc>.json`
//!   (FMSPC as 12 lowercase hex digits) and `qe-identity.json`, each a JSON
//!   object `{"body_b64": <the raw response body>, "issuer_chain_der_b64":
//!   [<DER of each certificate of the issuer chain header, leaf first>]}`
//!   (the form an attestation report records), and the CRLs as downloaded
//!   (DER): `pck-crl-platform.der` or `pck-crl-processor.der` (by the PCK
//!   intermediate CA) and `intel-root-ca-crl.der`. A cached Intel item is
//!   reused only while its own `nextUpdate` is more than five minutes
//!   ahead and (TCB info, QE identity) its `tcbEvaluationDataNumber` is at
//!   least the appraisal's minimum, else downloaded again (with downloads
//!   disabled it is used as is, and the appraisal decides);
//! - `deployments/`: one record per deploy request (boot, request digest,
//!   sandbox, callers and the image source: the tar's hash and size).
//!   0600; each request gets its own file.
//!
//! The directory is created (0700) by the first write to it, not when it
//! is located or read, so a command that only reads state, or uses none,
//! works where it does not exist and cannot be created.
//!
//! Nothing here is trusted as a verification input: cached collateral is
//! authenticated by the verifier against pinned roots, and the endpoint
//! book is only used to report a new boot or a changed key.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use vopenshell_protocol::{
    AccessMode, Base64Bytes, BootId, Digest32, ImageSource, Phase, ReleaseManifest, TcbVersion,
    Verdict, sha256,
};
use vopenshell_verifier::evidence::tdx::PckCa;

/// Environment variable overriding the state directory.
pub const STATE_ENV: &str = "VOPENSHELL_HOME";

/// Maximum size of a manifest or state file read from disk.
pub const MAX_STATE_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum number of boot IDs remembered per endpoint.
pub const MAX_SEEN_BOOTS: usize = 64;

/// Current time, unix seconds.
pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Reads a file of at most `limit` bytes.
pub fn read_bounded(path: &Path, limit: u64) -> anyhow::Result<Vec<u8>> {
    let meta = std::fs::metadata(path)
        .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", path.display()))?;
    anyhow::ensure!(
        meta.len() <= limit,
        "{} is larger than {limit} bytes",
        path.display()
    );
    std::fs::read(path).map_err(|e| anyhow::anyhow!("cannot read {}: {e}", path.display()))
}

/// Writes `bytes` to `path` atomically (temporary file in the same
/// directory, then rename) with file mode `mode`.
pub fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> anyhow::Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("{} has no parent directory", path.display()))?;
    let mut suffix = [0u8; 8];
    crate::evidence::os_random(&mut suffix)?;
    let file_name = path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("{} has no file name", path.display()))?
        .to_string_lossy();
    let tmp = dir.join(format!(".{file_name}.{}.tmp", hex::encode(suffix)));
    let result = (|| -> anyhow::Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result.map_err(|e| anyhow::anyhow!("cannot write {}: {e}", path.display()))
}

/// Creates `dir` (and parents) and sets it to mode 0700.
pub fn ensure_private_dir(dir: &Path) -> anyhow::Result<()> {
    std::fs::create_dir_all(dir)
        .map_err(|e| anyhow::anyhow!("cannot create {}: {e}", dir.display()))?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| anyhow::anyhow!("cannot set permissions on {}: {e}", dir.display()))?;
    Ok(())
}

/// The state directory.
#[derive(Debug, Clone)]
pub struct StateDir {
    /// Root path.
    pub root: PathBuf,
    /// A collateral directory used instead of `<root>/collateral`
    /// ([`StateDir::with_collateral_dir`]).
    collateral: Option<PathBuf>,
}

impl StateDir {
    /// `$VOPENSHELL_HOME` or `~/.vopenshell`. Like [`StateDir::at`], it is
    /// not created, and an existing directory is not changed, until
    /// [`StateDir::ensure`] or a write.
    pub fn default_location() -> anyhow::Result<Self> {
        let root = match std::env::var_os(STATE_ENV) {
            Some(v) if !v.is_empty() => PathBuf::from(v),
            _ => {
                let home = std::env::var_os("HOME")
                    .filter(|h| !h.is_empty())
                    .ok_or_else(|| anyhow::anyhow!("HOME is not set; set {STATE_ENV}"))?;
                PathBuf::from(home).join(".vopenshell")
            }
        };
        Ok(Self::at(root))
    }

    /// A specific directory (tests, `--state-dir`). Not created until
    /// [`StateDir::ensure`] or a write.
    pub fn at(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            collateral: None,
        }
    }

    /// The same state directory, but reading and caching collateral in
    /// `dir` (the layout of `<root>/collateral`: `vcek/<chip id>/<tcb>.der`,
    /// `aia/<sha256(url)>.der`, `tdx/...`; see the module docs), for
    /// example collateral saved with evidence (`inspect-evidence
    /// --collateral`).
    pub fn with_collateral_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.collateral = Some(dir.into());
        self
    }

    /// Creates the root if missing and sets it to 0700.
    pub fn ensure(&self) -> anyhow::Result<()> {
        ensure_private_dir(&self.root)
    }

    /// Default owner private key path.
    pub fn owner_key_path(&self) -> PathBuf {
        self.root.join("owner.key")
    }

    /// Collateral cache directory.
    pub fn collateral_dir(&self) -> PathBuf {
        match &self.collateral {
            Some(dir) => dir.clone(),
            None => self.root.join("collateral"),
        }
    }

    /// Path of a cached VCEK for a chip ID and TCB.
    pub fn vcek_cache_path(&self, chip_id_hex: &str, tcb: &TcbVersion) -> PathBuf {
        self.collateral_dir()
            .join("vcek")
            .join(chip_id_hex)
            .join(format!(
                "bl{}-tee{}-snp{}-uc{}.der",
                tcb.bootloader, tcb.tee, tcb.snp, tcb.microcode
            ))
    }

    /// Path of a cached certificate fetched from an AIA URL.
    pub fn aia_cache_path(&self, url: &str) -> PathBuf {
        self.collateral_dir()
            .join("aia")
            .join(format!("{}.der", sha256(url.as_bytes())))
    }

    /// Directory of the cached Intel TDX collateral.
    fn tdx_dir(&self) -> PathBuf {
        self.collateral_dir().join("tdx")
    }

    /// Path of the cached Intel TCB info for an FMSPC.
    pub fn tdx_tcb_info_cache_path(&self, fmspc: &[u8; 6]) -> PathBuf {
        self.tdx_dir()
            .join(format!("tcb-info-{}.json", hex::encode(fmspc)))
    }

    /// Path of the cached Intel TDX QE identity.
    pub fn tdx_qe_identity_cache_path(&self) -> PathBuf {
        self.tdx_dir().join("qe-identity.json")
    }

    /// Path of the cached CRL of a PCK intermediate CA.
    pub fn tdx_pck_crl_cache_path(&self, ca: PckCa) -> PathBuf {
        self.tdx_dir()
            .join(format!("pck-crl-{}.der", ca.pcs_name()))
    }

    /// Path of the cached Intel SGX Root CA CRL.
    pub fn intel_root_ca_crl_cache_path(&self) -> PathBuf {
        self.tdx_dir().join("intel-root-ca-crl.der")
    }

    /// Reads a cached file, if present and small enough.
    pub fn read_cache(&self, path: &Path) -> Option<Vec<u8>> {
        read_bounded(path, MAX_STATE_FILE_BYTES).ok()
    }

    /// Writes a cache file (0644 inside 0700 directories).
    pub fn write_cache(&self, path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
        self.ensure()?;
        if let Some(dir) = path.parent() {
            ensure_private_dir(dir)?;
        }
        write_atomic(path, bytes, 0o644)
    }

    fn book_path(&self) -> PathBuf {
        self.root.join("endpoints.json")
    }

    /// Loads the endpoint book: empty if it does not exist, an error if
    /// that cannot be told (a directory this user may not search), so a
    /// book that cannot be read is not taken for an empty one.
    pub fn load_book(&self) -> anyhow::Result<EndpointBook> {
        let p = self.book_path();
        match p.try_exists() {
            Ok(true) => {}
            Ok(false) => return Ok(EndpointBook::default()),
            Err(e) => anyhow::bail!("cannot read {}: {e}", p.display()),
        }
        let bytes = read_bounded(&p, MAX_STATE_FILE_BYTES)?;
        serde_json::from_slice(&bytes).map_err(|e| anyhow::anyhow!("corrupt {}: {e}", p.display()))
    }

    /// Records an appraisal in the endpoint book; only a PASS moves the
    /// pin. Returns how the appraisal relates to the pin of the book as
    /// read (an error if the book cannot be read), and whether the updated
    /// book was written. The book is read even when the directory cannot
    /// be created or written, so a changed boot or key is still reported
    /// there.
    pub fn record_observation(
        &self,
        obs: &Observation,
    ) -> anyhow::Result<(PinStatus, anyhow::Result<()>)> {
        let ensured = self.ensure();
        let mut book = self.load_book()?;
        let status = book.observe(obs);
        let written = ensured.and_then(|()| {
            let bytes = serde_json::to_vec_pretty(&book)?;
            write_atomic(&self.book_path(), &bytes, 0o600)
        });
        Ok((status, written))
    }

    fn verification_path(&self, endpoint: &str) -> PathBuf {
        let h = sha256(endpoint.as_bytes()).to_hex();
        self.root
            .join("verifications")
            .join(format!("{}.json", &h[..32]))
    }

    /// Saves the bytes of a reusable verification of `endpoint` under
    /// `verifications/` (0600), replacing any earlier one.
    pub fn save_verification(&self, endpoint: &str, bytes: &[u8]) -> anyhow::Result<()> {
        self.ensure()?;
        let path = self.verification_path(endpoint);
        if let Some(dir) = path.parent() {
            ensure_private_dir(dir)?;
        }
        write_atomic(&path, bytes, 0o600)
    }

    /// The saved verification of `endpoint`, if there is one.
    pub fn load_verification(&self, endpoint: &str) -> anyhow::Result<Option<Vec<u8>>> {
        let p = self.verification_path(endpoint);
        match p.try_exists() {
            Ok(true) => Ok(Some(read_bounded(&p, MAX_STATE_FILE_BYTES)?)),
            Ok(false) => Ok(None),
            Err(e) => anyhow::bail!("cannot read {}: {e}", p.display()),
        }
    }

    /// Forgets the saved verification of `endpoint` (nothing if none).
    pub fn remove_verification(&self, endpoint: &str) -> anyhow::Result<()> {
        match std::fs::remove_file(self.verification_path(endpoint)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Saves a deployment record under `deployments/` (0600) and returns
    /// its path, `<boot>-<created>-<first 16 hex of the request
    /// digest>.json`: each request has its own file (two attempts in the
    /// same second do not overwrite each other), and saving the same record
    /// again updates it in place.
    pub fn save_deployment(&self, rec: &DeploymentRecord) -> anyhow::Result<PathBuf> {
        self.ensure()?;
        let dir = self.root.join("deployments");
        ensure_private_dir(&dir)?;
        let path = dir.join(rec.file_name());
        write_atomic(&path, &serde_json::to_vec_pretty(rec)?, 0o600)?;
        Ok(path)
    }
}

/// One appraisal, as recorded in the endpoint book.
#[derive(Debug, Clone)]
pub struct Observation {
    /// Endpoint (`host:port`).
    pub endpoint: String,
    /// Boot ID from the evidence.
    pub boot_id: BootId,
    /// TLS peer SPKI hash.
    pub spki_sha256: Digest32,
    /// Verdict.
    pub verdict: Verdict,
    /// Replayed ledger phase, if the ledger replayed.
    pub phase: Option<Phase>,
    /// Time.
    pub now_unix: u64,
}

/// How an appraisal relates to the endpoint's pin (display only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinStatus {
    /// No earlier PASS for this endpoint. Says nothing about this
    /// appraisal, which may have failed as well.
    FirstContact,
    /// Same boot and key as the last PASS.
    SameBoot,
    /// A different boot than the last PASS (the machine rebooted or was
    /// replaced; the new boot was appraised on its own).
    NewBoot {
        /// Boot ID of the last PASS.
        previous: BootId,
    },
    /// Same boot ID as the last PASS but a different endpoint key. One boot
    /// has exactly one ENDPOINT_KEY, so this is suspicious.
    SameBootNewKey {
        /// Key of the last PASS.
        previous: Digest32,
    },
}

impl std::fmt::Display for PinStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            // Not "first verified contact": this status is also given to
            // an appraisal that did not pass (audit A17).
            PinStatus::FirstContact => f.write_str("no earlier PASS recorded for this endpoint"),
            PinStatus::SameBoot => f.write_str("same boot and key as the last PASS"),
            PinStatus::NewBoot { previous } => {
                write!(f, "NEW_BOOT: the last PASS was boot {previous}")
            }
            PinStatus::SameBootNewKey { previous } => write!(
                f,
                "WARNING: same boot ID as the last PASS but a different endpoint key (was {previous})"
            ),
        }
    }
}

/// A boot ID seen at an endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeenBoot {
    /// Boot ID.
    pub boot_id: BootId,
    /// Endpoint key of that boot.
    pub spki_sha256: Digest32,
    /// First seen.
    pub first_seen: u64,
    /// Last seen.
    pub last_seen: u64,
    /// Last verdict.
    pub last_verdict: Verdict,
    /// Last phase.
    #[serde(default)]
    pub last_phase: Option<Phase>,
}

/// Per-endpoint record.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointRecord {
    /// Boot ID of the last PASS.
    pub pinned_boot_id: Option<BootId>,
    /// Endpoint key of the last PASS.
    pub pinned_spki_sha256: Option<Digest32>,
    /// Boot IDs seen, most recent last.
    pub seen: Vec<SeenBoot>,
}

/// `endpoints.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointBook {
    /// Endpoint (`host:port`) -> record.
    pub endpoints: BTreeMap<String, EndpointRecord>,
}

impl EndpointBook {
    /// Applies an observation; returns the pin status before the update.
    pub fn observe(&mut self, obs: &Observation) -> PinStatus {
        let rec = self.endpoints.entry(obs.endpoint.clone()).or_default();
        let status = match (rec.pinned_boot_id, rec.pinned_spki_sha256) {
            (Some(b), Some(k)) if b == obs.boot_id && k == obs.spki_sha256 => PinStatus::SameBoot,
            (Some(b), Some(k)) if b == obs.boot_id => PinStatus::SameBootNewKey { previous: k },
            (Some(b), _) => PinStatus::NewBoot { previous: b },
            _ => PinStatus::FirstContact,
        };
        match rec
            .seen
            .iter_mut()
            .find(|s| s.boot_id == obs.boot_id && s.spki_sha256 == obs.spki_sha256)
        {
            Some(s) => {
                s.last_seen = obs.now_unix;
                s.last_verdict = obs.verdict;
                s.last_phase = obs.phase;
            }
            None => rec.seen.push(SeenBoot {
                boot_id: obs.boot_id,
                spki_sha256: obs.spki_sha256,
                first_seen: obs.now_unix,
                last_seen: obs.now_unix,
                last_verdict: obs.verdict,
                last_phase: obs.phase,
            }),
        }
        if rec.seen.len() > MAX_SEEN_BOOTS {
            let excess = rec.seen.len() - MAX_SEEN_BOOTS;
            rec.seen.drain(..excess);
        }
        if obs.verdict == Verdict::Pass {
            rec.pinned_boot_id = Some(obs.boot_id);
            rec.pinned_spki_sha256 = Some(obs.spki_sha256);
        }
        status
    }
}

/// A local record of one deploy request. Written by the client only;
/// nothing reads it as a verification input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeploymentRecord {
    /// Endpoint (`host:port`).
    pub endpoint: String,
    /// Boot the request is bound to.
    pub boot_id: BootId,
    /// Endpoint key the upload went to.
    pub endpoint_spki_sha256: Digest32,
    /// `SHA-256(canonical(request))`.
    pub request_sha256: Digest32,
    /// Access mode.
    pub access: AccessMode,
    /// The sandbox the request creates.
    pub sandbox: String,
    /// Caller keys the request admits (public keys).
    pub callers: Vec<Base64Bytes>,
    /// The image source, as signed: the uploaded tar's hash and size.
    pub image: ImageSource,
    /// Creation time.
    pub created_unix: u64,
    /// Final verdict, once known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_verdict: Option<Verdict>,
}

impl DeploymentRecord {
    /// The record's file name under `deployments/`.
    pub fn file_name(&self) -> String {
        format!(
            "{}-{}-{}.json",
            self.boot_id,
            self.created_unix,
            &self.request_sha256.to_hex()[..16]
        )
    }
}

/// Loads a release manifest (JSON) and validates it.
pub fn load_manifest(path: &Path) -> anyhow::Result<ReleaseManifest> {
    let bytes = read_bounded(path, MAX_STATE_FILE_BYTES)?;
    let m: ReleaseManifest = serde_json::from_slice(&bytes)
        .map_err(|e| anyhow::anyhow!("invalid manifest {}: {e}", path.display()))?;
    m.validate()
        .map_err(|e| anyhow::anyhow!("invalid manifest {}: {e}", path.display()))?;
    Ok(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> PathBuf {
        let mut r = [0u8; 8];
        crate::evidence::os_random(&mut r).unwrap();
        std::env::temp_dir().join(format!("vos-client-{tag}-{}", hex::encode(r)))
    }

    fn obs(boot: u8, key: u8, verdict: Verdict) -> Observation {
        Observation {
            endpoint: "h:443".into(),
            boot_id: BootId([boot; 16]),
            spki_sha256: Digest32([key; 32]),
            verdict,
            phase: Some(Phase::Closed),
            now_unix: 100,
        }
    }

    #[test]
    fn pin_transitions() {
        let mut book = EndpointBook::default();
        let first = book.observe(&obs(1, 1, Verdict::Fail));
        assert_eq!(first, PinStatus::FirstContact);
        // The text claims nothing about this appraisal, which failed.
        assert_eq!(
            first.to_string(),
            "no earlier PASS recorded for this endpoint"
        );
        // A FAIL does not pin.
        assert_eq!(
            book.observe(&obs(1, 1, Verdict::Pass)),
            PinStatus::FirstContact
        );
        assert_eq!(book.observe(&obs(1, 1, Verdict::Pass)), PinStatus::SameBoot);
        assert_eq!(
            book.observe(&obs(1, 2, Verdict::Fail)),
            PinStatus::SameBootNewKey {
                previous: Digest32([1; 32])
            }
        );
        assert_eq!(
            book.observe(&obs(2, 3, Verdict::Pass)),
            PinStatus::NewBoot {
                previous: BootId([1; 16])
            }
        );
        let rec = &book.endpoints["h:443"];
        assert_eq!(rec.pinned_boot_id, Some(BootId([2; 16])));
        assert_eq!(rec.seen.len(), 3);
        for i in 0..100u8 {
            book.observe(&obs(10 + i, 9, Verdict::Fail));
        }
        assert_eq!(book.endpoints["h:443"].seen.len(), MAX_SEEN_BOOTS);
    }

    #[test]
    fn state_files_roundtrip_with_modes() {
        let dir = tmpdir("state");
        let s = StateDir::at(&dir);
        s.ensure().unwrap();
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        let record = |o: &Observation| {
            let (status, written) = s.record_observation(o).unwrap();
            written.unwrap();
            status
        };
        assert_eq!(record(&obs(1, 1, Verdict::Pass)), PinStatus::FirstContact);
        assert_eq!(record(&obs(1, 1, Verdict::Pass)), PinStatus::SameBoot);
        let book_mode = std::fs::metadata(dir.join("endpoints.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(book_mode, 0o600);

        let tcb = TcbVersion {
            bootloader: 3,
            tee: 0,
            snp: 8,
            microcode: 115,
        };
        let p = s.vcek_cache_path(&"ab".repeat(64), &tcb);
        assert!(p.ends_with("bl3-tee0-snp8-uc115.der"));
        assert!(s.read_cache(&p).is_none());
        s.write_cache(&p, b"vcek").unwrap();
        assert_eq!(s.read_cache(&p).unwrap(), b"vcek");
        let a = s.aia_cache_path("http://example/ca.crt");
        assert_ne!(a, s.aia_cache_path("http://example/other.crt"));
        // Intel TDX collateral: one TCB info per FMSPC, one CRL per PCK CA.
        let fmspc = [0x00, 0x80, 0x6f, 0x05, 0x00, 0x00];
        let collateral = dir.join("collateral").join("tdx");
        assert_eq!(
            s.tdx_tcb_info_cache_path(&fmspc),
            collateral.join("tcb-info-00806f050000.json")
        );
        assert_eq!(
            s.tdx_qe_identity_cache_path(),
            collateral.join("qe-identity.json")
        );
        assert_eq!(
            s.tdx_pck_crl_cache_path(PckCa::Platform),
            collateral.join("pck-crl-platform.der")
        );
        assert_eq!(
            s.tdx_pck_crl_cache_path(PckCa::Processor),
            collateral.join("pck-crl-processor.der")
        );
        assert_eq!(
            s.intel_root_ca_crl_cache_path(),
            collateral.join("intel-root-ca-crl.der")
        );
        let t = s.tdx_tcb_info_cache_path(&fmspc);
        s.write_cache(&t, b"{}").unwrap();
        assert_eq!(s.read_cache(&t).unwrap(), b"{}");
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&t), 0o644);
        assert_eq!(mode(&collateral), 0o700);
        // Another collateral directory has the same layout.
        let elsewhere = StateDir::at(&dir).with_collateral_dir(dir.join("saved"));
        assert_eq!(
            elsewhere.intel_root_ca_crl_cache_path(),
            dir.join("saved/tdx/intel-root-ca-crl.der")
        );

        let rec = DeploymentRecord {
            endpoint: "h:443".into(),
            boot_id: BootId([1; 16]),
            endpoint_spki_sha256: Digest32([2; 32]),
            request_sha256: Digest32([3; 32]),
            access: AccessMode::Restricted,
            sandbox: "alpha".into(),
            callers: vec![Base64Bytes(vec![6; 32])],
            image: ImageSource::Upload {
                tar_sha256: Digest32([4; 32]),
                tar_size: 10,
            },
            created_unix: 7,
            final_verdict: None,
        };
        let path = s.save_deployment(&rec).unwrap();
        assert!(
            path.ends_with(format!(
                "deployments/{}-7-0303030303030303.json",
                BootId([1; 16])
            )),
            "{}",
            path.display()
        );
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let back: DeploymentRecord =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(back, rec);
        // Another request of the same boot and second gets its own file;
        // saving a record again updates it in place.
        let mut other = rec.clone();
        other.request_sha256 = Digest32([8; 32]);
        let other_path = s.save_deployment(&other).unwrap();
        assert_ne!(other_path, path);
        let mut done = rec.clone();
        done.final_verdict = Some(Verdict::Pass);
        assert_eq!(s.save_deployment(&done).unwrap(), path);
        let back: DeploymentRecord =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(back.final_verdict, Some(Verdict::Pass));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The book is read even where the state directory cannot be created,
    /// so the pin comparison is returned beside the write error; a book
    /// whose presence cannot be checked is an error, not a first contact.
    /// (Regression: the directory was created before the book was read, so
    /// an unwritable state directory lost the comparison, and with it the
    /// warning about a changed key.)
    #[test]
    fn saved_verifications_are_per_endpoint_private_and_removable() {
        let dir = tmpdir("verifications");
        let s = StateDir::at(&dir);
        assert!(s.load_verification("a:443").unwrap().is_none());
        s.save_verification("a:443", b"one").unwrap();
        s.save_verification("b:443", b"two").unwrap();
        assert_eq!(s.load_verification("a:443").unwrap().unwrap(), b"one");
        assert_eq!(s.load_verification("b:443").unwrap().unwrap(), b"two");
        let files: Vec<_> = std::fs::read_dir(dir.join("verifications"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(files.len(), 2);
        for f in &files {
            let mode = std::fs::metadata(f).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        s.save_verification("a:443", b"three").unwrap();
        assert_eq!(s.load_verification("a:443").unwrap().unwrap(), b"three");
        s.remove_verification("a:443").unwrap();
        s.remove_verification("a:443").unwrap();
        assert!(s.load_verification("a:443").unwrap().is_none());
        assert!(s.load_verification("b:443").unwrap().is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unwritable_state_directory_still_compares_the_pin() {
        let dir = tmpdir("unwritable");
        let ro = dir.join("ro");
        let locked = dir.join("locked");
        for d in [&ro, &locked] {
            std::fs::create_dir_all(d).unwrap();
        }
        let chmod = |p: &Path, m: u32| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
        };
        chmod(&ro, 0o555);
        chmod(&locked, 0o000);
        // Root is not held by these modes: nothing to check then.
        if std::fs::read_dir(&locked).is_err() {
            let s = StateDir::at(ro.join("state"));
            let (status, written) = s.record_observation(&obs(1, 1, Verdict::Pass)).unwrap();
            assert_eq!(status, PinStatus::FirstContact);
            let e = written.unwrap_err().to_string();
            assert!(e.contains("cannot create"), "{e}");
            assert!(!ro.join("state").exists());
            let e = StateDir::at(locked.join("state"))
                .record_observation(&obs(1, 1, Verdict::Pass))
                .unwrap_err()
                .to_string();
            assert!(e.contains("cannot read"), "{e}");
        }
        chmod(&locked, 0o700);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn manifest_loading_validates() {
        let dir = tmpdir("manifest");
        ensure_private_dir(&dir).unwrap();
        let p = dir.join("release.json");
        std::fs::write(&p, br#"{"version":1}"#).unwrap();
        assert!(load_manifest(&p).is_err());
        assert!(load_manifest(&dir.join("missing.json")).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
