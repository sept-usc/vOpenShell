// SPDX-License-Identifier: Apache-2.0

//! Mock platform: a software PCR bank and an Ed25519 signer standing in for
//! SNP + vTPM. Evidence follows `vopenshell_protocol::MockEvidence`. Only
//! reachable with `--platform mock --allow-mock`; verifiers accept it only
//! with their own `--allow-mock`. It proves nothing about hardware.
//!
//! The signer key is generated per run, or loaded from (and saved to)
//! `state_dir` as `mock-signer.key` (32-byte seed, mode 0600) with the
//! public key in `mock-signer.pub` (base64), so local verifiers can pin it.
//! `state_dir` must be outside the repository. PCRs other than 8 hold fixed
//! synthetic values so golden PCR checks can be exercised:
//! PCR i = `SHA-256("vopenshell.mock.pcr" || [i])`.

use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::Path;
use std::sync::Mutex;

use ed25519_dalek::{Signer as _, SigningKey};
use vopenshell_protocol::binding::{compute_qd, mock_quote_message, mock_report_bytes};
use vopenshell_protocol::{Base64Bytes, Digest32, Digest64, LEDGER_PCR, MockEvidence, QUOTED_PCRS};

use super::{AttestationPlatform, PlatformEvidence};
use crate::auth::random_bytes;

/// File name of the persisted mock signer seed.
pub const SIGNER_KEY_FILE: &str = "mock-signer.key";
/// File name of the published mock signer public key (base64).
pub const SIGNER_PUB_FILE: &str = "mock-signer.pub";

/// The mock backend.
pub struct MockPlatform {
    /// Software PCR 8.
    pcr8: Mutex<Digest32>,
    /// The signer.
    signer: SigningKey,
}

impl std::fmt::Debug for MockPlatform {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MockPlatform")
            .field(
                "signer_pubkey",
                &hex::encode(self.signer.verifying_key().as_bytes()),
            )
            .finish_non_exhaustive()
    }
}

fn load_or_create_seed(dir: &Path) -> anyhow::Result<[u8; 32]> {
    if !dir.exists() {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| anyhow::anyhow!("creating {}: {e}", dir.display()))?;
    }
    let key_path = dir.join(SIGNER_KEY_FILE);
    match fs::symlink_metadata(&key_path) {
        Ok(meta) => {
            anyhow::ensure!(
                meta.file_type().is_file(),
                "{} is not a regular file",
                key_path.display()
            );
            anyhow::ensure!(
                meta.mode() & 0o077 == 0,
                "{} is readable by group or others (mode {:o})",
                key_path.display(),
                meta.mode() & 0o7777
            );
            let mut seed = [0u8; 32];
            let mut f = fs::File::open(&key_path)?;
            let mut extra = [0u8; 1];
            f.read_exact(&mut seed)
                .map_err(|e| anyhow::anyhow!("reading {}: {e}", key_path.display()))?;
            anyhow::ensure!(
                f.read(&mut extra)? == 0,
                "{} must hold exactly 32 bytes",
                key_path.display()
            );
            Ok(seed)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let seed = random_bytes::<32>()?;
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&key_path)
                .map_err(|e| anyhow::anyhow!("creating {}: {e}", key_path.display()))?;
            f.write_all(&seed)?;
            f.sync_all()?;
            Ok(seed)
        }
        Err(e) => Err(anyhow::anyhow!("inspecting {}: {e}", key_path.display())),
    }
}

impl MockPlatform {
    /// Creates the mock backend with PCR 8 at zero. With `state_dir`, the
    /// signer key is loaded from or saved there and its public key is
    /// written to [`SIGNER_PUB_FILE`].
    pub fn new(state_dir: Option<&Path>) -> anyhow::Result<Self> {
        let mut seed = match state_dir {
            Some(dir) => load_or_create_seed(dir)?,
            None => random_bytes::<32>()?,
        };
        let signer = SigningKey::from_bytes(&seed);
        // `SigningKey` zeroizes itself on drop; clear the transient copy.
        seed.fill(0);
        std::hint::black_box(&seed);
        if let Some(dir) = state_dir {
            let pub_b64 = Base64Bytes::new(signer.verifying_key().to_bytes().to_vec()).to_b64();
            fs::write(dir.join(SIGNER_PUB_FILE), format!("{pub_b64}\n"))?;
        }
        tracing::warn!(
            signer_pubkey = %Base64Bytes::new(signer.verifying_key().to_bytes().to_vec()).to_b64(),
            "MOCK platform: evidence proves nothing about hardware"
        );
        Ok(Self {
            pcr8: Mutex::new(Digest32::ZERO),
            signer,
        })
    }

    /// The synthetic value of PCR `index` (not 8):
    /// `SHA-256("vopenshell.mock.pcr" || [index])`.
    pub fn synthetic_pcr(index: u8) -> Digest32 {
        vopenshell_protocol::encoding::sha256_parts(&[b"vopenshell.mock.pcr", &[index]])
    }

    /// The raw signer public key.
    pub fn signer_pubkey(&self) -> [u8; 32] {
        self.signer.verifying_key().to_bytes()
    }

    fn pcr8(&self) -> anyhow::Result<std::sync::MutexGuard<'_, Digest32>> {
        self.pcr8
            .lock()
            .map_err(|_| anyhow::anyhow!("mock PCR bank lock poisoned"))
    }
}

impl AttestationPlatform for MockPlatform {
    fn kind(&self) -> vopenshell_protocol::Platform {
        vopenshell_protocol::Platform::Mock
    }

    fn read_ledger_pcr(&self) -> anyhow::Result<Digest32> {
        Ok(*self.pcr8()?)
    }

    fn extend_ledger_pcr(&self, digest: &Digest32) -> anyhow::Result<Digest32> {
        let mut pcr = self.pcr8()?;
        *pcr = vopenshell_protocol::pcr_extend(&pcr, digest);
        Ok(*pcr)
    }

    fn ak_public_sha256(&self) -> Digest32 {
        vopenshell_protocol::sha256(&self.signer_pubkey())
    }

    fn collect_evidence(&self, rd: &Digest64) -> anyhow::Result<PlatformEvidence> {
        let report = mock_report_bytes(rd);
        let qd = compute_qd(rd, &report);
        let pcr8 = *self.pcr8()?;
        let pcrs: BTreeMap<u8, Digest32> = QUOTED_PCRS
            .iter()
            .map(|&i| {
                let v = if i == LEDGER_PCR {
                    pcr8
                } else {
                    Self::synthetic_pcr(i)
                };
                (i, v)
            })
            .collect();
        let msg = mock_quote_message(&qd, &pcrs)?;
        let signature = self.signer.sign(&msg);
        Ok(PlatformEvidence::Mock(MockEvidence {
            signer_pubkey_b64: Base64Bytes::new(self.signer_pubkey().to_vec()),
            report_b64: Base64Bytes::new(report),
            pcrs,
            qd,
            signature_b64: Base64Bytes::new(signature.to_bytes().to_vec()),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TestDir;
    use ed25519_dalek::{Signature, VerifyingKey};

    #[test]
    fn synthetic_pcr_vector() {
        let mut manual = b"vopenshell.mock.pcr".to_vec();
        manual.push(7);
        assert_eq!(
            MockPlatform::synthetic_pcr(7),
            vopenshell_protocol::sha256(&manual)
        );
        assert_ne!(
            MockPlatform::synthetic_pcr(0),
            MockPlatform::synthetic_pcr(2)
        );
    }

    #[test]
    fn extend_and_evidence_verify() {
        let p = MockPlatform::new(None).unwrap();
        assert_eq!(p.read_ledger_pcr().unwrap(), Digest32::ZERO);
        let d = vopenshell_protocol::sha256(b"event");
        let after = p.extend_ledger_pcr(&d).unwrap();
        assert_eq!(after, vopenshell_protocol::pcr_extend(&Digest32::ZERO, &d));
        assert_eq!(p.read_ledger_pcr().unwrap(), after);

        let rd = Digest64([0x42; 64]);
        let PlatformEvidence::Mock(ev) = p.collect_evidence(&rd).unwrap() else {
            panic!("mock evidence expected");
        };
        assert_eq!(ev.report_b64.as_slice(), mock_report_bytes(&rd).as_slice());
        assert_eq!(ev.qd, compute_qd(&rd, ev.report_b64.as_slice()));
        assert_eq!(ev.pcrs.keys().copied().collect::<Vec<_>>(), QUOTED_PCRS);
        assert_eq!(ev.pcrs[&8], after);
        assert_eq!(ev.pcrs[&11], MockPlatform::synthetic_pcr(11));
        let vk =
            VerifyingKey::from_bytes(&ev.signer_pubkey_b64.as_slice().try_into().unwrap()).unwrap();
        let sig = Signature::from_slice(ev.signature_b64.as_slice()).unwrap();
        let msg = mock_quote_message(&ev.qd, &ev.pcrs).unwrap();
        vk.verify_strict(&msg, &sig).unwrap();
        assert_eq!(
            p.ak_public_sha256(),
            vopenshell_protocol::sha256(ev.signer_pubkey_b64.as_slice())
        );
        // Tampering with a PCR breaks the signature.
        let mut pcrs = ev.pcrs.clone();
        pcrs.insert(0, Digest32::ZERO);
        let msg = mock_quote_message(&ev.qd, &pcrs).unwrap();
        assert!(vk.verify_strict(&msg, &sig).is_err());
    }

    #[test]
    fn signer_key_persists_in_state_dir() {
        let dir = TestDir::new("mock-state");
        let state = dir.path().join("state");
        let a = MockPlatform::new(Some(&state)).unwrap();
        let b = MockPlatform::new(Some(&state)).unwrap();
        assert_eq!(a.signer_pubkey(), b.signer_pubkey());
        let meta = fs::metadata(state.join(SIGNER_KEY_FILE)).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o600);
        let published = fs::read_to_string(state.join(SIGNER_PUB_FILE)).unwrap();
        assert_eq!(
            Base64Bytes::from_b64(published.trim()).unwrap().as_slice(),
            a.signer_pubkey()
        );
        // Ephemeral keys differ.
        let c = MockPlatform::new(None).unwrap();
        assert_ne!(a.signer_pubkey(), c.signer_pubkey());
        // A key file readable by others is refused.
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(
            state.join(SIGNER_KEY_FILE),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        assert!(MockPlatform::new(Some(&state)).is_err());
        // A key file of the wrong size is refused.
        fs::set_permissions(
            state.join(SIGNER_KEY_FILE),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        fs::write(state.join(SIGNER_KEY_FILE), [1u8; 33]).unwrap();
        assert!(MockPlatform::new(Some(&state)).is_err());
        // Debug never prints the secret.
        assert!(format!("{a:?}").contains("signer_pubkey"));
    }
}
