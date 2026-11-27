// SPDX-License-Identifier: Apache-2.0

//! The release manifest: reference values the publisher (R-PUB) pins for one
//! image build.
//!
//! The hardware reference depends on the platform ([`ReleaseManifest::validate`]):
//! gcp-snp and mock carry an SNP [`ReleaseManifest::tcb_floor`] and no
//! [`ReleaseManifest::tdx`]; gcp-tdx carries a [`TdxReference`] and no SNP
//! floor. Both fields are omitted from the JSON when absent, so gcp-snp and
//! mock manifests serialize (and digest) exactly as before gcp-tdx existed.
//! In the same way, a [`TdxReference`] without RTMR references serializes
//! exactly as before they existed.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::bytes::{Digest32, Digest48};
use crate::canonical::to_canonical_vec;
use crate::common::{GOLDEN_PCRS, LEDGER_PCR, MANIFEST_VERSION, Platform, QUOTED_PCRS};
use crate::encoding::sha256;
use crate::error::{ProtocolError, Result};
use crate::tdx::{HexU64, check_td_attributes};

/// AMD SEV-SNP TCB version components (Milan/Genoa layout).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct TcbVersion {
    /// Boot loader SVN.
    pub bootloader: u8,
    /// PSP OS (TEE) SVN.
    pub tee: u8,
    /// SNP firmware SVN.
    pub snp: u8,
    /// Microcode patch level.
    pub microcode: u8,
}

impl TcbVersion {
    /// True if every component is at least the floor's.
    pub fn meets(&self, floor: &TcbVersion) -> bool {
        self.bootloader >= floor.bootloader
            && self.tee >= floor.tee
            && self.snp >= floor.snp
            && self.microcode >= floor.microcode
    }

    /// Componentwise maximum (used to raise a floor with a local policy).
    pub fn max(&self, other: &TcbVersion) -> TcbVersion {
        TcbVersion {
            bootloader: self.bootloader.max(other.bootloader),
            tee: self.tee.max(other.tee),
            snp: self.snp.max(other.snp),
            microcode: self.microcode.max(other.microcode),
        }
    }
}

/// Most RTMR0 candidates a set of host entries may give: one per ACPI
/// triple, summed over the hosts ([`validate_tdx_hosts`]).
pub const MAX_RTMR0_CANDIDATES: usize = 64;

/// Longest [`TdxHostReference::label`].
pub const MAX_HOST_LABEL_LEN: usize = 64;

/// Intel TDX reference values of a gcp-tdx release.
///
/// `mrtd` and `min_tcb_evaluation_data_number` are always present. The
/// RTMR references (`firmware_sha384`, `rtmr1`, `rtmr2` and `rtmr0`) are
/// given all together or not at all ([`ReleaseManifest::validate`]). Each
/// is omitted from the JSON when absent, so a manifest without them keeps
/// its canonical bytes and digest. There is no RTMR3 field: like any
/// unknown field, `rtmr3` is refused.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TdxReference {
    /// Expected MRTD (SHA-384 of the initial TD contents, the virtual
    /// firmware). Without RTMR references it is a trust-on-first-use
    /// recording of the published image's value, and an all-zero value is
    /// structurally valid (a placeholder that matches no real quote). With
    /// RTMR references it must not be zero.
    pub mrtd: Digest48,
    /// Minimum Intel `tcbEvaluationDataNumber` of the TCB info and QE
    /// identity collateral the verifier accepts.
    pub min_tcb_evaluation_data_number: u32,
    /// SHA-384 of the Google TDVF firmware binary that `mrtd` and
    /// `rtmr0.cfv` describe. It names their source; no check reads the
    /// binary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firmware_sha384: Option<Digest48>,
    /// Expected RTMR1: the boot events from the UEFI boot option to
    /// ExitBootServices, the boot disk's GPT and the UKI's Authenticode
    /// digest among them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtmr1: Option<Digest48>,
    /// Expected RTMR2: the UKI sections systemd-stub measures, the kernel
    /// command line among them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtmr2: Option<Digest48>,
    /// Reference values of RTMR0, which mixes release and host inputs, so
    /// it is described by a template rather than one value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtmr0: Option<Rtmr0Reference>,
}

impl TdxReference {
    /// True when any RTMR reference is given. After
    /// [`ReleaseManifest::validate`] all of them are then given
    /// ([`Self::rtmr_references`]); a check that selects its mode from
    /// this must treat a partial set as malformed, never as absent.
    pub fn has_rtmr_references(&self) -> bool {
        self.firmware_sha384.is_some()
            || self.rtmr1.is_some()
            || self.rtmr2.is_some()
            || self.rtmr0.is_some()
    }

    /// The RTMR references, if every one of them is given.
    pub fn rtmr_references(&self) -> Option<TdxRtmrReferences<'_>> {
        Some(TdxRtmrReferences {
            firmware_sha384: self.firmware_sha384?,
            rtmr1: self.rtmr1?,
            rtmr2: self.rtmr2?,
            rtmr0: self.rtmr0.as_ref()?,
        })
    }

    /// The rules of [`ReleaseManifest::validate`] for the TDX reference.
    fn check(&self) -> std::result::Result<(), String> {
        let Some(refs) = self.rtmr_references() else {
            if self.has_rtmr_references() {
                let missing: Vec<&str> = [
                    ("firmware_sha384", self.firmware_sha384.is_none()),
                    ("rtmr1", self.rtmr1.is_none()),
                    ("rtmr2", self.rtmr2.is_none()),
                    ("rtmr0", self.rtmr0.is_none()),
                ]
                .into_iter()
                .filter(|(_, missing)| *missing)
                .map(|(name, _)| name)
                .collect();
                return Err(format!(
                    "tdx RTMR references are all or none: firmware_sha384, rtmr1, rtmr2 and rtmr0 \
                     go together; missing: {}",
                    missing.join(", ")
                ));
            }
            return Ok(());
        };
        non_zero("tdx.mrtd", &self.mrtd)?;
        non_zero("tdx.firmware_sha384", &refs.firmware_sha384)?;
        non_zero("tdx.rtmr1", &refs.rtmr1)?;
        non_zero("tdx.rtmr2", &refs.rtmr2)?;
        refs.rtmr0.check()
    }
}

/// The RTMR references of a [`TdxReference`] that gives all of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TdxRtmrReferences<'a> {
    /// [`TdxReference::firmware_sha384`].
    pub firmware_sha384: Digest48,
    /// [`TdxReference::rtmr1`].
    pub rtmr1: Digest48,
    /// [`TdxReference::rtmr2`].
    pub rtmr2: Digest48,
    /// [`TdxReference::rtmr0`].
    pub rtmr0: &'a Rtmr0Reference,
}

/// Reference values of RTMR0. They give the digests of RTMR0's events in
/// this order (EV_NO_ACTION events extend nothing and are not listed):
///
/// 1. a host's `td_hob`;
/// 2. `cfv`;
/// 3. the five `secure_boot` digests;
/// 4. the EV_SEPARATOR digest, SHA-384 of four zero bytes (a constant);
/// 5. one of the host's `acpi` triples;
/// 6. the host's `boot_variables`;
/// 7. `db_authority`.
///
/// `cfv`, `secure_boot` and `db_authority` belong to the release; the host
/// entries hold the host-supplied inputs, recorded per machine type.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rtmr0Reference {
    /// The digest of the firmware's configuration volume (CFV) event,
    /// EV_EFI_PLATFORM_FIRMWARE_BLOB2.
    pub cfv: Digest48,
    /// The EV_EFI_VARIABLE_DRIVER_CONFIG digests of SecureBoot, PK, KEK, db
    /// and dbx, in this order.
    pub secure_boot: [Digest48; 5],
    /// The EV_EFI_VARIABLE_AUTHORITY digest: the db entry that authorized
    /// the UKI.
    pub db_authority: Digest48,
    /// The recorded host inputs; a set as [`validate_tdx_hosts`] checks it.
    pub hosts: Vec<TdxHostReference>,
}

impl Rtmr0Reference {
    fn check(&self) -> std::result::Result<(), String> {
        non_zero("tdx.rtmr0.cfv", &self.cfv)?;
        for (i, d) in self.secure_boot.iter().enumerate() {
            non_zero(&format!("tdx.rtmr0.secure_boot[{i}]"), d)?;
        }
        non_zero("tdx.rtmr0.db_authority", &self.db_authority)?;
        check_hosts(&self.hosts).map_err(|reason| format!("tdx.rtmr0.hosts: {reason}"))
    }
}

/// The host-supplied inputs of RTMR0 and the TD configuration of one host
/// shape, for example one machine type. The release manifest holds them in
/// [`Rtmr0Reference::hosts`].
///
/// The JSON object has exactly these members; any other member is refused.
/// A record that adds members, such as the run IDs a recording keeps next
/// to a host, must drop them before the entry parses as a
/// `TdxHostReference`. Parsing checks only the shape: the rules of
/// [`validate_tdx_hosts`] apply to every set of entries before it is used,
/// as [`ReleaseManifest::validate`] applies them to the manifest's.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TdxHostReference {
    /// The entry's name, for example the machine type `c3-standard-4`:
    /// 1 to [`MAX_HOST_LABEL_LEN`] ASCII letters, digits, `.`, `_` and
    /// `-`, starting with a letter or digit, unique in a set.
    pub label: String,
    /// The digest of the TD HOB event (EV_EFI_HANDOFF_TABLES2 "TdxTable").
    pub td_hob: Digest48,
    /// The accepted ACPI table variants: each triple is the three
    /// EV_PLATFORM_CONFIG_FLAGS "ACPI DATA" digests, in log order, and
    /// gives one RTMR0 candidate. At least one.
    pub acpi: Vec<[Digest48; 3]>,
    /// The EV_EFI_VARIABLE_BOOT digests (BootOrder and the Boot####
    /// variables), in log order. At least one.
    pub boot_variables: Vec<Digest48>,
    /// The TD_ATTRIBUTES this host shape gives; it must pass
    /// [`check_td_attributes`].
    pub td_attributes: HexU64,
    /// The XFAM (the extended features the TD may use) this host shape
    /// gives.
    pub xfam: HexU64,
}

impl TdxHostReference {
    /// Structural validation of one entry: the label, no all-zero digest,
    /// at least one ACPI triple and one boot variable, and TD attributes
    /// that pass [`check_td_attributes`].
    pub fn validate(&self) -> Result<()> {
        self.check().map_err(invalid_hosts)
    }

    fn check(&self) -> std::result::Result<(), String> {
        let l = self.label.as_bytes();
        let label_ok = (1..=MAX_HOST_LABEL_LEN).contains(&l.len())
            && l[0].is_ascii_alphanumeric()
            && l.iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        if !label_ok {
            return Err(format!(
                "host label {:?} is not 1 to {MAX_HOST_LABEL_LEN} ASCII letters, digits, '.', '_' \
                 and '-' starting with a letter or digit",
                self.label
            ));
        }
        let host = &self.label;
        non_zero(&format!("host {host}: td_hob"), &self.td_hob)?;
        if self.acpi.is_empty() {
            return Err(format!("host {host}: no ACPI triple"));
        }
        for (k, triple) in self.acpi.iter().enumerate() {
            for (j, d) in triple.iter().enumerate() {
                non_zero(&format!("host {host}: acpi[{k}][{j}]"), d)?;
            }
        }
        if self.boot_variables.is_empty() {
            return Err(format!("host {host}: no boot variable"));
        }
        for (i, d) in self.boot_variables.iter().enumerate() {
            non_zero(&format!("host {host}: boot_variables[{i}]"), d)?;
        }
        check_td_attributes(self.td_attributes.0)
            .map_err(|reason| format!("host {host}: td_attributes: {reason}"))
    }
}

/// Checks a set of host entries: at least one entry, each valid
/// ([`TdxHostReference::validate`]), unique labels, and at most
/// [`MAX_RTMR0_CANDIDATES`] ACPI triples in all. The manifest's
/// [`Rtmr0Reference::hosts`] are such a set.
pub fn validate_tdx_hosts<'a>(hosts: impl IntoIterator<Item = &'a TdxHostReference>) -> Result<()> {
    check_hosts(hosts).map_err(invalid_hosts)
}

fn check_hosts<'a>(
    hosts: impl IntoIterator<Item = &'a TdxHostReference>,
) -> std::result::Result<(), String> {
    let mut labels = BTreeSet::new();
    let mut candidates = 0usize;
    for h in hosts {
        h.check()?;
        if !labels.insert(h.label.as_str()) {
            return Err(format!("host {} is listed twice", h.label));
        }
        candidates = candidates.saturating_add(h.acpi.len());
        if candidates > MAX_RTMR0_CANDIDATES {
            return Err(format!(
                "more than {MAX_RTMR0_CANDIDATES} RTMR0 candidates (ACPI triples over all hosts)"
            ));
        }
    }
    if labels.is_empty() {
        return Err("no host: at least one is required".into());
    }
    Ok(())
}

fn invalid_hosts(reason: String) -> ProtocolError {
    ProtocolError::Invalid {
        what: "TDX host reference",
        reason,
    }
}

/// Refuses an all-zero reference value: an all-zero digest is a
/// placeholder, and an all-zero RTMR is one that nothing was extended into.
fn non_zero(what: &str, d: &Digest48) -> std::result::Result<(), String> {
    if *d == Digest48::ZERO {
        return Err(format!("{what} is all zero"));
    }
    Ok(())
}

/// Reference values for one release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseManifest {
    /// Format version, [`MANIFEST_VERSION`].
    pub version: u32,
    /// Platform the release targets.
    pub platform: Platform,
    /// Release ID: the dm-verity root hash, as recorded in GENESIS.
    pub release_id: String,
    /// Cloud image name (exact, never a family).
    pub image_name: String,
    /// Upstream OpenShell commit (40 lowercase hex characters).
    pub openshell_commit: String,
    /// Golden PCR values, SHA-256 bank. Must cover [`GOLDEN_PCRS`] and
    /// name no other PCR (only the quoted PCRs other than the ledger's can
    /// be compared); the verifier compares every entry.
    pub golden_pcrs: BTreeMap<u8, Digest32>,
    /// PCR values recorded for information only (not appraised).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub recorded_pcrs: BTreeMap<u8, Digest32>,
    /// Build artifacts by name (for example `openshell-gateway`,
    /// `openshell-supervisor-image`, `gateway-toml`, `uki`), SHA-256.
    pub artifacts: BTreeMap<String, Digest32>,
    /// Minimum SNP TCB: required on gcp-snp and mock, absent on gcp-tdx.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcb_floor: Option<TcbVersion>,
    /// Intel TDX reference values: required on gcp-tdx, absent elsewhere.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tdx: Option<TdxReference>,
}

impl ReleaseManifest {
    /// Structural validation.
    pub fn validate(&self) -> Result<()> {
        let invalid = |reason: String| ProtocolError::Invalid {
            what: "release manifest",
            reason,
        };
        if self.version != MANIFEST_VERSION {
            return Err(invalid(format!("unsupported version {}", self.version)));
        }
        if self.release_id.is_empty() || self.image_name.is_empty() {
            return Err(invalid("release_id and image_name are required".into()));
        }
        let commit_ok = self.openshell_commit.len() == 40
            && self
                .openshell_commit
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !commit_ok {
            return Err(invalid(
                "openshell_commit must be 40 lowercase hex characters".into(),
            ));
        }
        for pcr in GOLDEN_PCRS {
            if !self.golden_pcrs.contains_key(&pcr) {
                return Err(invalid(format!("golden PCR {pcr} missing")));
            }
        }
        if let Some(p) = self
            .golden_pcrs
            .keys()
            .find(|p| !QUOTED_PCRS.contains(p) || **p == LEDGER_PCR)
        {
            return Err(invalid(format!(
                "golden PCR {p} cannot be appraised: golden PCRs must be quoted ({QUOTED_PCRS:?}) \
                 and must not be the ledger PCR {LEDGER_PCR}"
            )));
        }
        // The hardware reference must be exactly the platform's: a floor of
        // another platform's shape is never taken as this platform's check.
        match self.platform {
            Platform::GcpSnp | Platform::Mock => {
                if self.tcb_floor.is_none() {
                    return Err(invalid(format!(
                        "tcb_floor is required on platform {}",
                        self.platform
                    )));
                }
                if self.tdx.is_some() {
                    return Err(invalid(format!(
                        "tdx reference values are not allowed on platform {}",
                        self.platform
                    )));
                }
            }
            Platform::GcpTdx => {
                if self.tcb_floor.is_some() {
                    return Err(invalid(format!(
                        "tcb_floor (an SNP TCB) is not allowed on platform {}",
                        self.platform
                    )));
                }
                let Some(tdx) = &self.tdx else {
                    return Err(invalid(format!(
                        "tdx reference values are required on platform {}",
                        self.platform
                    )));
                };
                tdx.check().map_err(invalid)?;
            }
        }
        Ok(())
    }

    /// SHA-256 of the canonical manifest, for display and pinning.
    pub fn digest(&self) -> Result<Digest32> {
        Ok(sha256(&to_canonical_vec(self)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> ReleaseManifest {
        ReleaseManifest {
            version: 1,
            platform: Platform::GcpSnp,
            release_id: "ab".repeat(32),
            image_name: "vos-appliance-20261006".into(),
            openshell_commit: "8719fc9f37a93dd96435cf6753ae53c8ee8809e6".into(),
            golden_pcrs: GOLDEN_PCRS
                .iter()
                .map(|&p| (p, Digest32([p; 32])))
                .collect(),
            recorded_pcrs: BTreeMap::new(),
            artifacts: [("openshell-gateway".to_string(), Digest32([9; 32]))].into(),
            tcb_floor: Some(TcbVersion {
                bootloader: 3,
                tee: 0,
                snp: 8,
                microcode: 115,
            }),
            tdx: None,
        }
    }

    fn sample_tdx() -> ReleaseManifest {
        ReleaseManifest {
            platform: Platform::GcpTdx,
            tcb_floor: None,
            tdx: Some(TdxReference {
                mrtd: Digest48([0x5c; 48]),
                min_tcb_evaluation_data_number: 20,
                firmware_sha384: None,
                rtmr1: None,
                rtmr2: None,
                rtmr0: None,
            }),
            ..sample()
        }
    }

    /// A host entry with the TD attributes and XFAM of a c3-standard-4
    /// (the committed gcp-tdx reports' quotes).
    fn sample_host(label: &str) -> TdxHostReference {
        TdxHostReference {
            label: label.into(),
            td_hob: Digest48([0x40; 48]),
            acpi: vec![[
                Digest48([0xa1; 48]),
                Digest48([0xa2; 48]),
                Digest48([0xa3; 48]),
            ]],
            boot_variables: vec![
                Digest48([0xb1; 48]),
                Digest48([0xb2; 48]),
                Digest48([0xb3; 48]),
            ],
            td_attributes: HexU64(0x1000_0000),
            xfam: HexU64(0x6_02e7),
        }
    }

    /// A gcp-tdx manifest with RTMR references.
    fn sample_rtmr() -> ReleaseManifest {
        let mut m = sample_tdx();
        let tdx = m.tdx.as_mut().unwrap();
        tdx.firmware_sha384 = Some(Digest48([0xf1; 48]));
        tdx.rtmr1 = Some(Digest48([0x11; 48]));
        tdx.rtmr2 = Some(Digest48([0x22; 48]));
        tdx.rtmr0 = Some(Rtmr0Reference {
            cfv: Digest48([0xcf; 48]),
            secure_boot: [0x51, 0x52, 0x53, 0x54, 0x55].map(|b| Digest48([b; 48])),
            db_authority: Digest48([0xdb; 48]),
            hosts: vec![sample_host("c3-standard-4")],
        });
        m
    }

    fn rtmr0(m: &mut ReleaseManifest) -> &mut Rtmr0Reference {
        m.tdx.as_mut().unwrap().rtmr0.as_mut().unwrap()
    }

    #[test]
    fn json_shape_and_roundtrip() {
        let m = sample();
        m.validate().unwrap();
        let v = serde_json::to_value(&m).unwrap();
        // Integer map keys become strings.
        assert!(v["golden_pcrs"]["11"].is_string());
        let back: ReleaseManifest = serde_json::from_value(v).unwrap();
        assert_eq!(back, m);
        let canon = String::from_utf8(to_canonical_vec(&m).unwrap()).unwrap();
        assert!(canon.contains(r#""golden_pcrs":{"0":"#));
        assert!(!canon.contains("recorded_pcrs"));
        assert!(!canon.contains("\"tdx\""));
        assert!(canon.contains(r#""tcb_floor":{"bootloader":3,"microcode":115,"snp":8,"tee":0}"#));
        assert_eq!(m.digest().unwrap(), sha256(canon.as_bytes()));
    }

    /// The SNP manifest encoding is unchanged by the optional fields: the
    /// canonical bytes and digest of a fixed manifest are pinned.
    #[test]
    fn snp_manifest_bytes_are_stable() {
        let canon = String::from_utf8(to_canonical_vec(&sample()).unwrap()).unwrap();
        let expected = format!(
            r#"{{"artifacts":{{"openshell-gateway":"{}"}},"golden_pcrs":{{{}}},"image_name":"vos-appliance-20261006","openshell_commit":"8719fc9f37a93dd96435cf6753ae53c8ee8809e6","platform":"gcp-snp","release_id":"{}","tcb_floor":{{"bootloader":3,"microcode":115,"snp":8,"tee":0}},"version":1}}"#,
            "09".repeat(32),
            {
                // Canonical JSON sorts the keys as strings: "0", "11", .., "7".
                let mut pcrs: Vec<String> = GOLDEN_PCRS
                    .iter()
                    .map(|p| format!(r#""{p}":"{}""#, format!("{p:02x}").repeat(32)))
                    .collect();
                pcrs.sort();
                pcrs.join(",")
            },
            "ab".repeat(32),
        );
        assert_eq!(canon, expected);
    }

    #[test]
    fn tdx_manifest_shape_and_roundtrip() {
        let m = sample_tdx();
        m.validate().unwrap();
        let canon = String::from_utf8(to_canonical_vec(&m).unwrap()).unwrap();
        assert!(!canon.contains("tcb_floor"));
        assert!(canon.contains(&format!(
            r#""tdx":{{"min_tcb_evaluation_data_number":20,"mrtd":"{}"}}"#,
            "5c".repeat(48)
        )));
        assert!(canon.contains(r#""platform":"gcp-tdx""#));
        let back: ReleaseManifest = serde_json::from_str(&canon).unwrap();
        assert_eq!(back, m);
        assert!(!m.tdx.as_ref().unwrap().has_rtmr_references());
        assert!(m.tdx.as_ref().unwrap().rtmr_references().is_none());
        // A zero MRTD is structurally valid (a TOFU placeholder).
        let mut zero = m;
        zero.tdx = Some(TdxReference {
            mrtd: Digest48::ZERO,
            min_tcb_evaluation_data_number: 0,
            firmware_sha384: None,
            rtmr1: None,
            rtmr2: None,
            rtmr0: None,
        });
        zero.validate().unwrap();
        // A short MRTD is refused.
        let mut v = serde_json::to_value(sample_tdx()).unwrap();
        v["tdx"]["mrtd"] = serde_json::json!("5c".repeat(32));
        assert!(serde_json::from_value::<ReleaseManifest>(v).is_err());
    }

    /// The manifest of release 420486dd, as the committed report
    /// `tests/fixtures/reports/gcp-tdx-20261009-private-final.md` records
    /// it, keeps its canonical bytes and its `manifest_sha256`.
    #[test]
    fn real_tdx_manifest_bytes_are_unchanged() {
        let canon = concat!(
            r#"{"artifacts":{"docker-static-tgz":"995d1ef289677f74fd58d8d2c35727b6a4ee389c69db8638a3e42d0487aa5b0f","#,
            r#""gateway-toml":"63b83e659bf1b395ac9f947dba85117d42dc2290a47214bd7a845497ff5ab5a0","#,
            r#""openshell-cli":"233215da2da942233cf0473022d4bb26bf9fa6e72af835aea9d1b2415e983840","#,
            r#""openshell-gateway":"2b140b61a344935ba07584fc63125f14fa9805594c3b83e46dafa1eaf1e48ea4","#,
            r#""openshell-provider-profiles":"b02a3c21bbd00457c63db92103fb2f2a66d8ad6e5167bba3ae8a9e56c6d62912","#,
            r#""openshell-sandbox-image":"f06e4a9a261496e7309f990cb9739f0ca50ff927c2e0f120962def456d988463","#,
            r#""openshell-sandbox-image-tar":"6d1186577e8dbf85b20a7952ea3136fee25fb6ef13283ab034f82655ad615f33","#,
            r#""openshell-supervisor-image":"e55379acc245414e631ff23bbb3d6ccca161536617ec5c67217f743622aced76","#,
            r#""openshell-supervisor-image-tar":"2df5864648954a6cd2cadf1022d5ea72fdf5f85c0bc841ea1245d88851d9214e","#,
            r#""secure-boot-db-cert":"c3c25ac558596b2f9f58bbfbf0a30c072aa524d573fa8a62e37f80e393e138df","#,
            r#""uki":"82b8023794dc0ca71b016a6372bec3520200d5b5112f0e98dccfb8f8cf4a5de8","#,
            r#""uki-unsigned":"cbfc37e9f6123ddeef2237e68f380b74020efab99e23a1e01a6b28ab1d6e75d0","#,
            r#""vopenshell-attestd":"34a7c17cfb9823390fc176b86f801ddef7f8a16441267c3a227280192c5c2112","#,
            r#""vopenshell-guest":"c8917397aecbea88858f41e22c2866e83171d264a9d410c16321d0d18cafdd66"},"#,
            r#""golden_pcrs":{"0":"0cca9ec161b09288802e5a112255d21340ed5b797f5fe29cecccfd8f67b9f802","#,
            r#""11":"fa26919a4db2f6e5f035bcbf746527a14fc362d132d17c9e3ff6e2f0b282abdc","#,
            r#""12":"0000000000000000000000000000000000000000000000000000000000000000","#,
            r#""13":"0000000000000000000000000000000000000000000000000000000000000000","#,
            r#""2":"f6e74fad40fd02a451cbf0cb6b11749e29a97415aec187dcb254ae442144ae6c","#,
            r#""4":"7a94ffe8a7729a566d3d3c577fcb4b6b1e671f31540375f80eae6382ab785e35","#,
            r#""7":"c68d1b2d092b38baaea4cfd5152499111dc73737aa541582bc51e09fb49ec36b"},"#,
            r#""image_name":"vos-tdx-prod-420486ddbe49","#,
            r#""openshell_commit":"8719fc9f37a93dd96435cf6753ae53c8ee8809e6","platform":"gcp-tdx","#,
            r#""release_id":"420486ddbe497eb568a5cace985ca1937eef534533b000b449d93d93eaf71135","#,
            r#""tdx":{"min_tcb_evaluation_data_number":20,"#,
            r#""mrtd":"c1ee9c16e3afc506cfe042c5b846a368528f3b37618eafb27469bc114cf914e9222c91618470e7f2b28ac360968270a5"},"#,
            r#""version":1}"#,
        );
        let m: ReleaseManifest = crate::canonical::from_canonical_slice(canon.as_bytes()).unwrap();
        m.validate().unwrap();
        assert!(!m.tdx.as_ref().unwrap().has_rtmr_references());
        assert_eq!(to_canonical_vec(&m).unwrap(), canon.as_bytes());
        assert_eq!(
            m.digest().unwrap().to_hex(),
            "934e1056d35bc9f5e5162e809ec0c51b3dce61eab73873af8cdfad872a591e53"
        );
    }

    #[test]
    fn tdx_rtmr_references_shape_and_roundtrip() {
        let m = sample_rtmr();
        m.validate().unwrap();
        let tdx = m.tdx.as_ref().unwrap();
        assert!(tdx.has_rtmr_references());
        let refs = tdx.rtmr_references().unwrap();
        assert_eq!(refs.rtmr1, Digest48([0x11; 48]));
        assert_eq!(refs.rtmr0.hosts[0].label, "c3-standard-4");
        let h = |b: u8| format!("{b:02x}").repeat(48);
        let canon = String::from_utf8(to_canonical_vec(&m).unwrap()).unwrap();
        let tdx_json = format!(
            concat!(
                r#""tdx":{{"firmware_sha384":"{f1}","min_tcb_evaluation_data_number":20,"mrtd":"{mrtd}","#,
                r#""rtmr0":{{"cfv":"{cf}","db_authority":"{db}","hosts":[{{"acpi":[["{a1}","{a2}","{a3}"]],"#,
                r#""boot_variables":["{b1}","{b2}","{b3}"],"label":"c3-standard-4","#,
                r#""td_attributes":"0000000010000000","td_hob":"{hob}","xfam":"00000000000602e7"}}],"#,
                r#""secure_boot":["{s1}","{s2}","{s3}","{s4}","{s5}"]}},"rtmr1":"{r1}","rtmr2":"{r2}"}}"#,
            ),
            f1 = h(0xf1),
            mrtd = h(0x5c),
            cf = h(0xcf),
            db = h(0xdb),
            a1 = h(0xa1),
            a2 = h(0xa2),
            a3 = h(0xa3),
            b1 = h(0xb1),
            b2 = h(0xb2),
            b3 = h(0xb3),
            hob = h(0x40),
            s1 = h(0x51),
            s2 = h(0x52),
            s3 = h(0x53),
            s4 = h(0x54),
            s5 = h(0x55),
            r1 = h(0x11),
            r2 = h(0x22),
        );
        assert!(canon.contains(&tdx_json), "{canon}");
        let back: ReleaseManifest =
            crate::canonical::from_canonical_slice(canon.as_bytes()).unwrap();
        assert_eq!(back, m);
        let back: ReleaseManifest = serde_json::from_str(&canon).unwrap();
        assert_eq!(back, m);
        assert_eq!(m.digest().unwrap(), sha256(canon.as_bytes()));
        // An explicit null is a second encoding of an absent reference.
        let mut v = serde_json::to_value(sample_tdx()).unwrap();
        v["tdx"]["rtmr1"] = serde_json::Value::Null;
        let bytes = crate::canonical::canonical_bytes(&v).unwrap();
        assert!(matches!(
            crate::canonical::from_canonical_slice::<ReleaseManifest>(&bytes),
            Err(ProtocolError::NotTypedCanonical(_))
        ));
    }

    /// Unknown fields, at every level of the TDX reference, and values of
    /// the wrong shape do not parse. Each case gives the reason from text
    /// (`from_str`, as manifests are read) and from a `serde_json::Value`;
    /// they differ only where an array is too long.
    #[test]
    fn tdx_reference_parse_refusals() {
        use serde_json::{Value, json};
        let good = serde_json::to_value(sample_rtmr()).unwrap();
        serde_json::from_value::<ReleaseManifest>(good.clone()).unwrap();
        let d = json!("ab".repeat(48));
        let cases = [
            ("/tdx/rtmr3", d.clone(), "unknown field `rtmr3`", None),
            ("/tdx/rtmr0/rtmr3", d.clone(), "unknown field `rtmr3`", None),
            (
                "/tdx/rtmr0/hosts/0/mrowner",
                d.clone(),
                "unknown field `mrowner`",
                None,
            ),
            (
                "/tdx/rtmr0",
                json!("00"),
                "expected struct Rtmr0Reference",
                None,
            ),
            (
                "/tdx/rtmr0/secure_boot",
                json!(vec![d.clone(); 4]),
                "invalid length 4, expected an array of length 5",
                None,
            ),
            (
                "/tdx/rtmr0/secure_boot",
                json!(vec![d.clone(); 6]),
                "trailing characters",
                Some("invalid length 6, expected fewer elements in array"),
            ),
            (
                "/tdx/rtmr0/hosts/0/acpi/0",
                json!(vec![d.clone(); 2]),
                "invalid length 2, expected an array of length 3",
                None,
            ),
            (
                "/tdx/rtmr0/hosts/0/acpi/0",
                json!(vec![d.clone(); 4]),
                "trailing characters",
                Some("invalid length 4, expected fewer elements in array"),
            ),
            (
                "/tdx/rtmr0/hosts/0/td_attributes",
                json!(268_435_456),
                "expected 16 lowercase hex characters",
                None,
            ),
            (
                "/tdx/rtmr0/hosts/0/xfam",
                json!("602e7"),
                "invalid hex for 64-bit hex value: expected 16 hex chars, got 5",
                None,
            ),
            (
                "/tdx/rtmr0/hosts/0/xfam",
                json!("00000000000602E7"),
                "invalid hex for 64-bit hex value: only lowercase hex digits are allowed",
                None,
            ),
            (
                "/tdx/rtmr1",
                json!("11".repeat(32)),
                "invalid hex for 48-byte digest: expected 96 hex chars, got 64",
                None,
            ),
        ];
        for (path, value, want_text, want_value) in cases {
            let mut v = good.clone();
            let (parent, key) = path.rsplit_once('/').unwrap();
            match v.pointer_mut(parent).unwrap() {
                Value::Object(o) => {
                    o.insert(key.to_string(), value);
                }
                Value::Array(a) => a[key.parse::<usize>().unwrap()] = value,
                other => panic!("{path}: {other}"),
            }
            let e = serde_json::from_str::<ReleaseManifest>(&v.to_string())
                .unwrap_err()
                .to_string();
            assert!(e.contains(want_text), "{path}: want {want_text:?}: {e}");
            let want_value = want_value.unwrap_or(want_text);
            let e = serde_json::from_value::<ReleaseManifest>(v)
                .unwrap_err()
                .to_string();
            assert!(e.contains(want_value), "{path}: want {want_value:?}: {e}");
        }
    }

    /// Every refusal of [`ReleaseManifest::validate`] for RTMR references,
    /// with its reason.
    #[test]
    fn tdx_rtmr_reference_refusals() {
        let refused = |m: &ReleaseManifest, want: &str| {
            let e = m.validate().unwrap_err().to_string();
            assert!(e.contains(want), "want {want:?}: {e}");
        };
        // All or none.
        for missing in ["firmware_sha384", "rtmr1", "rtmr2", "rtmr0"] {
            let mut m = sample_rtmr();
            let tdx = m.tdx.as_mut().unwrap();
            match missing {
                "firmware_sha384" => tdx.firmware_sha384 = None,
                "rtmr1" => tdx.rtmr1 = None,
                "rtmr2" => tdx.rtmr2 = None,
                _ => tdx.rtmr0 = None,
            }
            assert!(tdx.has_rtmr_references());
            assert!(tdx.rtmr_references().is_none());
            refused(
                &m,
                &format!(
                    "all or none: firmware_sha384, rtmr1, rtmr2 and rtmr0 go together; missing: {missing}"
                ),
            );
        }
        let mut m = sample_tdx();
        m.tdx.as_mut().unwrap().rtmr2 = Some(Digest48([0x22; 48]));
        refused(&m, "missing: firmware_sha384, rtmr1, rtmr0");
        // No all-zero value; the MRTD placeholder is refused too.
        for field in [
            "tdx.mrtd",
            "tdx.firmware_sha384",
            "tdx.rtmr1",
            "tdx.rtmr2",
            "tdx.rtmr0.cfv",
            "tdx.rtmr0.secure_boot[0]",
            "tdx.rtmr0.secure_boot[4]",
            "tdx.rtmr0.db_authority",
            "host c3-standard-4: td_hob",
            "host c3-standard-4: acpi[0][2]",
            "host c3-standard-4: boot_variables[2]",
        ] {
            let mut m = sample_rtmr();
            let z = Digest48::ZERO;
            match field {
                "tdx.mrtd" => m.tdx.as_mut().unwrap().mrtd = z,
                "tdx.firmware_sha384" => m.tdx.as_mut().unwrap().firmware_sha384 = Some(z),
                "tdx.rtmr1" => m.tdx.as_mut().unwrap().rtmr1 = Some(z),
                "tdx.rtmr2" => m.tdx.as_mut().unwrap().rtmr2 = Some(z),
                "tdx.rtmr0.cfv" => rtmr0(&mut m).cfv = z,
                "tdx.rtmr0.secure_boot[0]" => rtmr0(&mut m).secure_boot[0] = z,
                "tdx.rtmr0.secure_boot[4]" => rtmr0(&mut m).secure_boot[4] = z,
                "tdx.rtmr0.db_authority" => rtmr0(&mut m).db_authority = z,
                "host c3-standard-4: td_hob" => rtmr0(&mut m).hosts[0].td_hob = z,
                "host c3-standard-4: acpi[0][2]" => rtmr0(&mut m).hosts[0].acpi[0][2] = z,
                "host c3-standard-4: boot_variables[2]" => {
                    rtmr0(&mut m).hosts[0].boot_variables[2] = z
                }
                other => unreachable!("{other}"),
            }
            refused(&m, &format!("{field} is all zero"));
        }
        let mut m = sample_rtmr();
        rtmr0(&mut m).hosts[0]
            .acpi
            .push([Digest48([1; 48]), Digest48::ZERO, Digest48([3; 48])]);
        refused(&m, "host c3-standard-4: acpi[1][1] is all zero");
        // Hosts: at least one, each with an ACPI triple and a boot variable.
        let mut m = sample_rtmr();
        rtmr0(&mut m).hosts.clear();
        refused(&m, "tdx.rtmr0.hosts: no host: at least one is required");
        let mut m = sample_rtmr();
        rtmr0(&mut m).hosts[0].acpi.clear();
        refused(&m, "host c3-standard-4: no ACPI triple");
        let mut m = sample_rtmr();
        rtmr0(&mut m).hosts[0].boot_variables.clear();
        refused(&m, "host c3-standard-4: no boot variable");
        // Unique labels.
        let mut m = sample_rtmr();
        rtmr0(&mut m).hosts.push(sample_host("c3-standard-8"));
        m.validate().unwrap();
        rtmr0(&mut m).hosts.push(sample_host("c3-standard-4"));
        refused(&m, "host c3-standard-4 is listed twice");
        // Labels.
        let long = "a".repeat(MAX_HOST_LABEL_LEN);
        for ok in ["c3-standard-4", "C3_v2.acpi-b", "8", long.as_str()] {
            let mut m = sample_rtmr();
            rtmr0(&mut m).hosts[0].label = ok.into();
            m.validate().unwrap();
        }
        let too_long = format!("{long}a");
        for bad in [
            "",
            "-c3",
            ".c3",
            "c3 standard",
            "c3/standard",
            "c3\nx",
            "c3-é",
            too_long.as_str(),
        ] {
            let mut m = sample_rtmr();
            rtmr0(&mut m).hosts[0].label = bad.into();
            refused(&m, &format!("host label {bad:?} is not 1 to 64"));
        }
        // TD attributes: the quote policy.
        for (attributes, want) in [
            (0x1000_0001, "the TD is debuggable"),
            (0x3000_0000, "reserved bits 0x0000000020000000 set"),
            (0x4000_0000, "SEPT_VE_DISABLE (bit 28) is not set"),
            (0, "SEPT_VE_DISABLE (bit 28) is not set"),
        ] {
            let mut m = sample_rtmr();
            rtmr0(&mut m).hosts[0].td_attributes = HexU64(attributes);
            refused(
                &m,
                &format!(
                    "host c3-standard-4: td_attributes: TD_ATTRIBUTES 0x{attributes:016x}: {want}"
                ),
            );
        }
        let mut m = sample_rtmr();
        rtmr0(&mut m).hosts[0].td_attributes =
            HexU64(0x1000_0000 | (1 << 30) | (1 << 31) | (1 << 63));
        m.validate().unwrap();
        // At most 64 candidates, over all hosts.
        let mut m = sample_rtmr();
        let triple = |k: u8| {
            [
                Digest48([k; 48]),
                Digest48([0xa2; 48]),
                Digest48([0xa3; 48]),
            ]
        };
        rtmr0(&mut m).hosts[0].acpi = (1..=32).map(triple).collect();
        let mut second = sample_host("c3-standard-8");
        second.acpi = (1..=32).map(triple).collect();
        rtmr0(&mut m).hosts.push(second);
        m.validate().unwrap();
        rtmr0(&mut m).hosts[1].acpi.push(triple(33));
        refused(
            &m,
            "more than 64 RTMR0 candidates (ACPI triples over all hosts)",
        );
        // Refused off gcp-tdx, like any TDX reference.
        for platform in [Platform::GcpSnp, Platform::Mock] {
            let m = ReleaseManifest {
                platform,
                tcb_floor: sample().tcb_floor,
                ..sample_rtmr()
            };
            refused(&m, "tdx reference values are not allowed on platform");
        }
    }

    /// The host checks on their own, as for host entries outside a
    /// manifest.
    #[test]
    fn host_set_validation() {
        let a = sample_host("c3-standard-4");
        let b = sample_host("c3-standard-8");
        a.validate().unwrap();
        validate_tdx_hosts([&a, &b]).unwrap();
        let e = validate_tdx_hosts([&a, &b, &a]).unwrap_err().to_string();
        assert_eq!(
            e,
            "invalid TDX host reference: host c3-standard-4 is listed twice"
        );
        let e = validate_tdx_hosts(std::iter::empty())
            .unwrap_err()
            .to_string();
        assert_eq!(
            e,
            "invalid TDX host reference: no host: at least one is required"
        );
        let mut bad = sample_host("c3-standard-16");
        bad.xfam = HexU64(0);
        bad.validate().unwrap();
        bad.td_attributes = HexU64(1);
        let e = bad.validate().unwrap_err().to_string();
        assert!(
            e.starts_with("invalid TDX host reference: host c3-standard-16: td_attributes"),
            "{e}"
        );
        assert!(validate_tdx_hosts([&a, &bad]).is_err());
        // The JSON of one host entry stands on its own, with no other
        // member: a recorded entry's run IDs must be dropped first.
        let json = serde_json::to_string(&a).unwrap();
        assert_eq!(serde_json::from_str::<TdxHostReference>(&json).unwrap(), a);
        let mut v = serde_json::to_value(&a).unwrap();
        v["observed"] = serde_json::json!(["run-1"]);
        let e = serde_json::from_value::<TdxHostReference>(v)
            .unwrap_err()
            .to_string();
        assert!(e.contains("unknown field `observed`"), "{e}");
        // Parsing checks the shape only; the set rules are separate.
        let mut v = serde_json::to_value(&a).unwrap();
        v["acpi"] = serde_json::json!([]);
        let empty: TdxHostReference = serde_json::from_value(v).unwrap();
        let e = validate_tdx_hosts([&empty]).unwrap_err().to_string();
        assert_eq!(
            e,
            "invalid TDX host reference: host c3-standard-4: no ACPI triple"
        );
    }

    #[test]
    fn hardware_reference_matches_the_platform() {
        let tdx_ref = sample_tdx().tdx;
        let floor = sample().tcb_floor;
        for platform in [Platform::GcpSnp, Platform::Mock] {
            let base = ReleaseManifest {
                platform,
                ..sample()
            };
            base.validate().unwrap();
            // The SNP floor is required.
            let m = ReleaseManifest {
                tcb_floor: None,
                ..base.clone()
            };
            assert!(m.validate().is_err(), "{platform}: no floor");
            // TDX reference values are refused, with or without a floor.
            let m = ReleaseManifest {
                tdx: tdx_ref.clone(),
                ..base.clone()
            };
            assert!(m.validate().is_err(), "{platform}: floor and tdx");
            let m = ReleaseManifest {
                tcb_floor: None,
                tdx: tdx_ref.clone(),
                ..base.clone()
            };
            assert!(m.validate().is_err(), "{platform}: tdx only");
        }
        // gcp-tdx requires the TDX reference and refuses an SNP floor.
        let m = ReleaseManifest {
            tdx: None,
            ..sample_tdx()
        };
        assert!(m.validate().is_err());
        let m = ReleaseManifest {
            tcb_floor: floor,
            ..sample_tdx()
        };
        assert!(m.validate().is_err());
        let m = ReleaseManifest {
            tcb_floor: floor,
            tdx: None,
            ..sample_tdx()
        };
        assert!(m.validate().is_err());
        // An SNP manifest without its floor no longer parses into a valid
        // manifest; one relabelled gcp-tdx is refused too.
        let mut v = serde_json::to_value(sample()).unwrap();
        v.as_object_mut().unwrap().remove("tcb_floor");
        let m: ReleaseManifest = serde_json::from_value(v.clone()).unwrap();
        assert!(m.validate().is_err());
        v["platform"] = serde_json::json!("gcp-tdx");
        let m: ReleaseManifest = serde_json::from_value(v).unwrap();
        assert!(m.validate().is_err());
    }

    #[test]
    fn validation() {
        let mut m = sample();
        m.golden_pcrs.remove(&7);
        assert!(m.validate().is_err());
        let mut m = sample();
        m.golden_pcrs.insert(8, Digest32::ZERO);
        assert!(m.validate().is_err());
        // PCRs outside the quote's selection cannot be compared.
        for p in [1u8, 3, 9, 14, 23, 24] {
            let mut m = sample();
            m.golden_pcrs.insert(p, Digest32::ZERO);
            assert!(m.validate().is_err(), "PCR {p}");
        }
        let mut m = sample();
        m.openshell_commit = "8719fc9f3".into();
        assert!(m.validate().is_err());
        let mut m = sample();
        m.version = 2;
        assert!(m.validate().is_err());
    }

    #[test]
    fn tcb_compare() {
        let floor = TcbVersion {
            bootloader: 3,
            tee: 0,
            snp: 8,
            microcode: 115,
        };
        let mut t = floor;
        assert!(t.meets(&floor));
        t.microcode = 114;
        assert!(!t.meets(&floor));
        t.microcode = 200;
        t.snp = 7;
        assert!(!t.meets(&floor));
        let raised = floor.max(&TcbVersion {
            bootloader: 0,
            tee: 1,
            snp: 0,
            microcode: 0,
        });
        assert_eq!(raised.tee, 1);
        assert_eq!(raised.microcode, 115);
    }
}
