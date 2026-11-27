// SPDX-License-Identifier: Apache-2.0

//! Google vTPM access through tss-esapi (the device code needs feature
//! `tpm`; the PCR digest helper is always built and tested).
//!
//! Ported from AgentLockbox `quote_tss.rs` with its defects fixed:
//! - the certified AK is mandatory: it is recreated from the GCE template
//!   at NV `0x01c10001` in the Endorsement hierarchy, its public key must
//!   equal the key in the certificate at NV `0x01c10000`, and both the
//!   template and the created key must pass the verifier's AK rules
//!   ([`check_ak_tpmt_public`]: RSA, nameAlg SHA-256, fixedTPM,
//!   fixedParent, sensitiveDataOrigin, restricted, sign, not decrypt, no
//!   symmetric algorithm, RSASSA with SHA-256, at least 2048 bits matching
//!   the modulus). Any failure is fatal at start-up, so attestd never
//!   records GENESIS with a key every verifier would reject; there is **no
//!   fallback** to an ephemeral or unendorsed key;
//! - the AK public area is the bare marshalled TPMT_PUBLIC (rd binds its
//!   SHA-256; no TPM2B size prefix);
//! - PCR values are read before and after the quote and must be equal, and
//!   the quote's own PCR digest must equal `SHA-256` of those values, so
//!   the reported values are exactly the quoted ones (retried a few times
//!   if a PCR changes in between);
//! - the quote's extraData must equal qd.

use std::collections::BTreeMap;

use vopenshell_protocol::Digest32;

/// The `pcrDigest` a TPM computes for a single-bank SHA-256 selection:
/// `SHA-256` of the selected PCR values concatenated in ascending index
/// order (the order of a `BTreeMap`).
pub fn pcr_composite_digest(values: &BTreeMap<u8, Digest32>) -> Digest32 {
    let parts: Vec<&[u8]> = values.values().map(|d| d.0.as_slice()).collect();
    vopenshell_protocol::encoding::sha256_parts(&parts)
}

/// `TPM_ALG_RSA`.
const TPM_ALG_RSA: u16 = 0x0001;
/// `TPM_ALG_SHA256`.
const TPM_ALG_SHA256: u16 = 0x000b;
/// `TPM_ALG_NULL`.
const TPM_ALG_NULL: u16 = 0x0010;
/// `TPM_ALG_RSASSA`.
const TPM_ALG_RSASSA: u16 = 0x0014;
/// fixedTPM | fixedParent | sensitiveDataOrigin | restricted | sign.
const REQUIRED_AK_ATTRS: u32 = (1 << 1) | (1 << 4) | (1 << 5) | (1 << 16) | (1 << 18);
/// `decrypt`.
const ATTR_DECRYPT: u32 = 1 << 17;
/// Smallest accepted RSA AK.
const MIN_RSA_BITS: usize = 2048;

/// Checks a marshalled RSA TPMT_PUBLIC against the rules the verifier
/// applies to the AK (`vopenshell_verifier::evidence::tpm::parse_ak_public`).
/// With `with_key`, the modulus must be present, have `keyBits` bits and
/// its top bit set, and `(modulus, exponent)` is returned (65537 for an
/// exponent of 0); a template's `unique` field is not checked.
pub fn check_ak_tpmt_public(tpmt: &[u8], with_key: bool) -> anyhow::Result<Option<(Vec<u8>, u32)>> {
    struct R<'a>(&'a [u8]);
    impl<'a> R<'a> {
        fn take(&mut self, n: usize) -> anyhow::Result<&'a [u8]> {
            anyhow::ensure!(self.0.len() >= n, "AK TPMT_PUBLIC is truncated");
            let (a, b) = self.0.split_at(n);
            self.0 = b;
            Ok(a)
        }
        fn u16(&mut self) -> anyhow::Result<u16> {
            let b = self.take(2)?;
            Ok(u16::from_be_bytes([b[0], b[1]]))
        }
        fn u32(&mut self) -> anyhow::Result<u32> {
            let b = self.take(4)?;
            Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
        }
        fn sized(&mut self) -> anyhow::Result<&'a [u8]> {
            let n = self.u16()? as usize;
            self.take(n)
        }
    }
    let mut r = R(tpmt);
    anyhow::ensure!(r.u16()? == TPM_ALG_RSA, "the GCE AK is not an RSA key");
    anyhow::ensure!(
        r.u16()? == TPM_ALG_SHA256,
        "the GCE AK nameAlg is not SHA-256"
    );
    let attrs = r.u32()?;
    anyhow::ensure!(
        attrs & REQUIRED_AK_ATTRS == REQUIRED_AK_ATTRS && attrs & ATTR_DECRYPT == 0,
        "the GCE AK attributes 0x{attrs:08x} are not those of a restricted fixedTPM \
         fixedParent sensitiveDataOrigin signing key"
    );
    let _auth_policy = r.sized()?;
    anyhow::ensure!(
        r.u16()? == TPM_ALG_NULL,
        "the GCE AK has a symmetric algorithm"
    );
    let (scheme, hash) = (r.u16()?, r.u16()?);
    anyhow::ensure!(
        scheme == TPM_ALG_RSASSA && hash == TPM_ALG_SHA256,
        "the GCE AK scheme is not RSASSA with SHA-256"
    );
    let bits = r.u16()? as usize;
    anyhow::ensure!(
        bits >= MIN_RSA_BITS,
        "the GCE AK has {bits} bits (minimum {MIN_RSA_BITS})"
    );
    let exponent = match r.u32()? {
        0 => 65537,
        e => e,
    };
    anyhow::ensure!(
        exponent >= 3 && exponent % 2 == 1,
        "the GCE AK exponent is invalid"
    );
    let modulus = r.sized()?;
    anyhow::ensure!(r.0.is_empty(), "AK TPMT_PUBLIC has trailing bytes");
    if !with_key {
        return Ok(None);
    }
    anyhow::ensure!(
        modulus.len() * 8 == bits && modulus.first().is_some_and(|b| b & 0x80 != 0),
        "the GCE AK modulus of {} bytes does not match keyBits {bits}",
        modulus.len()
    );
    Ok(Some((modulus.to_vec(), exponent)))
}

#[cfg(feature = "tpm")]
pub use imp::Vtpm;

#[cfg(feature = "tpm")]
mod imp {
    use std::collections::BTreeMap;
    use std::str::FromStr as _;

    use tss_esapi::abstraction::{nv, pcr};
    use tss_esapi::handles::{KeyHandle, NvIndexTpmHandle, PcrHandle};
    use tss_esapi::interface_types::algorithm::HashingAlgorithm;
    use tss_esapi::interface_types::resource_handles::{Hierarchy, NvAuth};
    use tss_esapi::interface_types::session_handles::AuthSession;
    use tss_esapi::interface_types::structure_tags::AttestationType;
    use tss_esapi::structures::{
        AttestInfo, Data, Digest, DigestValues, PcrSelectionList, PcrSelectionListBuilder, PcrSlot,
        Public, SignatureScheme,
    };
    use tss_esapi::traits::{Marshall as _, UnMarshall as _};
    use tss_esapi::{Context, TctiNameConf};
    use vopenshell_protocol::evidence::{GCE_AK_CERT_NV_INDEX_RSA, GCE_AK_TEMPLATE_NV_INDEX_RSA};
    use vopenshell_protocol::{
        Base64Bytes, Digest32, HashAlg, LEDGER_PCR, QUOTED_PCRS, TpmEvidence,
    };

    use super::{check_ak_tpmt_public, pcr_composite_digest};
    use crate::platform::gce::akcert;

    /// Quote attempts when PCRs change between reading and quoting.
    const QUOTE_ATTEMPTS: usize = 3;

    /// A handle to the vTPM with the certified AK loaded.
    pub struct Vtpm {
        ctx: Context,
        ak: KeyHandle,
        ak_public: Vec<u8>,
        ak_cert_der: Vec<u8>,
        quote_selection: PcrSelectionList,
    }

    impl std::fmt::Debug for Vtpm {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("Vtpm")
                .field("ak_public_len", &self.ak_public.len())
                .field("ak_cert_len", &self.ak_cert_der.len())
                .finish_non_exhaustive()
        }
    }

    fn tpm_err(what: &str) -> impl Fn(tss_esapi::Error) -> anyhow::Error + '_ {
        move |e| anyhow::anyhow!("{what}: {e}")
    }

    fn slot(index: u8) -> anyhow::Result<PcrSlot> {
        Ok(match index {
            0 => PcrSlot::Slot0,
            1 => PcrSlot::Slot1,
            2 => PcrSlot::Slot2,
            3 => PcrSlot::Slot3,
            4 => PcrSlot::Slot4,
            5 => PcrSlot::Slot5,
            6 => PcrSlot::Slot6,
            7 => PcrSlot::Slot7,
            8 => PcrSlot::Slot8,
            9 => PcrSlot::Slot9,
            10 => PcrSlot::Slot10,
            11 => PcrSlot::Slot11,
            12 => PcrSlot::Slot12,
            13 => PcrSlot::Slot13,
            14 => PcrSlot::Slot14,
            15 => PcrSlot::Slot15,
            16 => PcrSlot::Slot16,
            17 => PcrSlot::Slot17,
            18 => PcrSlot::Slot18,
            19 => PcrSlot::Slot19,
            20 => PcrSlot::Slot20,
            21 => PcrSlot::Slot21,
            22 => PcrSlot::Slot22,
            23 => PcrSlot::Slot23,
            other => anyhow::bail!("unsupported PCR index {other}"),
        })
    }

    fn sha256_selection(indices: &[u8]) -> anyhow::Result<PcrSelectionList> {
        let slots = indices
            .iter()
            .map(|&i| slot(i))
            .collect::<anyhow::Result<Vec<_>>>()?;
        PcrSelectionListBuilder::new()
            .with_selection(HashingAlgorithm::Sha256, &slots)
            .build()
            .map_err(tpm_err("building a PCR selection"))
    }

    impl Vtpm {
        /// Opens `tcti`, recreates the certified AK from NV `0x01c10001`,
        /// reads the certificate from NV `0x01c10000`, and checks they
        /// match. Any error is fatal (no fallback AK).
        pub fn open(tcti: &str) -> anyhow::Result<Self> {
            let conf = TctiNameConf::from_str(tcti).map_err(tpm_err("parsing the TCTI"))?;
            let mut ctx = Context::new(conf).map_err(tpm_err("opening the TPM"))?;

            // NV reads with owner authorization need a session; the GCE
            // owner auth is empty, so a null-auth session satisfies it.
            let template_handle = NvIndexTpmHandle::new(GCE_AK_TEMPLATE_NV_INDEX_RSA)
                .map_err(tpm_err("AK template NV handle"))?;
            let cert_handle = NvIndexTpmHandle::new(GCE_AK_CERT_NV_INDEX_RSA)
                .map_err(tpm_err("AK certificate NV handle"))?;
            let template_bytes = ctx
                .execute_with_nullauth_session(|c| nv::read_full(c, NvAuth::Owner, template_handle))
                .map_err(tpm_err("reading the GCE AK template (NV 0x01c10001)"))?;
            let ak_cert_der = ctx
                .execute_with_nullauth_session(|c| nv::read_full(c, NvAuth::Owner, cert_handle))
                .map_err(tpm_err("reading the GCE AK certificate (NV 0x01c10000)"))?;
            anyhow::ensure!(!template_bytes.is_empty(), "the GCE AK template is empty");
            anyhow::ensure!(!ak_cert_der.is_empty(), "the GCE AK certificate is empty");
            check_ak_tpmt_public(&template_bytes, false)
                .map_err(|e| anyhow::anyhow!("the GCE AK template: {e:#}"))?;
            let template = Public::unmarshall(&template_bytes)
                .map_err(tpm_err("parsing the GCE AK template"))?;
            let cert_key = akcert::rsa_public_key_from_cert(&ak_cert_der)
                .map_err(|e| anyhow::anyhow!("parsing the GCE AK certificate: {e:#}"))?;

            let created = ctx
                .execute_with_nullauth_session(|c| {
                    c.create_primary(
                        Hierarchy::Endorsement,
                        template.clone(),
                        None,
                        None,
                        None,
                        None,
                    )
                })
                .map_err(tpm_err("creating the AK from the GCE template"))?;
            let ak = created.key_handle;
            let checked = created
                .out_public
                .marshall()
                .map_err(tpm_err("marshalling the AK public area"))
                .and_then(|public| {
                    let (modulus, exponent) = check_ak_tpmt_public(&public, true)?
                        .ok_or_else(|| anyhow::anyhow!("the AK has no public key"))?;
                    anyhow::ensure!(
                        cert_key.matches_tpm(&modulus, exponent),
                        "the AK created from the GCE template does not match the AK certificate; \
                         refusing to use an unendorsed key"
                    );
                    Ok(public)
                });
            let ak_public = match checked {
                Ok(p) => p,
                Err(e) => {
                    let _ = ctx.flush_context(ak.into());
                    return Err(e);
                }
            };
            let quote_selection = sha256_selection(&QUOTED_PCRS)?;
            Ok(Self {
                ctx,
                ak,
                ak_public,
                ak_cert_der,
                quote_selection,
            })
        }

        /// Marshalled TPMT_PUBLIC of the AK (no TPM2B size prefix).
        pub fn ak_public(&self) -> &[u8] {
            &self.ak_public
        }

        /// Reads SHA-256 PCRs.
        pub fn read_pcrs(&mut self, indices: &[u8]) -> anyhow::Result<BTreeMap<u8, Digest32>> {
            let selection = sha256_selection(indices)?;
            // TPM2_PCR_Read is unauthenticated; running it under an auth
            // session fails.
            let data = self
                .ctx
                .execute_without_session(|c| pcr::read_all(c, selection))
                .map_err(tpm_err("reading PCRs"))?;
            let bank = data
                .pcr_bank(HashingAlgorithm::Sha256)
                .ok_or_else(|| anyhow::anyhow!("the TPM returned no SHA-256 PCR bank"))?;
            let mut out = BTreeMap::new();
            for &i in indices {
                let d = bank
                    .get_digest(slot(i)?)
                    .ok_or_else(|| anyhow::anyhow!("the TPM did not return PCR {i}"))?;
                out.insert(i, Digest32::from_slice(d.value())?);
            }
            Ok(out)
        }

        /// Reads SHA-256 PCR `index`.
        pub fn read_pcr(&mut self, index: u8) -> anyhow::Result<Digest32> {
            self.read_pcrs(&[index])?
                .remove(&index)
                .ok_or_else(|| anyhow::anyhow!("PCR {index} missing"))
        }

        /// Extends SHA-256 PCR 8 (the ledger PCR; the only one attestd
        /// writes) with `digest`. Other banks are not extended.
        pub fn extend_ledger_pcr(&mut self, digest: &Digest32) -> anyhow::Result<()> {
            let mut values = DigestValues::new();
            values.set(
                HashingAlgorithm::Sha256,
                Digest::try_from(digest.0.to_vec()).map_err(tpm_err("building the digest"))?,
            );
            debug_assert_eq!(LEDGER_PCR, 8);
            // PCR 8's authValue is empty; a password session carries it.
            self.ctx
                .execute_with_session(Some(AuthSession::Password), |c| {
                    c.pcr_extend(PcrHandle::Pcr8, values)
                })
                .map_err(tpm_err("extending PCR 8"))
        }

        /// Quotes `QUOTED_PCRS` with `qualifying_data`; returns evidence
        /// whose PCR values are exactly the quoted ones.
        pub fn quote(&mut self, qualifying_data: &Digest32) -> anyhow::Result<TpmEvidence> {
            for attempt in 1..=QUOTE_ATTEMPTS {
                let before = self.read_pcrs(&QUOTED_PCRS)?;
                let data = Data::try_from(qualifying_data.0.to_vec())
                    .map_err(tpm_err("building qualifyingData"))?;
                let ak = self.ak;
                let selection = self.quote_selection.clone();
                let (attest, signature) = self
                    .ctx
                    .execute_with_nullauth_session(|c| {
                        c.quote(ak, data, SignatureScheme::Null, selection)
                    })
                    .map_err(tpm_err("TPM2_Quote"))?;
                let after = self.read_pcrs(&QUOTED_PCRS)?;

                anyhow::ensure!(
                    attest.attestation_type() == AttestationType::Quote,
                    "the TPM returned a non-quote attestation"
                );
                anyhow::ensure!(
                    attest.extra_data().value() == qualifying_data.0.as_slice(),
                    "the quote does not carry the requested qualifyingData"
                );
                let AttestInfo::Quote { info } = attest.attested() else {
                    anyhow::bail!("the TPM returned a non-quote attestation body");
                };
                anyhow::ensure!(
                    *info.pcr_selection() == self.quote_selection,
                    "the quote covers a different PCR selection"
                );
                if before != after || info.pcr_digest().value() != pcr_composite_digest(&after).0 {
                    tracing::warn!(attempt, "PCRs changed during the quote; retrying");
                    continue;
                }
                return Ok(TpmEvidence {
                    ak_public_b64: Base64Bytes::new(self.ak_public.clone()),
                    ak_cert_der_b64: Base64Bytes::new(self.ak_cert_der.clone()),
                    ak_intermediates_der_b64: Vec::new(),
                    quote_attest_b64: Base64Bytes::new(
                        attest
                            .marshall()
                            .map_err(tpm_err("marshalling TPMS_ATTEST"))?,
                    ),
                    quote_signature_b64: Base64Bytes::new(
                        signature
                            .marshall()
                            .map_err(tpm_err("marshalling TPMT_SIGNATURE"))?,
                    ),
                    pcr_bank: HashAlg::Sha256,
                    pcrs: after,
                    event_log_b64: None,
                });
            }
            anyhow::bail!("PCR values kept changing during {QUOTE_ATTEMPTS} quote attempts")
        }
    }

    impl Drop for Vtpm {
        fn drop(&mut self) {
            let _ = self.ctx.flush_context(self.ak.into());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A marshalled RSA AK TPMT_PUBLIC like Google's template.
    fn tpmt(attrs: u32, sym: u16, scheme: u16, bits: u16, modulus: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&TPM_ALG_RSA.to_be_bytes());
        v.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
        v.extend_from_slice(&attrs.to_be_bytes());
        v.extend_from_slice(&0u16.to_be_bytes()); // empty authPolicy
        v.extend_from_slice(&sym.to_be_bytes());
        v.extend_from_slice(&scheme.to_be_bytes());
        v.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
        v.extend_from_slice(&bits.to_be_bytes());
        v.extend_from_slice(&0u32.to_be_bytes());
        v.extend_from_slice(&(modulus.len() as u16).to_be_bytes());
        v.extend_from_slice(modulus);
        v
    }

    #[test]
    fn ak_rules_match_the_verifier() {
        let mut modulus = vec![0x5a; 256];
        modulus[0] = 0xc1;
        let good = tpmt(
            REQUIRED_AK_ATTRS,
            TPM_ALG_NULL,
            TPM_ALG_RSASSA,
            2048,
            &modulus,
        );
        let (m, e) = check_ak_tpmt_public(&good, true).unwrap().unwrap();
        assert_eq!((m.as_slice(), e), (modulus.as_slice(), 65537));
        // A template with an empty unique field passes without the key.
        let template = tpmt(REQUIRED_AK_ATTRS, TPM_ALG_NULL, TPM_ALG_RSASSA, 2048, &[]);
        assert_eq!(check_ak_tpmt_public(&template, false).unwrap(), None);
        assert!(check_ak_tpmt_public(&template, true).is_err());
        // Each rule.
        let no_origin = REQUIRED_AK_ATTRS & !(1 << 5);
        for bad in [
            tpmt(no_origin, TPM_ALG_NULL, TPM_ALG_RSASSA, 2048, &modulus),
            tpmt(
                REQUIRED_AK_ATTRS | ATTR_DECRYPT,
                TPM_ALG_NULL,
                TPM_ALG_RSASSA,
                2048,
                &modulus,
            ),
            tpmt(REQUIRED_AK_ATTRS, 0x0006, TPM_ALG_RSASSA, 2048, &modulus),
            tpmt(REQUIRED_AK_ATTRS, TPM_ALG_NULL, 0x0016, 2048, &modulus),
            tpmt(
                REQUIRED_AK_ATTRS,
                TPM_ALG_NULL,
                TPM_ALG_RSASSA,
                1024,
                &modulus[..128],
            ),
            tpmt(
                REQUIRED_AK_ATTRS,
                TPM_ALG_NULL,
                TPM_ALG_RSASSA,
                3072,
                &modulus,
            ),
        ] {
            assert!(check_ak_tpmt_public(&bad, true).is_err());
        }
        let mut name_alg = good.clone();
        name_alg[3] = 0x04; // SHA-1
        assert!(check_ak_tpmt_public(&name_alg, true).is_err());
        let mut trailing = good.clone();
        trailing.push(0);
        assert!(check_ak_tpmt_public(&trailing, true).is_err());
        assert!(check_ak_tpmt_public(&good[..20], true).is_err());
        let mut low = modulus.clone();
        low[0] = 0x01;
        let low = tpmt(REQUIRED_AK_ATTRS, TPM_ALG_NULL, TPM_ALG_RSASSA, 2048, &low);
        assert!(check_ak_tpmt_public(&low, true).is_err());
    }

    #[test]
    fn composite_digest_is_ordered_concatenation() {
        let mut m = BTreeMap::new();
        m.insert(8u8, Digest32([8; 32]));
        m.insert(0u8, Digest32([0; 32]));
        let mut manual = vec![0u8; 32];
        manual.extend_from_slice(&[8u8; 32]);
        assert_eq!(
            pcr_composite_digest(&m),
            vopenshell_protocol::sha256(&manual)
        );
    }
}
