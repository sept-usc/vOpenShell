// SPDX-License-Identifier: Apache-2.0

//! Serializable records of the appraisal inputs.
//!
//! [`crate::appraise()`] takes Rust values ([`RequestContext`],
//! [`LocalPolicy`], [`TrustAnchors`], [`Collateral`]). These records are
//! their JSON forms, used by the verifier's fixture vectors
//! (`crates/verifier/tests/fixtures/mock/`). Conversions are
//! lossless in both directions; converting a record back fails closed on a
//! key that is not 32 bytes or an unknown AMD product. The fields that
//! apply only to gcp-tdx (the Intel root, TDX collateral, the TDX policy
//! floor, and the TDX anchor, host references and expected GCE instance of
//! an appraisal with RTMR references) are omitted when unset. A record is
//! never trusted for what it says about the machine: it only names the
//! inputs a repeated appraisal uses, and a checker compares the anchors
//! with its own pins.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use vopenshell_protocol::{
    AccessMode, Base64Bytes, Digest32, GceInstance, Platform, TcbVersion, TdxHostReference,
};

use crate::anchors::{AmdChain, AmdProduct, TrustAnchors};
use crate::input::{
    Collateral, LocalPolicy, RequestContext, SignedJson, SignedJsonRecord, Stage, TdxAnchor,
    TdxCollateral,
};

impl SignedJsonRecord {
    pub(crate) fn from_signed(s: &SignedJson) -> Self {
        Self {
            body_b64: Base64Bytes(s.body.clone()),
            issuer_chain_der_b64: s
                .issuer_chain_der
                .iter()
                .map(|d| Base64Bytes(d.clone()))
                .collect(),
        }
    }

    pub(crate) fn to_signed(&self) -> SignedJson {
        SignedJson {
            body: self.body_b64.0.clone(),
            issuer_chain_der: self
                .issuer_chain_der_b64
                .iter()
                .map(|d| d.0.clone())
                .collect(),
        }
    }
}

/// A record that does not convert back to an appraisal input.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid record: {0}")]
pub struct RecordError(pub String);

fn key32(what: &str, b: &Base64Bytes) -> Result<[u8; 32], RecordError> {
    <[u8; 32]>::try_from(b.as_slice()).map_err(|_| RecordError(format!("{what} must be 32 bytes")))
}

fn b64(v: &[u8]) -> Base64Bytes {
    Base64Bytes(v.to_vec())
}

/// The caller's context ([`RequestContext`]), serialized.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestRecord {
    /// Nonce.
    pub nonce_b64: Base64Bytes,
    /// TLS peer SPKI hash.
    pub tls_peer_spki_sha256: Option<Digest32>,
    /// Expected owner key.
    pub expected_owner_pubkey_b64: Base64Bytes,
    /// Expected access mode.
    pub expected_access: AccessMode,
    /// Required stage.
    pub stage: Stage,
}

impl RequestRecord {
    /// The record of a request context.
    pub fn from_request(r: &RequestContext) -> Self {
        Self {
            nonce_b64: b64(&r.nonce),
            tls_peer_spki_sha256: r.tls_peer_spki_sha256,
            expected_owner_pubkey_b64: b64(&r.expected_owner_pubkey),
            expected_access: r.expected_access,
            stage: r.stage,
        }
    }

    /// The request context of a record.
    pub fn to_request(&self) -> Result<RequestContext, RecordError> {
        Ok(RequestContext {
            nonce: self.nonce_b64.0.clone(),
            tls_peer_spki_sha256: self.tls_peer_spki_sha256,
            expected_owner_pubkey: key32("owner key", &self.expected_owner_pubkey_b64)?,
            expected_access: self.expected_access,
            stage: self.stage,
        })
    }
}

/// The local policy ([`LocalPolicy`]), serialized.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRecord {
    /// `allow_mock`.
    pub allow_mock: bool,
    /// `expected_policy`.
    pub expected_policy: Option<String>,
    /// `expected_policy_hash`.
    pub expected_policy_hash: Option<String>,
    /// `expected_deploy` (request digest).
    pub expected_deploy: Option<Digest32>,
    /// `expected_image` (the digest of the image ID `sha256:<hex>`).
    pub expected_image: Option<Digest32>,
    /// `expected_callers` (raw 32-byte keys).
    pub expected_callers_b64: Option<Vec<Base64Bytes>>,
    /// `caller_pubkey` (raw 32-byte key).
    pub caller_pubkey_b64: Option<Base64Bytes>,
    /// `min_tcb`.
    pub min_tcb: Option<TcbVersion>,
    /// `min_tdx_tcb_evaluation_data_number` (omitted when unset).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_tdx_tcb_evaluation_data_number: Option<u32>,
    /// `tdx_anchor` (omitted when unset: the manifest's default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tdx_anchor: Option<TdxAnchor>,
    /// `tdx_host_references` (omitted when empty). Parsed for shape only:
    /// the appraisal checks them with the manifest's hosts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tdx_host_references: Vec<TdxHostReference>,
    /// `expected_gce_instance` (omitted when unset; validated when parsed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_gce_instance: Option<GceInstance>,
    /// `expect_per_caller` (omitted when false).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub expect_per_caller: bool,
}

impl PolicyRecord {
    /// The record of a local policy (callers in ascending key order).
    pub fn from_policy(p: &LocalPolicy) -> Self {
        Self {
            allow_mock: p.allow_mock,
            expected_policy: p.expected_policy.clone(),
            expected_policy_hash: p.expected_policy_hash.clone(),
            expected_deploy: p.expected_deploy,
            expected_image: p.expected_image,
            expected_callers_b64: p
                .expected_callers
                .as_ref()
                .map(|set| set.iter().map(|k| b64(k)).collect()),
            caller_pubkey_b64: p.caller_pubkey.as_ref().map(|k| b64(k)),
            min_tcb: p.min_tcb,
            min_tdx_tcb_evaluation_data_number: p.min_tdx_tcb_evaluation_data_number,
            tdx_anchor: p.tdx_anchor,
            tdx_host_references: p.tdx_host_references.clone(),
            expected_gce_instance: p.expected_gce_instance.clone(),
            expect_per_caller: p.expect_per_caller,
        }
    }

    /// The local policy of a record. A caller key named twice is refused
    /// (the policy's set would drop it, so the record would not round-trip).
    pub fn to_policy(&self) -> Result<LocalPolicy, RecordError> {
        let expected_callers = match &self.expected_callers_b64 {
            None => None,
            Some(keys) => {
                let mut set = BTreeSet::new();
                for k in keys {
                    if !set.insert(key32("caller key", k)?) {
                        return Err(RecordError("a caller key is named twice".into()));
                    }
                }
                Some(set)
            }
        };
        Ok(LocalPolicy {
            allow_mock: self.allow_mock,
            expected_policy: self.expected_policy.clone(),
            expected_policy_hash: self.expected_policy_hash.clone(),
            expected_deploy: self.expected_deploy,
            expected_image: self.expected_image,
            expected_callers,
            caller_pubkey: self
                .caller_pubkey_b64
                .as_ref()
                .map(|k| key32("caller key", k))
                .transpose()?,
            min_tcb: self.min_tcb,
            min_tdx_tcb_evaluation_data_number: self.min_tdx_tcb_evaluation_data_number,
            tdx_anchor: self.tdx_anchor,
            tdx_host_references: self.tdx_host_references.clone(),
            expected_gce_instance: self.expected_gce_instance.clone(),
            expect_per_caller: self.expect_per_caller,
        })
    }
}

/// One AMD chain, serialized.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AmdChainRecord {
    /// `Milan`, `Genoa` or `Turin`.
    pub product: String,
    /// ARK (DER).
    pub ark_der_b64: Base64Bytes,
    /// ASK (DER).
    pub ask_der_b64: Base64Bytes,
}

/// Trust anchors ([`TrustAnchors`]), serialized. Only accepted AMD chains
/// are recorded, and every recorded chain is accepted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnchorsRecord {
    /// Google roots.
    pub google_ak_roots_der_b64: Vec<Base64Bytes>,
    /// Google intermediates.
    pub google_ak_intermediates_der_b64: Vec<Base64Bytes>,
    /// AMD chains (all accepted).
    pub amd_chains: Vec<AmdChainRecord>,
    /// Mock signer keys.
    pub mock_signer_pubkeys_b64: Vec<Base64Bytes>,
    /// Intel SGX roots (omitted when empty: gcp-snp and mock).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub intel_sgx_roots_der_b64: Vec<Base64Bytes>,
}

fn product_from_name(s: &str) -> Option<AmdProduct> {
    [AmdProduct::Milan, AmdProduct::Genoa, AmdProduct::Turin]
        .into_iter()
        .find(|p| p.kds_name() == s)
}

impl AnchorsRecord {
    /// The record of a set of anchors: the accepted AMD chains only.
    pub fn from_anchors(a: &TrustAnchors) -> Self {
        Self {
            google_ak_roots_der_b64: a.google_ak_roots_der.iter().map(|d| b64(d)).collect(),
            google_ak_intermediates_der_b64: a
                .google_ak_intermediates_der
                .iter()
                .map(|d| b64(d))
                .collect(),
            amd_chains: a
                .accepted_amd_chains()
                .iter()
                .map(|c| AmdChainRecord {
                    product: c.product.kds_name().into(),
                    ark_der_b64: b64(&c.ark_der),
                    ask_der_b64: b64(&c.ask_der),
                })
                .collect(),
            mock_signer_pubkeys_b64: a.mock_signer_pubkeys.iter().map(|k| b64(k)).collect(),
            intel_sgx_roots_der_b64: a.intel_sgx_roots_der.iter().map(|d| b64(d)).collect(),
        }
    }

    /// The anchors of a record; every recorded AMD chain is accepted.
    pub fn to_anchors(&self) -> Result<TrustAnchors, RecordError> {
        let mut chains = Vec::new();
        for c in &self.amd_chains {
            chains.push(AmdChain {
                product: product_from_name(&c.product)
                    .ok_or_else(|| RecordError(format!("unknown AMD product {:?}", c.product)))?,
                ark_der: c.ark_der_b64.0.clone(),
                ask_der: c.ask_der_b64.0.clone(),
            });
        }
        let mut products: Vec<AmdProduct> = Vec::new();
        for c in &chains {
            if !products.contains(&c.product) {
                products.push(c.product);
            }
        }
        Ok(TrustAnchors {
            google_ak_roots_der: self
                .google_ak_roots_der_b64
                .iter()
                .map(|d| d.0.clone())
                .collect(),
            google_ak_intermediates_der: self
                .google_ak_intermediates_der_b64
                .iter()
                .map(|d| d.0.clone())
                .collect(),
            amd_products: products,
            amd_chains: chains,
            mock_signer_pubkeys: self
                .mock_signer_pubkeys_b64
                .iter()
                .map(|k| key32("mock signer key", k))
                .collect::<Result<_, _>>()?,
            intel_sgx_roots_der: self
                .intel_sgx_roots_der_b64
                .iter()
                .map(|d| d.0.clone())
                .collect(),
        })
    }

    /// The record of [`TrustAnchors::builtin`] (gcp-snp and mock).
    pub fn builtin() -> Result<Self, crate::VerifyError> {
        Ok(Self::from_anchors(&TrustAnchors::builtin()?))
    }

    /// The record of [`TrustAnchors::builtin_for`] `platform`.
    pub fn builtin_for(platform: Platform) -> Result<Self, crate::VerifyError> {
        Ok(Self::from_anchors(&TrustAnchors::builtin_for(platform)?))
    }

    /// True if the Google and AMD roots equal the built-in pins of gcp-snp
    /// ([`TrustAnchors::builtin`]) byte for byte, in the same order, and no
    /// other root is present. Mock signer keys are not compared (see
    /// [`AnchorsRecord::without_mock_signers`]). Same as
    /// [`AnchorsRecord::roots_are_builtin_for`] of [`Platform::GcpSnp`].
    pub fn roots_are_builtin(&self) -> bool {
        match Self::builtin() {
            Ok(b) => self.without_mock_signers() == b,
            Err(_) => false,
        }
    }

    /// True if the roots equal the built-in pins for evidence of
    /// `platform` ([`TrustAnchors::builtin_for`]) byte for byte, in the same
    /// order, and no other root is present. Mock signer keys are not
    /// compared.
    pub fn roots_are_builtin_for(&self, platform: Platform) -> bool {
        match Self::builtin_for(platform) {
            Ok(b) => self.without_mock_signers() == b,
            Err(_) => false,
        }
    }

    /// The record with no mock signer keys.
    pub fn without_mock_signers(&self) -> Self {
        Self {
            mock_signer_pubkeys_b64: Vec::new(),
            ..self.clone()
        }
    }
}

/// Collateral ([`Collateral`]), serialized.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollateralRecord {
    /// VCEK.
    pub vcek_der_b64: Option<Base64Bytes>,
    /// Extra AK intermediates.
    pub ak_intermediates_der_b64: Vec<Base64Bytes>,
    /// Intel collateral of a gcp-tdx quote (omitted when absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tdx: Option<TdxCollateralRecord>,
}

/// Intel collateral of a gcp-tdx quote ([`TdxCollateral`]), serialized.
/// Every item is omitted when absent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TdxCollateralRecord {
    /// TCB info.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcb_info: Option<SignedJsonRecord>,
    /// QE identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qe_identity: Option<SignedJsonRecord>,
    /// CRL of the PCK intermediate CA (DER).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pck_crl_der_b64: Option<Base64Bytes>,
    /// CRL of the Intel SGX Root CA (DER).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_ca_crl_der_b64: Option<Base64Bytes>,
}

impl TdxCollateralRecord {
    /// The record of Intel collateral.
    pub fn from_tdx(c: &TdxCollateral) -> Self {
        Self {
            tcb_info: c.tcb_info.as_ref().map(SignedJsonRecord::from_signed),
            qe_identity: c.qe_identity.as_ref().map(SignedJsonRecord::from_signed),
            pck_crl_der_b64: c.pck_crl_der.as_deref().map(b64),
            root_ca_crl_der_b64: c.root_ca_crl_der.as_deref().map(b64),
        }
    }

    /// The Intel collateral of a record.
    pub fn to_tdx(&self) -> TdxCollateral {
        TdxCollateral {
            tcb_info: self.tcb_info.as_ref().map(SignedJsonRecord::to_signed),
            qe_identity: self.qe_identity.as_ref().map(SignedJsonRecord::to_signed),
            pck_crl_der: self.pck_crl_der_b64.as_ref().map(|v| v.0.clone()),
            root_ca_crl_der: self.root_ca_crl_der_b64.as_ref().map(|v| v.0.clone()),
        }
    }
}

impl CollateralRecord {
    /// The record of some collateral.
    pub fn from_collateral(c: &Collateral) -> Self {
        Self {
            vcek_der_b64: c.vcek_der.as_deref().map(b64),
            ak_intermediates_der_b64: c.ak_intermediates_der.iter().map(|d| b64(d)).collect(),
            tdx: c.tdx.as_ref().map(TdxCollateralRecord::from_tdx),
        }
    }

    /// The collateral of a record.
    pub fn to_collateral(&self) -> Collateral {
        Collateral {
            vcek_der: self.vcek_der_b64.as_ref().map(|v| v.0.clone()),
            ak_intermediates_der: self
                .ak_intermediates_der_b64
                .iter()
                .map(|d| d.0.clone())
                .collect(),
            tdx: self.tdx.as_ref().map(TdxCollateralRecord::to_tdx),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> LocalPolicy {
        LocalPolicy {
            allow_mock: true,
            expected_policy: Some("version: 1\n".into()),
            expected_policy_hash: Some("sha256:ab".into()),
            expected_deploy: Some(Digest32([7; 32])),
            expected_image: Some(Digest32([8; 32])),
            expected_callers: Some([[3u8; 32], [1u8; 32]].into()),
            caller_pubkey: Some([1u8; 32]),
            min_tcb: Some(TcbVersion {
                bootloader: 3,
                tee: 0,
                snp: 8,
                microcode: 115,
            }),
            min_tdx_tcb_evaluation_data_number: Some(20),
            tdx_anchor: Some(TdxAnchor::Td),
            tdx_host_references: vec![host("c3-local")],
            expected_gce_instance: Some(GceInstance {
                project_number: 472_298_266_701,
                zone: "us-central1-a".into(),
                instance_id: 5_112_158_352_635_638_038,
            }),
            expect_per_caller: false,
        }
    }

    fn host(label: &str) -> TdxHostReference {
        let d = |b: u8| vopenshell_protocol::Digest48([b; 48]);
        TdxHostReference {
            label: label.into(),
            td_hob: d(1),
            acpi: vec![[d(2), d(3), d(4)]],
            boot_variables: vec![d(5)],
            td_attributes: 0x1000_0000.into(),
            xfam: 0x6_02e7.into(),
        }
    }

    fn tdx_collateral() -> TdxCollateral {
        TdxCollateral {
            tcb_info: Some(SignedJson {
                body: br#"{"tcbInfo":{"id":"TDX"},"signature":"00"}"#.to_vec(),
                issuer_chain_der: vec![vec![0x30, 1], vec![0x30, 2]],
            }),
            qe_identity: Some(SignedJson {
                body: br#"{"enclaveIdentity":{ "id" : "TD_QE" },"signature":"00"}"#.to_vec(),
                issuer_chain_der: vec![vec![0x30, 3]],
            }),
            pck_crl_der: Some(vec![0x30, 4]),
            root_ca_crl_der: Some(vec![0x30, 5]),
        }
    }

    #[test]
    fn records_round_trip() {
        let p = policy();
        let rec = PolicyRecord::from_policy(&p);
        let back = rec.to_policy().unwrap();
        assert_eq!(PolicyRecord::from_policy(&back), rec);
        assert_eq!(back.expected_callers, p.expected_callers);
        let json = serde_json::to_string(&rec).unwrap();
        assert_eq!(serde_json::from_str::<PolicyRecord>(&json).unwrap(), rec);

        let r = RequestContext {
            nonce: vec![9; 32],
            tls_peer_spki_sha256: Some(Digest32([5; 32])),
            expected_owner_pubkey: [4; 32],
            expected_access: AccessMode::Restricted,
            stage: Stage::Deployed,
        };
        let rr = RequestRecord::from_request(&r);
        let back = rr.to_request().unwrap();
        assert_eq!(back.nonce, r.nonce);
        assert_eq!(back.expected_owner_pubkey, r.expected_owner_pubkey);
        assert_eq!(RequestRecord::from_request(&back), rr);

        let a = TrustAnchors::builtin().unwrap();
        let ar = AnchorsRecord::from_anchors(&a);
        assert_eq!(ar, AnchorsRecord::builtin().unwrap());
        assert!(ar.roots_are_builtin());
        let back = ar.to_anchors().unwrap();
        assert_eq!(back.amd_products, a.amd_products);
        assert_eq!(back.amd_chains, a.amd_chains);
        assert_eq!(AnchorsRecord::from_anchors(&back), ar);

        let c = Collateral {
            vcek_der: Some(vec![1, 2, 3]),
            ak_intermediates_der: vec![vec![4], vec![5]],
            tdx: None,
        };
        let cr = CollateralRecord::from_collateral(&c);
        assert_eq!(CollateralRecord::from_collateral(&cr.to_collateral()), cr);

        // gcp-tdx: Intel roots and collateral round-trip, the JSON bodies
        // byte for byte.
        let a = TrustAnchors::builtin_for(Platform::GcpTdx).unwrap();
        let ar = AnchorsRecord::from_anchors(&a);
        assert_eq!(ar, AnchorsRecord::builtin_for(Platform::GcpTdx).unwrap());
        let back = ar.to_anchors().unwrap();
        assert_eq!(back.intel_sgx_roots_der, a.intel_sgx_roots_der);
        assert!(back.amd_chains.is_empty());
        assert_eq!(AnchorsRecord::from_anchors(&back), ar);
        let json = serde_json::to_string(&ar).unwrap();
        assert!(json.contains("\"intel_sgx_roots_der_b64\":["));
        assert_eq!(serde_json::from_str::<AnchorsRecord>(&json).unwrap(), ar);

        for tdx in [
            tdx_collateral(),
            TdxCollateral::default(),
            TdxCollateral {
                qe_identity: None,
                pck_crl_der: None,
                ..tdx_collateral()
            },
        ] {
            let c = Collateral {
                vcek_der: None,
                ak_intermediates_der: vec![vec![4]],
                tdx: Some(tdx.clone()),
            };
            let cr = CollateralRecord::from_collateral(&c);
            let back = cr.to_collateral();
            assert_eq!(back.tdx.as_ref(), Some(&tdx));
            assert_eq!(CollateralRecord::from_collateral(&back), cr);
            let json = serde_json::to_string(&cr).unwrap();
            assert_eq!(serde_json::from_str::<CollateralRecord>(&json).unwrap(), cr);
        }
        let cr = CollateralRecord::from_collateral(&Collateral {
            tdx: Some(tdx_collateral()),
            ..Collateral::default()
        });
        let body = &cr
            .tdx
            .as_ref()
            .unwrap()
            .qe_identity
            .as_ref()
            .unwrap()
            .body_b64;
        assert_eq!(
            body.as_slice(),
            br#"{"enclaveIdentity":{ "id" : "TD_QE" },"signature":"00"}"#
        );
    }

    /// The records of a gcp-snp or mock appraisal carry none of the fields
    /// that apply only to gcp-tdx, and records without them parse.
    #[test]
    fn records_omit_unset_tdx_fields() {
        let p = LocalPolicy {
            min_tdx_tcb_evaluation_data_number: None,
            tdx_anchor: None,
            tdx_host_references: Vec::new(),
            expected_gce_instance: None,
            ..policy()
        };
        let json = serde_json::to_string(&PolicyRecord::from_policy(&p)).unwrap();
        assert!(!json.contains("tdx"), "{json}");
        assert!(!json.contains("gce"), "{json}");
        assert!(json.ends_with(r#","min_tcb":{"bootloader":3,"tee":0,"snp":8,"microcode":115}}"#));
        let json = serde_json::to_string(&AnchorsRecord::builtin().unwrap()).unwrap();
        assert!(!json.contains("intel"));
        assert!(json.ends_with(r#""mock_signer_pubkeys_b64":[]}"#));
        let json =
            serde_json::to_string(&CollateralRecord::from_collateral(&Collateral::default()))
                .unwrap();
        assert_eq!(
            json,
            r#"{"vcek_der_b64":null,"ak_intermediates_der_b64":[]}"#
        );
        let old = r#"{"vcek_der_b64":null,"ak_intermediates_der_b64":[]}"#;
        assert!(
            serde_json::from_str::<CollateralRecord>(old)
                .unwrap()
                .tdx
                .is_none()
        );
        // Unknown fields inside the TDX records are refused.
        assert!(
            serde_json::from_str::<CollateralRecord>(
                r#"{"vcek_der_b64":null,"ak_intermediates_der_b64":[],"tdx":{"pck_chain":[]}}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<TdxCollateralRecord>(
                r#"{"tcb_info":{"body_b64":"","issuer_chain_der_b64":[],"x":1}}"#
            )
            .is_err()
        );
    }

    /// The fields of an appraisal with RTMR references follow the earlier
    /// ones in this order, each only when set; they round-trip, and a
    /// record that names an unknown anchor, an invalid instance or a host
    /// entry with another member is refused. Host entries are checked for
    /// shape only here: the appraisal checks the set with the manifest's.
    #[test]
    fn tdx_rtmr_policy_fields() {
        let rec = PolicyRecord::from_policy(&policy());
        let json = serde_json::to_string(&rec).unwrap();
        let tail = concat!(
            r#""min_tdx_tcb_evaluation_data_number":20,"tdx_anchor":"td","#,
            r#""tdx_host_references":[{"label":"c3-local","#
        );
        assert!(json.contains(tail), "{json}");
        assert!(
            json.ends_with(r#""expected_gce_instance":{"project_number":472298266701,"zone":"us-central1-a","instance_id":5112158352635638038}}"#),
            "{json}"
        );
        assert!(json.contains(r#""td_attributes":"0000000010000000","xfam":"00000000000602e7""#));
        assert_eq!(serde_json::from_str::<PolicyRecord>(&json).unwrap(), rec);
        let back = rec.to_policy().unwrap();
        assert_eq!(back.tdx_anchor, Some(TdxAnchor::Td));
        assert_eq!(back.tdx_host_references, vec![host("c3-local")]);
        assert_eq!(
            back.expected_gce_instance.as_ref().map(ToString::to_string),
            Some("472298266701/us-central1-a/5112158352635638038".to_string())
        );
        // Each one alone.
        for (edit, want) in [
            (
                (|p: &mut LocalPolicy| p.tdx_anchor = Some(TdxAnchor::TdAndVtpm))
                    as fn(&mut LocalPolicy),
                r#""tdx_anchor":"td+vtpm"}"#,
            ),
            (
                |p| p.tdx_host_references = vec![host("a"), host("b")],
                r#""label":"b","td_hob":"#,
            ),
        ] {
            let mut p = LocalPolicy {
                tdx_anchor: None,
                tdx_host_references: Vec::new(),
                expected_gce_instance: None,
                ..policy()
            };
            edit(&mut p);
            let json = serde_json::to_string(&PolicyRecord::from_policy(&p)).unwrap();
            assert!(json.contains(want), "{json}");
            assert!(!json.contains("gce"), "{json}");
            let rec: PolicyRecord = serde_json::from_str(&json).unwrap();
            assert_eq!(PolicyRecord::from_policy(&rec.to_policy().unwrap()), rec);
        }
        // Refusals.
        let good = serde_json::to_value(&rec).unwrap();
        for (path, value, want) in [
            (
                "tdx_anchor",
                serde_json::json!("td-only"),
                "unknown variant",
            ),
            ("tdx_anchor", serde_json::json!(null), ""),
            (
                "expected_gce_instance",
                serde_json::json!({"project_number": 0, "zone": "us-central1-a", "instance_id": 1}),
                "project number is zero",
            ),
            (
                "expected_gce_instance",
                serde_json::json!({"project_number": 1, "zone": "us-central1-a", "instance_id": 1, "name": "x"}),
                "unknown field",
            ),
            (
                "tdx_host_references",
                serde_json::json!([{"observed": []}]),
                "unknown field `observed`",
            ),
            (
                "tdx_host_references",
                serde_json::json!(null),
                "invalid type: null",
            ),
        ] {
            let mut v = good.clone();
            v[path] = value.clone();
            let got = serde_json::from_value::<PolicyRecord>(v);
            if path == "tdx_anchor" && value.is_null() {
                // An explicit null is the unset anchor (serde's Option).
                assert_eq!(got.unwrap().tdx_anchor, None);
                continue;
            }
            let e = got.expect_err(path).to_string();
            assert!(e.contains(want), "{path}: {e}");
        }
        // The anchor's text form.
        for a in [TdxAnchor::TdAndVtpm, TdxAnchor::Td] {
            assert_eq!(a.to_string().parse::<TdxAnchor>(), Ok(a));
            assert_eq!(serde_json::to_string(&a).unwrap(), format!("\"{a}\""));
        }
        assert!(
            "TD".parse::<TdxAnchor>()
                .unwrap_err()
                .contains("td+vtpm or td")
        );
        assert!("vtpm".parse::<TdxAnchor>().is_err());
    }

    #[test]
    fn bad_records_are_refused() {
        let mut rec = PolicyRecord::from_policy(&policy());
        rec.caller_pubkey_b64 = Some(Base64Bytes(vec![1; 31]));
        assert!(rec.to_policy().unwrap_err().0.contains("caller key"));
        let mut rec = PolicyRecord::from_policy(&policy());
        rec.expected_callers_b64 = Some(vec![Base64Bytes(vec![1; 32]); 2]);
        assert!(rec.to_policy().unwrap_err().0.contains("twice"));
        let mut rr = RequestRecord::from_request(&RequestContext {
            nonce: vec![9; 32],
            tls_peer_spki_sha256: None,
            expected_owner_pubkey: [4; 32],
            expected_access: AccessMode::Restricted,
            stage: Stage::PreDeploy,
        });
        rr.expected_owner_pubkey_b64 = Base64Bytes(vec![4; 33]);
        assert!(rr.to_request().is_err());
        let mut ar = AnchorsRecord::builtin().unwrap();
        ar.amd_chains[0].product = "Naples".into();
        assert!(ar.to_anchors().unwrap_err().0.contains("Naples"));
        // Unknown fields are refused.
        assert!(
            serde_json::from_str::<CollateralRecord>(
                r#"{"vcek_der_b64":null,"ak_intermediates_der_b64":[],"x":1}"#
            )
            .is_err()
        );
        // Records of earlier releases fail closed: their expectation
        // fields and their stage name are unknown here.
        let good = serde_json::to_value(PolicyRecord::from_policy(&policy())).unwrap();
        for (key, value) in [
            ("require_final", serde_json::json!(true)),
            ("expected_sandboxes", serde_json::json!(["demo"])),
            ("expected_deploys", serde_json::json!({})),
            ("expected_policies", serde_json::json!({})),
        ] {
            let mut v = good.clone();
            v[key] = value;
            let e = serde_json::from_value::<PolicyRecord>(v).unwrap_err();
            assert!(e.to_string().contains("unknown field"), "{key}: {e}");
        }
        let mut v = serde_json::to_value(&rr).unwrap();
        v["stage"] = serde_json::json!("sealed");
        assert!(serde_json::from_value::<RequestRecord>(v.clone()).is_err());
        v["stage"] = serde_json::json!("deployed");
        assert!(serde_json::from_value::<RequestRecord>(v).is_ok());
    }

    #[test]
    fn builtin_comparison() {
        let mut ar = AnchorsRecord::builtin().unwrap();
        ar.mock_signer_pubkeys_b64.push(Base64Bytes(vec![1; 32]));
        assert!(ar.roots_are_builtin(), "mock keys are compared separately");
        let mut other = AnchorsRecord::builtin().unwrap();
        other.google_ak_intermediates_der_b64.pop();
        assert!(!other.roots_are_builtin());
        let mut other = AnchorsRecord::builtin().unwrap();
        other.amd_chains[0].ark_der_b64.0[100] ^= 1;
        assert!(!other.roots_are_builtin());
        let mut other = AnchorsRecord::builtin().unwrap();
        other.google_ak_roots_der_b64.reverse();
        other.google_ak_roots_der_b64.push(Base64Bytes(vec![0]));
        assert!(!other.roots_are_builtin());
    }

    #[test]
    fn builtin_comparison_per_platform() {
        let snp = AnchorsRecord::builtin().unwrap();
        let tdx = AnchorsRecord::builtin_for(Platform::GcpTdx).unwrap();
        for p in [Platform::GcpSnp, Platform::Mock] {
            assert_eq!(AnchorsRecord::builtin_for(p).unwrap(), snp);
            assert!(snp.roots_are_builtin_for(p));
            assert!(!tdx.roots_are_builtin_for(p), "{p}");
        }
        assert!(tdx.roots_are_builtin_for(Platform::GcpTdx));
        assert!(!snp.roots_are_builtin_for(Platform::GcpTdx));
        assert!(
            !tdx.roots_are_builtin(),
            "the gcp-snp set has no Intel root"
        );
        // An Intel root added to the gcp-snp set, or an AMD chain added to
        // the gcp-tdx set, is not the built-in set.
        let mut other = snp.clone();
        other.intel_sgx_roots_der_b64 = tdx.intel_sgx_roots_der_b64.clone();
        assert!(!other.roots_are_builtin());
        assert!(!other.roots_are_builtin_for(Platform::GcpSnp));
        assert!(!other.roots_are_builtin_for(Platform::GcpTdx));
        let mut other = tdx.clone();
        other.amd_chains = snp.amd_chains.clone();
        assert!(!other.roots_are_builtin_for(Platform::GcpTdx));
        let mut other = tdx.clone();
        other.intel_sgx_roots_der_b64[0].0[100] ^= 1;
        assert!(!other.roots_are_builtin_for(Platform::GcpTdx));
        let mut other = tdx.clone();
        other.intel_sgx_roots_der_b64.clear();
        assert!(!other.roots_are_builtin_for(Platform::GcpTdx));
        // Mock keys are compared separately on every platform.
        let mut other = tdx;
        other.mock_signer_pubkeys_b64.push(Base64Bytes(vec![1; 32]));
        assert!(other.roots_are_builtin_for(Platform::GcpTdx));
    }
}
