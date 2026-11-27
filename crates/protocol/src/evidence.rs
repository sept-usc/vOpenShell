// SPDX-License-Identifier: Apache-2.0

//! The evidence bundle returned by `POST /v1/evidence` and by attestd's
//! `evidence` op.
//!
//! Exactly the platform's sections are present: `tpm` and `snp` for
//! [`Platform::GcpSnp`], `tpm` and `tdx` for [`Platform::GcpTdx`], `mock`
//! for [`Platform::Mock`] ([`EvidenceBundle::check_shape`]). Every value the verifier needs to
//! recompute (rd, qd, ledger head, live hash) is recomputed from these
//! fields and the caller's own nonce; the bundle's `rd` is a convenience
//! copy that must match.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::bytes::{Base64Bytes, BootId, Digest32, Digest64};
use crate::common::{EVIDENCE_VERSION, Platform};
use crate::error::{ProtocolError, Result};
use crate::ledger::LedgerEvent;
use crate::live::LiveState;

/// Size of an SEV-SNP attestation report.
pub const SNP_REPORT_LEN: usize = 1184;

/// VMPL attestd requests for the SNP report on GCE. GCE runs no SVSM, so
/// the guest kernel runs at VMPL 0 and can request a VMPL 0 report, the
/// strongest statement: no less-privileged guest software could have
/// requested it. The verifier requires the report's VMPL field and
/// [`SnpEvidence::vmpl`] to equal it.
pub const GCE_SNP_REPORT_VMPL: u32 = 0;

/// Maximum size of a TDX quote a bundle may carry. A v4 quote with the
/// embedded PCK certificate chain is about 6 KiB on GCE C3 (the guest
/// driver's quote buffer is 8 KiB); the bound keeps the untrusted,
/// variable-length quote small before any parsing.
pub const MAX_TDX_QUOTE_LEN: usize = 16 * 1024;

/// Maximum size of the raw TCG event log a bundle may carry. Together with
/// [`crate::ledger::MAX_LEDGER_BYTES`] it keeps the largest evidence reply
/// within attestd's line limit ([`crate::attestd_api::MAX_LINE_BYTES`]);
/// real logs are a few tens of KiB.
pub const MAX_EVENT_LOG_BYTES: usize = 256 * 1024;

/// Maximum size of the CC event log a gcp-tdx bundle may carry
/// ([`TdxEvidence::ccel_b64`]). It equals the CCEL log area on GCE C3
/// (`LAML` 0x40000, measured 2026-10-14), so attestd never has to drop a
/// well-formed log; Google's TDVF uses about 43 KiB of it. With
/// [`MAX_EVENT_LOG_BYTES`] and [`crate::ledger::MAX_LEDGER_BYTES`] the
/// largest evidence reply stays within attestd's line limit (the
/// worst-case test below).
pub const MAX_CCEL_BYTES: usize = 256 * 1024;

/// GCE NV index of the RSA AK certificate (DER).
pub const GCE_AK_CERT_NV_INDEX_RSA: u32 = 0x01c1_0000;
/// GCE NV index of the RSA AK template (marshalled TPMT_PUBLIC).
pub const GCE_AK_TEMPLATE_NV_INDEX_RSA: u32 = 0x01c1_0001;

/// PCR bank hash algorithm. Only SHA-256 is used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HashAlg {
    /// SHA-256 bank.
    Sha256,
}

/// TPM evidence from Google's vTPM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TpmEvidence {
    /// The AK public area: marshalled TPMT_PUBLIC (no TPM2B size prefix).
    /// rd binds `SHA-256` of exactly these bytes.
    pub ak_public_b64: Base64Bytes,
    /// AK certificate (DER) from NV [`GCE_AK_CERT_NV_INDEX_RSA`].
    pub ak_cert_der_b64: Base64Bytes,
    /// Intermediate certificates (DER) the CVM could provide, if any.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ak_intermediates_der_b64: Vec<Base64Bytes>,
    /// TPM2_Quote output: marshalled TPMS_ATTEST (no TPM2B size prefix).
    pub quote_attest_b64: Base64Bytes,
    /// TPM2_Quote signature: marshalled TPMT_SIGNATURE.
    pub quote_signature_b64: Base64Bytes,
    /// PCR bank of `pcrs`.
    pub pcr_bank: HashAlg,
    /// PCR values for [`crate::QUOTED_PCRS`], read in the same locked
    /// section as the quote. The verifier trusts them only after checking
    /// them against the signed PCR digest.
    pub pcrs: BTreeMap<u8, Digest32>,
    /// Raw TCG event log, if collected (not appraised in v0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_log_b64: Option<Base64Bytes>,
}

/// SEV-SNP evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnpEvidence {
    /// The raw attestation report ([`SNP_REPORT_LEN`] bytes) with
    /// `REPORT_DATA = rd`.
    pub report_b64: Base64Bytes,
    /// The VMPL requested for the report.
    pub vmpl: u32,
    /// Raw certificate table from an extended report, if a producer
    /// included one. attestd never does (it requests a plain report; the
    /// verifier gets the VCEK from AMD KDS); verifiers treat a table only
    /// as one VCEK candidate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_table_b64: Option<Base64Bytes>,
    /// VCEK certificate (DER) taken from the certificate table, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vcek_der_b64: Option<Base64Bytes>,
}

/// Intel TDX evidence (gcp-tdx).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TdxEvidence {
    /// The TDX quote with `REPORTDATA = rd`, at most [`MAX_TDX_QUOTE_LEN`]
    /// bytes: the configfs-tsm `outblob` cut to the quote's declared length
    /// (`0x27C + signature data length`) after checking that the bytes after
    /// it are zero padding. qd hashes exactly these bytes.
    pub quote_b64: Base64Bytes,
    /// The TD firmware's CC event log, if collected and asked for: the used
    /// part of the ACPI CCEL log area, from the Spec ID event to the end of
    /// the last event, without the `0xFF` filler
    /// ([`crate::ccel::used_len`]); 1..=[`MAX_CCEL_BYTES`] bytes. It is
    /// neither bound into rd nor hashed into qd: it is authenticated only
    /// by replaying it to the quote's RTMRs ([`crate::ccel::Ccel::replay`]),
    /// so a stripped or substituted log can never make an RTMR check pass.
    /// The endpoint sends it only when the request sets
    /// [`crate::endpoint_api::EvidenceRequest::include_ccel`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ccel_b64: Option<Base64Bytes>,
}

/// Software-signed stand-in for TPM + SNP evidence (mock platform only).
///
/// Construction, mirroring gcp-snp: rd binds `SHA-256(signer_pubkey)` in the
/// AK slot; `report = mock_report_bytes(rd)`; `qd = compute_qd(rd, report)`;
/// the signer signs `mock_quote_message(qd, pcrs)` with Ed25519.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MockEvidence {
    /// Raw 32-byte Ed25519 public key of the mock signer.
    pub signer_pubkey_b64: Base64Bytes,
    /// [`crate::binding::mock_report_bytes`] of rd.
    pub report_b64: Base64Bytes,
    /// Software PCR values for [`crate::QUOTED_PCRS`].
    pub pcrs: BTreeMap<u8, Digest32>,
    /// [`crate::binding::compute_qd`] of rd and the report.
    pub qd: Digest32,
    /// Ed25519 signature over [`crate::binding::mock_quote_message`].
    pub signature_b64: Base64Bytes,
}

/// Everything a verifier needs from the machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceBundle {
    /// Format version, [`EVIDENCE_VERSION`].
    pub version: u32,
    /// Platform that produced the evidence.
    pub platform: Platform,
    /// The nonce attestd bound (echoed; the verifier uses its own copy).
    pub nonce_b64: Base64Bytes,
    /// Kernel boot ID.
    pub boot_id: BootId,
    /// SHA-256 of the endpoint TLS SPKI the evidence is bound to.
    pub endpoint_spki_sha256: Digest32,
    /// State read at evidence time.
    pub live: LiveState,
    /// All ledger events of this boot, in order.
    pub ledger: Vec<LedgerEvent>,
    /// rd as computed by attestd.
    pub rd: Digest64,
    /// vTPM evidence (gcp-snp, gcp-tdx).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tpm: Option<TpmEvidence>,
    /// SNP evidence (gcp-snp).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snp: Option<SnpEvidence>,
    /// TDX evidence (gcp-tdx).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tdx: Option<TdxEvidence>,
    /// Mock evidence (mock).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mock: Option<MockEvidence>,
}

impl EvidenceBundle {
    /// Checks the version, that exactly the platform's sections are
    /// present (every other platform's section is absent), that an event
    /// log is at most [`MAX_EVENT_LOG_BYTES`], that a TDX quote is
    /// 1..=[`MAX_TDX_QUOTE_LEN`] bytes and that a CC event log is
    /// 1..=[`MAX_CCEL_BYTES`] bytes. The CC event log is parsed by its
    /// appraiser ([`crate::ccel::parse`]), not here.
    pub fn check_shape(&self) -> Result<()> {
        if self.version != EVIDENCE_VERSION {
            return Err(ProtocolError::Invalid {
                what: "evidence bundle",
                reason: format!("unsupported version {}", self.version),
            });
        }
        let (tpm, snp, tdx, mock) = (
            self.tpm.is_some(),
            self.snp.is_some(),
            self.tdx.is_some(),
            self.mock.is_some(),
        );
        let ok = match self.platform {
            Platform::GcpSnp => tpm && snp && !tdx && !mock,
            Platform::GcpTdx => tpm && tdx && !snp && !mock,
            Platform::Mock => mock && !tpm && !snp && !tdx,
        };
        if !ok {
            return Err(ProtocolError::Invalid {
                what: "evidence bundle",
                reason: format!("sections do not match platform {}", self.platform),
            });
        }
        if let Some(log) = self.tpm.as_ref().and_then(|t| t.event_log_b64.as_ref())
            && log.len() > MAX_EVENT_LOG_BYTES
        {
            return Err(ProtocolError::SizeLimit {
                what: "event log",
                actual: log.len(),
                limit: MAX_EVENT_LOG_BYTES,
            });
        }
        if let Some(tdx) = &self.tdx {
            if tdx.quote_b64.is_empty() {
                return Err(ProtocolError::Invalid {
                    what: "evidence bundle",
                    reason: "empty TDX quote".into(),
                });
            }
            if tdx.quote_b64.len() > MAX_TDX_QUOTE_LEN {
                return Err(ProtocolError::SizeLimit {
                    what: "TDX quote",
                    actual: tdx.quote_b64.len(),
                    limit: MAX_TDX_QUOTE_LEN,
                });
            }
            if let Some(ccel) = &tdx.ccel_b64 {
                if ccel.is_empty() {
                    return Err(ProtocolError::Invalid {
                        what: "evidence bundle",
                        reason: "empty CC event log".into(),
                    });
                }
                if ccel.len() > MAX_CCEL_BYTES {
                    return Err(ProtocolError::SizeLimit {
                        what: "CC event log",
                        actual: ccel.len(),
                        limit: MAX_CCEL_BYTES,
                    });
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::live::LiveUnits;

    fn mock_bundle() -> EvidenceBundle {
        EvidenceBundle {
            version: EVIDENCE_VERSION,
            platform: Platform::Mock,
            nonce_b64: Base64Bytes(vec![0; 32]),
            boot_id: BootId::ZERO,
            endpoint_spki_sha256: Digest32::ZERO,
            live: LiveState {
                containers: vec![],
                units: LiveUnits {
                    dockerd: String::new(),
                    openshell_gateway: String::new(),
                    vopenshell_guest: String::new(),
                },
            },
            ledger: vec![],
            rd: Digest64::ZERO,
            tpm: None,
            snp: None,
            tdx: None,
            mock: Some(MockEvidence {
                signer_pubkey_b64: Base64Bytes(vec![1; 32]),
                report_b64: Base64Bytes(vec![2; 10]),
                pcrs: BTreeMap::new(),
                qd: Digest32::ZERO,
                signature_b64: Base64Bytes(vec![3; 64]),
            }),
        }
    }

    fn tpm_section(log: Option<usize>) -> TpmEvidence {
        TpmEvidence {
            ak_public_b64: Base64Bytes(vec![0; 300]),
            ak_cert_der_b64: Base64Bytes(vec![0; 1500]),
            ak_intermediates_der_b64: vec![],
            quote_attest_b64: Base64Bytes(vec![0; 150]),
            quote_signature_b64: Base64Bytes(vec![0; 262]),
            pcr_bank: HashAlg::Sha256,
            pcrs: BTreeMap::new(),
            event_log_b64: log.map(|n| Base64Bytes(vec![0; n])),
        }
    }

    fn snp_section() -> SnpEvidence {
        SnpEvidence {
            report_b64: Base64Bytes(vec![0; SNP_REPORT_LEN]),
            vmpl: 0,
            cert_table_b64: None,
            vcek_der_b64: None,
        }
    }

    fn tdx_section(len: usize) -> TdxEvidence {
        TdxEvidence {
            quote_b64: Base64Bytes(vec![0; len]),
            ccel_b64: None,
        }
    }

    fn snp_bundle() -> EvidenceBundle {
        EvidenceBundle {
            platform: Platform::GcpSnp,
            tpm: Some(tpm_section(None)),
            snp: Some(snp_section()),
            mock: None,
            ..mock_bundle()
        }
    }

    fn tdx_bundle() -> EvidenceBundle {
        EvidenceBundle {
            platform: Platform::GcpTdx,
            tpm: Some(tpm_section(None)),
            tdx: Some(tdx_section(6173)),
            mock: None,
            ..mock_bundle()
        }
    }

    /// Every platform accepts exactly its own sections: each combination
    /// of the four optional sections passes for at most one platform.
    #[test]
    fn platform_sections_are_mutually_exclusive() {
        let mock = mock_bundle().mock;
        let tpm = Some(tpm_section(None));
        let snp = Some(snp_section());
        let tdx = Some(tdx_section(100));
        for bits in 0u8..16 {
            for platform in Platform::ALL {
                let b = EvidenceBundle {
                    platform,
                    tpm: if bits & 1 != 0 { tpm.clone() } else { None },
                    snp: if bits & 2 != 0 { snp.clone() } else { None },
                    tdx: if bits & 4 != 0 { tdx.clone() } else { None },
                    mock: if bits & 8 != 0 { mock.clone() } else { None },
                    ..mock_bundle()
                };
                let expected = match platform {
                    Platform::GcpSnp => bits == 0b0011,
                    Platform::GcpTdx => bits == 0b0101,
                    Platform::Mock => bits == 0b1000,
                };
                assert_eq!(
                    b.check_shape().is_ok(),
                    expected,
                    "{platform} with sections {bits:04b}"
                );
            }
        }
    }

    #[test]
    fn tdx_shape_and_quote_bound() {
        let b = tdx_bundle();
        b.check_shape().unwrap();
        let json = serde_json::to_string(&b).unwrap();
        assert!(json.contains("\"tdx\":{\"quote_b64\":"));
        assert!(!json.contains("\"snp\""));
        assert!(!json.contains("\"mock\""));
        let back: EvidenceBundle = serde_json::from_str(&json).unwrap();
        assert_eq!(back, b);
        for (len, ok) in [
            (0, false),
            (1, true),
            (MAX_TDX_QUOTE_LEN, true),
            (MAX_TDX_QUOTE_LEN + 1, false),
        ] {
            let mut b = tdx_bundle();
            b.tdx = Some(tdx_section(len));
            assert_eq!(b.check_shape().is_ok(), ok, "quote of {len} bytes");
        }
        // The event log bound applies on gcp-tdx too.
        let mut b = tdx_bundle();
        b.tpm = Some(tpm_section(Some(MAX_EVENT_LOG_BYTES + 1)));
        assert!(b.check_shape().is_err());
        // Unknown fields in the TDX section are refused (the ACPI table
        // itself is checked by attestd and never carried).
        let mut v = serde_json::to_value(tdx_bundle()).unwrap();
        v["tdx"]["ccel_table_b64"] = serde_json::json!("AAAA");
        assert!(serde_json::from_value::<EvidenceBundle>(v).is_err());
    }

    /// A gcp-tdx bundle may carry a CC event log of 1..=MAX_CCEL_BYTES
    /// bytes, after the quote on the wire. A bundle without one encodes
    /// exactly as before the field existed; an explicit `null` is a second
    /// encoding of that bundle and is refused by the typed parse.
    #[test]
    fn tdx_ccel_is_optional_and_bounded() {
        use crate::canonical::from_typed_json_slice;
        let with = |len: usize| {
            let mut b = tdx_bundle();
            b.tdx.as_mut().unwrap().ccel_b64 = Some(Base64Bytes(vec![0xa5; len]));
            b
        };
        let b = with(43_347);
        b.check_shape().unwrap();
        let json = serde_json::to_vec(&b).unwrap();
        let text = String::from_utf8(json.clone()).unwrap();
        let quote_at = text.find("\"tdx\":{\"quote_b64\":").unwrap();
        let ccel_at = text.find(",\"ccel_b64\":\"paWl").unwrap();
        assert!(quote_at < ccel_at, "{quote_at} {ccel_at}");
        assert_eq!(from_typed_json_slice::<EvidenceBundle>(&json).unwrap(), b);
        // Without a log: no key at all.
        let plain = serde_json::to_string(&tdx_bundle()).unwrap();
        assert!(!plain.contains("ccel"), "{plain}");
        // Explicit null: serde reads it as absent, the typed parse refuses
        // it; an empty or oversized log fails the shape check.
        let mut v = serde_json::to_value(tdx_bundle()).unwrap();
        v["tdx"]["ccel_b64"] = serde_json::Value::Null;
        let null = serde_json::to_vec(&v).unwrap();
        assert!(from_typed_json_slice::<EvidenceBundle>(&null).is_err());
        for (len, ok) in [
            (0, false),
            (1, true),
            (MAX_CCEL_BYTES, true),
            (MAX_CCEL_BYTES + 1, false),
        ] {
            assert_eq!(with(len).check_shape().is_ok(), ok, "CCEL of {len} bytes");
        }
        let e = with(0).check_shape().unwrap_err().to_string();
        assert!(e.contains("empty CC event log"), "{e}");
        let e = with(MAX_CCEL_BYTES + 1)
            .check_shape()
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("CC event log is 262145 bytes, limit is 262144"),
            "{e}"
        );
        // Not base64: refused while parsing.
        let mut v = serde_json::to_value(tdx_bundle()).unwrap();
        v["tdx"]["ccel_b64"] = serde_json::json!("not base64!");
        assert!(serde_json::from_value::<EvidenceBundle>(v).is_err());
    }

    /// gcp-snp and mock bundles serialize without a `tdx` key, exactly as
    /// before gcp-tdx existed.
    #[test]
    fn snp_and_mock_bundles_have_no_tdx_key() {
        for b in [snp_bundle(), mock_bundle()] {
            b.check_shape().unwrap();
            let json = serde_json::to_string(&b).unwrap();
            assert!(!json.contains("tdx"), "{json}");
        }
    }

    #[test]
    fn shape_checks() {
        let b = mock_bundle();
        b.check_shape().unwrap();
        let json = serde_json::to_string(&b).unwrap();
        assert!(!json.contains("\"tpm\""));
        let back: EvidenceBundle = serde_json::from_str(&json).unwrap();
        assert_eq!(back, b);

        let mut wrong = b.clone();
        wrong.platform = Platform::GcpSnp;
        assert!(wrong.check_shape().is_err());
        for version in [1, EVIDENCE_VERSION + 1] {
            let mut wrong = b.clone();
            wrong.version = version;
            assert!(wrong.check_shape().is_err(), "{version}");
        }
        let mut both = b;
        both.snp = Some(SnpEvidence {
            report_b64: Base64Bytes(vec![0; SNP_REPORT_LEN]),
            vmpl: 0,
            cert_table_b64: None,
            vcek_der_b64: None,
        });
        assert!(both.check_shape().is_err());
    }

    #[test]
    fn event_log_bound() {
        let mut b = snp_bundle();
        let tpm = tpm_section;
        b.tpm = Some(tpm(Some(MAX_EVENT_LOG_BYTES)));
        b.check_shape().unwrap();
        b.tpm = Some(tpm(Some(MAX_EVENT_LOG_BYTES + 1)));
        assert!(b.check_shape().is_err());
        b.tpm = Some(tpm(None));
        b.check_shape().unwrap();
    }

    /// The largest evidence reply fits attestd's line limit and the client's
    /// evidence limit: the whole ledger at its byte cap with the per-event
    /// framing, a maximal FAULT, the largest event log, the largest TDX
    /// quote with the largest CC event log, the other platform evidence and
    /// `live` with every container a boot can have.
    #[test]
    fn worst_case_evidence_fits_the_transport() {
        use crate::attestd_api::MAX_LINE_BYTES;
        use crate::events::MAX_FAULT_REASON_BYTES;
        use crate::ledger::{MAX_LEDGER_BYTES, MAX_LEDGER_EVENTS};
        let b64 = |n: usize| n.div_ceil(3) * 4;
        // {"body":..,"digest":"<64>","kind":"GATEWAY_READY","seq":<20>} plus a comma.
        let event_framing = 160;
        // A FAULT reason of control characters escapes to six bytes each.
        let fault = 6 * MAX_FAULT_REASON_BYTES + 64;
        let ledger = MAX_LEDGER_BYTES + MAX_LEDGER_EVENTS * event_framing + fault;
        // The sandbox's workload and supervisor.
        let containers = 2;
        let live = containers * 1024 + 512;
        // AK public, AK certificate and intermediates, quote, signature,
        // PCRs, the largest hardware evidence of any platform (the SNP
        // report, or the TDX quote with the largest CC event log) and the
        // bundle's own fields, generously.
        let hw_report = b64(SNP_REPORT_LEN).max(b64(MAX_TDX_QUOTE_LEN) + b64(MAX_CCEL_BYTES));
        let platform = b64(MAX_EVENT_LOG_BYTES) + hw_report + 64 * 1024;
        let reply = ledger + live + platform + 1024;
        assert!(reply <= MAX_LINE_BYTES, "{reply} > {MAX_LINE_BYTES}");
        // The CC event log takes 349,528 of the 557,840 bytes that were
        // left (3,985,992 of 4 MiB when it was added).
        assert_eq!(b64(MAX_CCEL_BYTES), 349_528);
        // The client reads the bundle with an 8 MiB limit.
        assert!(reply <= 8 * 1024 * 1024);
    }

    #[test]
    fn unknown_fields_rejected() {
        let mut v = serde_json::to_value(mock_bundle()).unwrap();
        v.as_object_mut()
            .unwrap()
            .insert("extra".into(), serde_json::json!(true));
        assert!(serde_json::from_value::<EvidenceBundle>(v).is_err());
    }
}
