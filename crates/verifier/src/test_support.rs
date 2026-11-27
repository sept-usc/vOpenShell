// SPDX-License-Identifier: Apache-2.0

//! Test support: deterministic signers that produce synthetic evidence.
//!
//! Compiled for this crate's tests and, for other crates, only with the
//! cargo feature `mock-signer`. Nothing here is consulted by [`crate::appraise()`]:
//! synthetic evidence verifies only against the test anchors returned by
//! [`TestPki::anchors`] (gcp-snp format), [`TestPki::tdx_anchors`] (gcp-tdx
//! format) or under `allow_mock` (mock platform). No key material is stored anywhere: every key is derived at
//! run time from a public label, so it is obviously not a secret.
//!
//! - [`MockSigner`]: the mock platform's Ed25519 signer
//!   (`vopenshell_protocol::MockEvidence`), with the synthetic PCR values the
//!   mock attestd uses.
//! - [`TestPki`]: a test AMD chain (ARK -> ASK -> VCEK with a fixed P-384
//!   key) and a test Google chain (root -> intermediate -> RSA AK) that
//!   sign SEV-SNP reports and TPM quotes in the real gcp-snp formats.
//! - [`TdxTestPki`]: a test Intel PKI (a test "Intel SGX Root CA", PCK
//!   Platform CA, PCK leaf with the SGX extension, TCB signing certificate,
//!   CRLs, QE attestation key) that signs version 4 TDX quotes and Intel's
//!   TCB info and QE identity in the real gcp-tdx formats.
//! - [`Fixture`]: a complete, consistent bundle (ledger, live state,
//!   platform evidence) plus the manifest, request context, anchors,
//!   collateral and policy that appraise it, for every platform, every
//!   access mode, both stages and several deployments ([`Deployment`]: an
//!   uploaded image, with or without a provider, the sandbox's
//!   policy, routes and interactive declaration). Every fixture ledger is
//!   built through [`LedgerTracker`], so it satisfies the ledger rules;
//!   [`FixtureFile`] is its JSON form under
//!   `crates/verifier/tests/fixtures/mock/`.
//! - [`TdBoot`]: a synthetic TD boot (the CC event log Google's TDVF,
//!   the UEFI boot path and systemd-stub would write) and the release
//!   manifest's RTMR references for it ([`td_boot_reference`]);
//!   [`Fixture::with_tdx_rtmrs`] gives a gcp-tdx fixture its RTMRs,
//!   MROWNER and CC event log, and [`TdxQuoteOverrides`] keeps them through
//!   every later [`Fixture::resign`].

use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::OnceLock;
use std::time::Duration;

use der::asn1::{BitString, OctetString, UtcTime};
use der::{Any, Decode, Encode};
use rsa::RsaPrivateKey;
use rsa::rand_core::{CryptoRng, RngCore};
use rsa::traits::PublicKeyParts;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256, Sha384, Sha512};
use signature::{RandomizedSigner, SignatureEncoding, Signer};
use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use vopenshell_protocol::binding::{RdInput, mock_quote_message, mock_report_bytes};
use vopenshell_protocol::canonical::canonical_bytes;
use vopenshell_protocol::common::{DEPLOY_REQUEST_VERSION, EVIDENCE_VERSION};
use vopenshell_protocol::deploy::{format_sha256_ref, parse_sha256_ref, provider_rule_key};
use vopenshell_protocol::events::{
    AdmissionTuple, AdmitBody, CLOSED_DESTROYED, ClosedBody, EndpointKeyBody, EventBody, FaultBody,
    GatewayReadyBody, GenesisBody, ImageBody, MountSummary, OwnerKeyBody, ReadbackBody,
    SandboxReadback, ServiceReadback, WorkloadProjection,
};
use vopenshell_protocol::live::UNKNOWN_IMAGE_ID;
use vopenshell_protocol::{
    AccessMode, Base64Bytes, BootId, ClaimStatus, ClaimTree, ClaimTreeVersion, ContainerRole,
    DeployRequest, Digest32, Digest64, EventKind, EvidenceBundle, HashAlg, ImageSource, LEDGER_PCR,
    LedgerEvent, LedgerTracker, LiveContainer, LiveState, LiveUnits, MockEvidence, Platform,
    ProviderRef, QUOTED_PCRS, ReleaseManifest, SandboxSpec, ServiceSpec, SnpEvidence, TcbVersion,
    TdxEvidence, TdxReference, TpmEvidence, Verdict, Writer, compute_qd, compute_rd,
    deploy_signing_message, event_digest, pcr_extend, sha256,
};
use vopenshell_protocol::{Digest48, GceInstance, Rtmr0Reference, TdxHostReference, ccel};
use x509_cert::Certificate;
use x509_cert::TbsCertificate;
use x509_cert::certificate::Version;
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage, KeyUsages};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::time::{Time, Validity};

use crate::anchors::{AmdChain, AmdProduct, TrustAnchors};
use crate::evidence::snp::vcek_oid;
use crate::evidence::tpm;
use crate::input::{
    AppraisalInput, Collateral, LocalPolicy, RequestContext, SignedJson, Stage, TdxCollateral,
};
use crate::record::{AnchorsRecord, CollateralRecord, PolicyRecord, RequestRecord};
use crate::x509::oid;

/// The fixed "now" of every fixture: 2026-10-06T00:00:00Z.
pub const TEST_NOW: u64 = 1_791_244_800;

/// `SHA-256("vopenshell.test." || label)`, the seed of every test key.
pub fn label_seed(label: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"vopenshell.test.");
    h.update(label.as_bytes());
    h.finalize().into()
}

/// A deterministic byte stream (SHA-256 in counter mode over a label).
/// For deriving test keys and PSS salts reproducibly; never for real keys.
#[derive(Debug, Clone)]
pub struct DetRng {
    seed: [u8; 32],
    counter: u64,
    buf: [u8; 32],
    pos: usize,
}

impl DetRng {
    /// A stream for `label`.
    pub fn new(label: &str) -> Self {
        Self {
            seed: label_seed(label),
            counter: 0,
            buf: [0; 32],
            pos: 32,
        }
    }
}

impl RngCore for DetRng {
    fn next_u32(&mut self) -> u32 {
        rsa::rand_core::impls::next_u32_via_fill(self)
    }

    fn next_u64(&mut self) -> u64 {
        rsa::rand_core::impls::next_u64_via_fill(self)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for b in dest {
            if self.pos == 32 {
                let mut h = Sha256::new();
                h.update(self.seed);
                h.update(self.counter.to_be_bytes());
                self.buf = h.finalize().into();
                self.counter += 1;
                self.pos = 0;
            }
            *b = self.buf[self.pos];
            self.pos += 1;
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rsa::rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for DetRng {}

/// The synthetic value of PCR `index` on the mock platform:
/// `SHA-256("vopenshell.mock.pcr" || [index])` (the mock attestd uses the
/// same values, so golden-PCR checks can be exercised).
pub fn synthetic_pcr(index: u8) -> Digest32 {
    let mut v = b"vopenshell.mock.pcr".to_vec();
    v.push(index);
    sha256(&v)
}

/// [`QUOTED_PCRS`] with synthetic values and PCR 8 = `ledger_head`.
pub fn synthetic_pcrs(ledger_head: &Digest32) -> BTreeMap<u8, Digest32> {
    QUOTED_PCRS
        .iter()
        .map(|&i| {
            (
                i,
                if i == LEDGER_PCR {
                    *ledger_head
                } else {
                    synthetic_pcr(i)
                },
            )
        })
        .collect()
}

/// The mock platform's software signer (Ed25519).
#[derive(Debug, Clone)]
pub struct MockSigner {
    key: ed25519_dalek::SigningKey,
}

impl MockSigner {
    /// The fixed test signer (seed [`label_seed`]`("mock-signer")`).
    pub fn fixed() -> Self {
        Self::from_seed(label_seed("mock-signer"))
    }

    /// A signer from a 32-byte seed (attestd generates one per run).
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            key: ed25519_dalek::SigningKey::from_bytes(&seed),
        }
    }

    /// The raw public key (bound into rd in the AK slot).
    pub fn public_key(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    /// Produces mock evidence for `rd`: `report = mock_report_bytes(rd)`,
    /// `qd = compute_qd(rd, report)`, and an Ed25519 signature over
    /// `mock_quote_message(qd, pcrs)`. `pcrs` must cover exactly
    /// [`QUOTED_PCRS`].
    pub fn sign(
        &self,
        rd: &Digest64,
        pcrs: &BTreeMap<u8, Digest32>,
    ) -> vopenshell_protocol::Result<MockEvidence> {
        let report = mock_report_bytes(rd);
        let qd = compute_qd(rd, &report);
        let msg = mock_quote_message(&qd, pcrs)?;
        let sig = self.key.sign(&msg);
        Ok(MockEvidence {
            signer_pubkey_b64: Base64Bytes(self.public_key().to_vec()),
            report_b64: Base64Bytes(report),
            pcrs: pcrs.clone(),
            qd,
            signature_b64: Base64Bytes(sig.to_bytes().to_vec()),
        })
    }
}

/// The fixed test owner key (seed [`label_seed`]`("owner")`).
pub fn test_owner_key() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&label_seed("owner"))
}

/// Signs a deploy request with an owner key (`deploy_signing_message`).
pub fn sign_deploy(key: &ed25519_dalek::SigningKey, request: &DeployRequest) -> Base64Bytes {
    let msg = deploy_signing_message(request).expect("valid request");
    Base64Bytes(key.sign(&msg).to_bytes().to_vec())
}

// ---------------------------------------------------------------------------
// DER helpers for synthetic structures.

fn der_len(n: usize) -> Vec<u8> {
    if n < 0x80 {
        vec![n as u8]
    } else {
        let bytes: Vec<u8> = n
            .to_be_bytes()
            .into_iter()
            .skip_while(|b| *b == 0)
            .collect();
        let mut v = vec![0x80 | bytes.len() as u8];
        v.extend(bytes);
        v
    }
}

fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    v.extend(der_len(value.len()));
    v.extend_from_slice(value);
    v
}

fn der_uint(v: u64) -> Vec<u8> {
    let mut bytes: Vec<u8> = v
        .to_be_bytes()
        .into_iter()
        .skip_while(|b| *b == 0)
        .collect();
    if bytes.is_empty() || bytes[0] & 0x80 != 0 {
        bytes.insert(0, 0);
    }
    tlv(0x02, &bytes)
}

fn der_bool(b: bool) -> Vec<u8> {
    tlv(0x01, &[if b { 0xff } else { 0 }])
}

/// RSASSA-PSS-params exactly as in AMD's certificates (SHA-384, MGF1
/// SHA-384, salt 48, explicit trailer field 1).
const AMD_PSS_PARAMS: &str = "3039a00f300d06096086480165030402020500a11c301a06092a864886f70d010108300d06096086480165030402020500a203020130a303020101";

fn alg_pss_sha384() -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid: oid::RSASSA_PSS,
        parameters: Some(Any::from_der(&hex::decode(AMD_PSS_PARAMS).expect("hex")).expect("der")),
    }
}

/// RSASSA-PSS with SHA-256 (MGF1 SHA-256, salt 32): a PSS algorithm AMD
/// does not use.
fn alg_pss_sha256() -> AlgorithmIdentifierOwned {
    let params = AMD_PSS_PARAMS
        .replace("6086480165030402020500", "6086480165030402010500")
        .replace("a203020130", "a203020120");
    AlgorithmIdentifierOwned {
        oid: oid::RSASSA_PSS,
        parameters: Some(Any::from_der(&hex::decode(params).expect("hex")).expect("der")),
    }
}

fn alg_sha384_rsa() -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid: oid::SHA384_WITH_RSA,
        parameters: Some(Any::null()),
    }
}

fn alg_sha256_rsa() -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid: oid::SHA256_WITH_RSA,
        parameters: Some(Any::null()),
    }
}

fn rsa_spki(key: &RsaPrivateKey) -> SubjectPublicKeyInfoOwned {
    use rsa::pkcs8::EncodePublicKey;
    let doc = key
        .to_public_key()
        .to_public_key_der()
        .expect("RSA public key DER");
    SubjectPublicKeyInfoOwned::from_der(doc.as_bytes()).expect("SPKI")
}

fn p384_spki(key: &p384::ecdsa::SigningKey) -> SubjectPublicKeyInfoOwned {
    use p384::pkcs8::EncodePublicKey;
    let doc = key
        .verifying_key()
        .to_public_key_der()
        .expect("P-384 public key DER");
    SubjectPublicKeyInfoOwned::from_der(doc.as_bytes()).expect("SPKI")
}

fn ext(id: &str, critical: bool, value: Vec<u8>) -> Extension {
    Extension {
        extn_id: const_oid::ObjectIdentifier::new_unwrap(id),
        critical,
        extn_value: OctetString::new(value).expect("octet string"),
    }
}

fn ca_exts(path_len: Option<u8>) -> Vec<Extension> {
    vec![
        ext(
            "2.5.29.19",
            true,
            BasicConstraints {
                ca: true,
                path_len_constraint: path_len,
            }
            .to_der()
            .expect("bc"),
        ),
        ext(
            "2.5.29.15",
            true,
            KeyUsage(KeyUsages::KeyCertSign | KeyUsages::CRLSign)
                .to_der()
                .expect("ku"),
        ),
    ]
}

fn utc(secs: u64) -> Time {
    Time::UtcTime(UtcTime::from_unix_duration(Duration::from_secs(secs)).expect("UTCTime"))
}

#[allow(clippy::too_many_arguments)]
fn build_cert(
    subject: &str,
    issuer: &str,
    serial: u8,
    spki: SubjectPublicKeyInfoOwned,
    extensions: Vec<Extension>,
    not_after: u64,
    alg: AlgorithmIdentifierOwned,
    sign: &dyn Fn(&[u8]) -> Vec<u8>,
) -> Vec<u8> {
    let tbs = TbsCertificate {
        version: Version::V3,
        serial_number: SerialNumber::new(&[serial]).expect("serial"),
        signature: alg.clone(),
        issuer: Name::from_str(issuer).expect("issuer"),
        validity: Validity {
            not_before: utc(1_577_836_800), // 2020-01-01
            not_after: utc(not_after),
        },
        subject: Name::from_str(subject).expect("subject"),
        subject_public_key_info: spki,
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: Some(extensions),
    };
    let tbs_der = tbs.to_der().expect("tbs");
    let sig = sign(&tbs_der);
    Certificate {
        tbs_certificate: tbs,
        signature_algorithm: alg,
        signature: BitString::from_bytes(&sig).expect("bit string"),
    }
    .to_der()
    .expect("certificate")
}

fn pss_signer(key: &RsaPrivateKey, label: &'static str) -> impl Fn(&[u8]) -> Vec<u8> {
    let sk = rsa::pss::SigningKey::<Sha384>::new_with_salt_len(key.clone(), 48);
    move |msg: &[u8]| sk.sign_with_rng(&mut DetRng::new(label), msg).to_vec()
}

fn pkcs1_signer(key: &RsaPrivateKey) -> impl Fn(&[u8]) -> Vec<u8> {
    let sk = rsa::pkcs1v15::SigningKey::<Sha256>::new(key.clone());
    move |msg: &[u8]| sk.sign(msg).to_vec()
}

fn pkcs1_sha384_signer(key: &RsaPrivateKey) -> impl Fn(&[u8]) -> Vec<u8> {
    let sk = rsa::pkcs1v15::SigningKey::<Sha384>::new(key.clone());
    move |msg: &[u8]| sk.sign(msg).to_vec()
}

fn pss_sha256_signer(key: &RsaPrivateKey, label: &'static str) -> impl Fn(&[u8]) -> Vec<u8> {
    let sk = rsa::pss::SigningKey::<Sha256>::new_with_salt_len(key.clone(), 32);
    move |msg: &[u8]| sk.sign_with_rng(&mut DetRng::new(label), msg).to_vec()
}

/// The marshalled TPMT_PUBLIC of an RSA-2048 restricted signing key with
/// Google's AK template attributes.
fn rsa_ak_tpmt_public(key: &RsaPrivateKey) -> Vec<u8> {
    let n = key.n().to_bytes_be();
    let mut t = Vec::new();
    t.extend_from_slice(&tpm::TPM_ALG_RSA.to_be_bytes());
    t.extend_from_slice(&tpm::TPM_ALG_SHA256.to_be_bytes());
    t.extend_from_slice(&0x0005_0072u32.to_be_bytes());
    t.extend_from_slice(&0u16.to_be_bytes());
    t.extend_from_slice(&tpm::TPM_ALG_NULL.to_be_bytes());
    t.extend_from_slice(&tpm::TPM_ALG_RSASSA.to_be_bytes());
    t.extend_from_slice(&tpm::TPM_ALG_SHA256.to_be_bytes());
    t.extend_from_slice(&((n.len() * 8) as u16).to_be_bytes());
    t.extend_from_slice(&0u32.to_be_bytes());
    t.extend_from_slice(&(n.len() as u16).to_be_bytes());
    t.extend_from_slice(&n);
    t
}

/// Marshals a TPMS_ATTEST quote over `pcrs` (SHA-256 bank) with
/// `qualifiedSigner = name` and `extraData = qd`.
pub fn build_attest(name: &[u8], qd: &Digest32, pcrs: &BTreeMap<u8, Digest32>) -> Vec<u8> {
    let mut a = Vec::new();
    a.extend_from_slice(&tpm::TPM_GENERATED_VALUE.to_be_bytes());
    a.extend_from_slice(&tpm::TPM_ST_ATTEST_QUOTE.to_be_bytes());
    a.extend_from_slice(&(name.len() as u16).to_be_bytes());
    a.extend_from_slice(name);
    a.extend_from_slice(&32u16.to_be_bytes());
    a.extend_from_slice(&qd.0);
    a.extend_from_slice(&123_456_789u64.to_be_bytes()); // clock
    a.extend_from_slice(&1u32.to_be_bytes()); // resetCount
    a.extend_from_slice(&0u32.to_be_bytes()); // restartCount
    a.push(1); // safe
    a.extend_from_slice(&0x2023_0530_0018_0016u64.to_be_bytes()); // firmwareVersion
    a.extend_from_slice(&1u32.to_be_bytes());
    a.extend_from_slice(&tpm::TPM_ALG_SHA256.to_be_bytes());
    a.push(3);
    let mut mask = [0u8; 3];
    for i in pcrs.keys() {
        mask[(*i / 8) as usize] |= 1 << (i % 8);
    }
    a.extend_from_slice(&mask);
    let mut concat = Vec::new();
    for v in pcrs.values() {
        concat.extend_from_slice(&v.0);
    }
    a.extend_from_slice(&32u16.to_be_bytes());
    a.extend_from_slice(&sha256(&concat).0);
    a
}

/// A test PKI that signs gcp-snp-format evidence. Its anchors are not the
/// built-in ones, so nothing it signs passes with [`TrustAnchors::builtin`].
pub struct TestPki {
    /// Test ARK (self-signed, RSASSA-PSS SHA-384).
    pub ark_der: Vec<u8>,
    /// Test ASK (signed by the test ARK).
    pub ask_der: Vec<u8>,
    /// Test VCEK (P-384, signed by the test ASK) for [`TestPki::chip_id`]
    /// at [`TestPki::reported_tcb`].
    pub vcek_der: Vec<u8>,
    /// The same VCEK key and extensions in a certificate that also claims
    /// to be a CA (basicConstraints `cA` true), signed by the test ASK.
    pub vcek_ca_der: Vec<u8>,
    /// The VCEK of [`TestPki::vcek_der`] signed by the test ASK with
    /// RSASSA-PKCS1-v1_5 SHA-384 and with RSASSA-PSS SHA-256: valid
    /// signatures in algorithms AMD does not use.
    pub vcek_other_alg_der: [Vec<u8>; 2],
    /// The test ASK signed by the test ARK with RSASSA-PKCS1-v1_5 SHA-384
    /// (same name and key, so the VCEK chains through it).
    pub ask_pkcs1_der: Vec<u8>,
    /// CHIP_ID the VCEK is issued for.
    pub chip_id: [u8; 64],
    /// REPORTED_TCB the VCEK is issued for (Milan layout).
    pub reported_tcb: [u8; 8],
    vcek_key: p384::ecdsa::SigningKey,
    /// Test Google EK/AK root.
    pub google_root_der: Vec<u8>,
    /// Test Google EK/AK intermediate.
    pub google_intermediate_der: Vec<u8>,
    /// AK certificate (with a production instance identity).
    pub ak_cert_der: Vec<u8>,
    /// The AK's TPMT_PUBLIC.
    pub ak_tpmt_public: Vec<u8>,
    ak_key: RsaPrivateKey,
    /// The TPMT_PUBLIC of a different RSA key (for mismatch tests).
    pub other_ak_tpmt_public: Vec<u8>,
}

impl std::fmt::Debug for TestPki {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TestPki").finish_non_exhaustive()
    }
}

impl TestPki {
    /// The shared instance (keys are generated once per process).
    pub fn get() -> &'static TestPki {
        static PKI: OnceLock<TestPki> = OnceLock::new();
        PKI.get_or_init(TestPki::generate)
    }

    fn generate() -> TestPki {
        let rsa_key =
            |label: &str| RsaPrivateKey::new(&mut DetRng::new(label), 2048).expect("RSA keygen");
        let ark_key = rsa_key("amd-ark");
        let ask_key = rsa_key("amd-ask");
        let root_key = rsa_key("google-root");
        let int_key = rsa_key("google-intermediate");
        let ak_key = rsa_key("gce-ak");
        let vcek_key =
            p384::ecdsa::SigningKey::from_slice(&Sha384::digest(b"vopenshell.test.vcek"))
                .expect("P-384 scalar");
        let chip_id: [u8; 64] = Sha512::digest(b"vopenshell.test.chip").into();
        let reported_tcb = [4, 0, 0, 0, 0, 0, 29, 222];

        let amd = "OU=Engineering,O=vopenshell test AMD";
        let ark_name = format!("CN=ARK-Milan,{amd}");
        let ask_name = format!("CN=SEV-Milan,{amd}");
        let far = 2_366_841_600; // 2045-01-01
        let ark_der = build_cert(
            &ark_name,
            &ark_name,
            1,
            rsa_spki(&ark_key),
            ca_exts(None),
            far,
            alg_pss_sha384(),
            &pss_signer(&ark_key, "ark-sig"),
        );
        let ask_der = build_cert(
            &ask_name,
            &ark_name,
            2,
            rsa_spki(&ask_key),
            ca_exts(Some(0)),
            far,
            alg_pss_sha384(),
            &pss_signer(&ark_key, "ask-sig"),
        );
        let ia5 = |s: &str| tlv(0x16, s.as_bytes());
        let vcek_exts = vec![
            ext("1.3.6.1.4.1.3704.1.1", false, der_uint(0)),
            ext(&vcek_oid::PRODUCT_NAME.to_string(), false, ia5("Milan-B0")),
            ext(
                &vcek_oid::BL_SPL.to_string(),
                false,
                der_uint(u64::from(reported_tcb[0])),
            ),
            ext(
                &vcek_oid::TEE_SPL.to_string(),
                false,
                der_uint(u64::from(reported_tcb[1])),
            ),
            ext(
                &vcek_oid::SNP_SPL.to_string(),
                false,
                der_uint(u64::from(reported_tcb[6])),
            ),
            ext(
                &vcek_oid::UCODE_SPL.to_string(),
                false,
                der_uint(u64::from(reported_tcb[7])),
            ),
            ext(&vcek_oid::HWID.to_string(), false, chip_id.to_vec()),
        ];
        let vcek_der = build_cert(
            &format!("CN=SEV-VCEK,{amd}"),
            &ask_name,
            3,
            p384_spki(&vcek_key),
            vcek_exts.clone(),
            2_524_521_600, // 2049-12-31
            alg_pss_sha384(),
            &pss_signer(&ask_key, "vcek-sig"),
        );
        let vcek_other_alg_der = [
            (
                alg_sha384_rsa(),
                &pkcs1_sha384_signer(&ask_key) as &dyn Fn(&[u8]) -> Vec<u8>,
            ),
            (
                alg_pss_sha256(),
                &pss_sha256_signer(&ask_key, "vcek-pss256-sig"),
            ),
        ]
        .map(|(alg, sign)| {
            build_cert(
                &format!("CN=SEV-VCEK,{amd}"),
                &ask_name,
                3,
                p384_spki(&vcek_key),
                vcek_exts.clone(),
                2_524_521_600,
                alg,
                sign,
            )
        });
        let ask_pkcs1_der = build_cert(
            &ask_name,
            &ark_name,
            2,
            rsa_spki(&ask_key),
            ca_exts(Some(0)),
            far,
            alg_sha384_rsa(),
            &pkcs1_sha384_signer(&ark_key),
        );
        let mut vcek_ca_exts = vcek_exts;
        vcek_ca_exts.push(ca_exts(None).remove(0));
        let vcek_ca_der = build_cert(
            &format!("CN=SEV-VCEK,{amd}"),
            &ask_name,
            4,
            p384_spki(&vcek_key),
            vcek_ca_exts,
            2_524_521_600,
            alg_pss_sha384(),
            &pss_signer(&ask_key, "vcek-ca-sig"),
        );

        let goog = "OU=Google Cloud,O=vopenshell test Google";
        let root_name = format!("CN=EK/AK CA Root,{goog}");
        let int_name = format!("CN=EK/AK CA Intermediate,{goog}");
        let google_root_der = build_cert(
            &root_name,
            &root_name,
            1,
            rsa_spki(&root_key),
            ca_exts(None),
            far,
            alg_sha256_rsa(),
            &pkcs1_signer(&root_key),
        );
        let google_intermediate_der = build_cert(
            &int_name,
            &root_name,
            2,
            rsa_spki(&int_key),
            ca_exts(Some(0)),
            far,
            alg_sha256_rsa(),
            &pkcs1_signer(&root_key),
        );
        let identity = Self::identity_der(
            "us-central1-a",
            123_456_789_012,
            "vos-test-project",
            4_242_424_242_424_242,
            "vos-test-instance",
            Some((0, true, vec![true, false, false, false])),
        );
        let ak_exts = vec![
            ext(
                "2.5.29.15",
                true,
                KeyUsage(KeyUsages::DigitalSignature.into())
                    .to_der()
                    .expect("ku"),
            ),
            ext(
                "2.5.29.19",
                true,
                BasicConstraints {
                    ca: false,
                    path_len_constraint: None,
                }
                .to_der()
                .expect("bc"),
            ),
            ext(
                crate::evidence::gce::GCE_INSTANCE_IDENTITY_OID,
                false,
                identity,
            ),
        ];
        let ak_cert_der = build_cert(
            "CN=4242424242424242,OU=vos-test-project,O=Google Compute Engine,L=us-central1-a",
            &int_name,
            3,
            rsa_spki(&ak_key),
            ak_exts,
            2_524_521_600,
            alg_sha256_rsa(),
            &pkcs1_signer(&int_key),
        );
        TestPki {
            ark_der,
            ask_der,
            vcek_der,
            vcek_ca_der,
            vcek_other_alg_der,
            ask_pkcs1_der,
            chip_id,
            reported_tcb,
            vcek_key,
            google_root_der,
            google_intermediate_der,
            ak_cert_der,
            ak_tpmt_public: rsa_ak_tpmt_public(&ak_key),
            ak_key,
            other_ak_tpmt_public: rsa_ak_tpmt_public(&int_key),
        }
    }

    /// The test AMD chain (Milan).
    pub fn amd_chain(&self) -> AmdChain {
        AmdChain {
            product: AmdProduct::Milan,
            ark_der: self.ark_der.clone(),
            ask_der: self.ask_der.clone(),
        }
    }

    /// Anchors that accept this PKI (and nothing real).
    pub fn anchors(&self) -> TrustAnchors {
        TrustAnchors {
            google_ak_roots_der: vec![self.google_root_der.clone()],
            google_ak_intermediates_der: vec![self.google_intermediate_der.clone()],
            amd_products: vec![AmdProduct::Milan],
            amd_chains: vec![self.amd_chain()],
            mock_signer_pubkeys: Vec::new(),
            intel_sgx_roots_der: Vec::new(),
        }
    }

    /// Anchors for gcp-tdx fixtures: the test Google AK root and
    /// intermediate and the test Intel SGX root ([`TdxTestPki`]); no AMD
    /// chain. Nothing real passes with them.
    pub fn tdx_anchors(&self) -> TrustAnchors {
        TrustAnchors {
            amd_products: Vec::new(),
            amd_chains: Vec::new(),
            intel_sgx_roots_der: vec![TdxTestPki::get().root_der.clone()],
            ..self.anchors()
        }
    }

    /// A version 4 TDX quote for `rd` signed by the test Intel PKI
    /// ([`TdxTestPki::tdx_quote`]): `tweak` changes the header and TD
    /// report body before they are signed.
    pub fn tdx_quote(&self, rd: &Digest64, tweak: impl FnOnce(&mut [u8])) -> Vec<u8> {
        TdxTestPki::get().tdx_quote(rd, tweak)
    }

    /// A version 5 SNP report for `rd` (VMPL `GCE_SNP_REPORT_VMPL`, policy
    /// 0x30000, Milan CPUID, TCB [`TestPki::reported_tcb`]), passed through
    /// `tweak` and then signed with the test VCEK.
    pub fn snp_report(&self, rd: &Digest64, tweak: impl FnOnce(&mut [u8])) -> Vec<u8> {
        let mut r = vec![0u8; vopenshell_protocol::evidence::SNP_REPORT_LEN];
        r[0..4].copy_from_slice(&5u32.to_le_bytes());
        r[0x08..0x10].copy_from_slice(&0x3_0000u64.to_le_bytes());
        r[0x30..0x34]
            .copy_from_slice(&vopenshell_protocol::evidence::GCE_SNP_REPORT_VMPL.to_le_bytes());
        r[0x34..0x38].copy_from_slice(&1u32.to_le_bytes());
        r[0x38..0x40].copy_from_slice(&self.reported_tcb);
        r[0x40..0x48].copy_from_slice(&0x25u64.to_le_bytes());
        r[0x50..0x90].copy_from_slice(&rd.0);
        r[0x90..0xc0].copy_from_slice(&Sha384::digest(b"vopenshell.test.firmware"));
        r[0x180..0x188].copy_from_slice(&self.reported_tcb);
        r[0x188] = 0x19;
        r[0x189] = 0x01;
        r[0x18a] = 0x01;
        r[0x1a0..0x1e0].copy_from_slice(&self.chip_id);
        r[0x1e0..0x1e8].copy_from_slice(&self.reported_tcb);
        r[0x1f0..0x1f8].copy_from_slice(&self.reported_tcb);
        tweak(&mut r);
        let sig: p384::ecdsa::Signature = self
            .vcek_key
            .sign(&r[..crate::evidence::snp::SNP_SIGNED_LEN]);
        let (rr, ss) = sig.split_bytes();
        for i in 0..48 {
            r[0x2a0 + i] = rr[47 - i];
            r[0x2a0 + 72 + i] = ss[47 - i];
        }
        r
    }

    /// A quote over `pcrs` with `extraData = qd`, signed by the AK
    /// (RSASSA SHA-256) as an Endorsement-hierarchy primary key. Returns
    /// (TPMS_ATTEST, TPMT_SIGNATURE).
    pub fn quote(&self, qd: &Digest32, pcrs: &BTreeMap<u8, Digest32>) -> (Vec<u8>, Vec<u8>) {
        let ak = tpm::parse_ak_public(&self.ak_tpmt_public).expect("test AK");
        self.quote_with_name(qd, pcrs, &ak.endorsement_primary_qualified_name())
    }

    /// Like [`TestPki::quote`] with an explicit `qualifiedSigner`.
    pub fn quote_with_name(
        &self,
        qd: &Digest32,
        pcrs: &BTreeMap<u8, Digest32>,
        name: &[u8],
    ) -> (Vec<u8>, Vec<u8>) {
        let attest = build_attest(name, qd, pcrs);
        let sig = self.sign_attest(&attest);
        (attest, sig)
    }

    /// The AK's TPMT_SIGNATURE (RSASSA SHA-256) over any `attest` bytes,
    /// for quotes the TPM would never sign.
    pub fn sign_attest(&self, attest: &[u8]) -> Vec<u8> {
        let sig = rsa::pkcs1v15::SigningKey::<Sha256>::new(self.ak_key.clone())
            .sign(attest)
            .to_vec();
        let mut t = Vec::new();
        t.extend_from_slice(&tpm::TPM_ALG_RSASSA.to_be_bytes());
        t.extend_from_slice(&tpm::TPM_ALG_SHA256.to_be_bytes());
        t.extend_from_slice(&(sig.len() as u16).to_be_bytes());
        t.extend_from_slice(&sig);
        t
    }

    /// DER of a GCE instance identity extension value. `security` is
    /// (securityVersion, isProduction, further `[2]..` booleans).
    pub fn identity_der(
        zone: &str,
        project_number: u64,
        project_id: &str,
        instance_id: u64,
        instance_name: &str,
        security: Option<(u64, bool, Vec<bool>)>,
    ) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend(tlv(0x0c, zone.as_bytes()));
        body.extend(der_uint(project_number));
        body.extend(tlv(0x0c, project_id.as_bytes()));
        body.extend(der_uint(instance_id));
        body.extend(tlv(0x0c, instance_name.as_bytes()));
        if let Some((version, production, extra)) = security {
            let mut sp = Vec::new();
            sp.extend(tlv(0xa0, &der_uint(version)));
            sp.extend(tlv(0xa1, &der_bool(production)));
            for (i, b) in extra.iter().enumerate() {
                sp.extend(tlv(0xa2 + i as u8, &der_bool(*b)));
            }
            body.extend(tlv(0xa0, &tlv(0x30, &sp)));
        }
        tlv(0x30, &body)
    }
}

// ---------------------------------------------------------------------------
// Test Intel PKI (gcp-tdx).

/// FMSPC of the test PCK certificate.
pub const TDX_TEST_FMSPC: [u8; 6] = [0x00, 0x80, 0x6f, 0x05, 0x00, 0x00];
/// PCE-ID of the test PCK certificate.
pub const TDX_TEST_PCE_ID: [u8; 2] = [0, 0];
/// SGX TCB components (and CPUSVN) of the test PCK certificate.
pub const TDX_TEST_TCB_COMPONENTS: [u8; 16] = [9, 9, 2, 2, 4, 1, 0, 6, 0, 0, 0, 0, 0, 0, 0, 0];
/// PCESVN of the test PCK certificate.
pub const TDX_TEST_PCE_SVN: u16 = 11;
/// TEE_TCB_SVN of the test quote: TDX module major version 1 (identity
/// `TDX_01`), ISVSVN 15, late microcode 10.
pub const TDX_TEST_TEE_TCB_SVN: [u8; 16] = [15, 1, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
/// TD_ATTRIBUTES of the test quote: SEPT_VE_DISABLE only.
pub const TDX_TEST_TD_ATTRIBUTES: u64 = 0x1000_0000;
/// XFAM of the test quote.
pub const TDX_TEST_XFAM: u64 = 0x0006_02e7;
/// `tcbEvaluationDataNumber` of the test TCB info and QE identity.
pub const TDX_TEST_EVALUATION_DATA_NUMBER: u32 = 20;
/// ISVPRODID of the test QE.
pub const TDX_TEST_QE_ISVPRODID: u16 = 2;
/// ISVSVN of the test QE.
pub const TDX_TEST_QE_ISVSVN: u16 = 4;
/// Serial numbers of the test Intel certificates.
pub mod tdx_serial {
    /// Root CA.
    pub const ROOT: u8 = 1;
    /// PCK Platform CA.
    pub const PCK_CA: u8 = 2;
    /// PCK leaf.
    pub const PCK_LEAF: u8 = 3;
    /// TCB signing certificate.
    pub const TCB_SIGNING: u8 = 4;
}

/// A P-256 key derived from a public label (`SHA-256("vopenshell.test." ||
/// label)` as the scalar).
pub fn test_p256_key(label: &str) -> p256::ecdsa::SigningKey {
    p256::ecdsa::SigningKey::from_slice(&label_seed(label)).expect("P-256 scalar")
}

fn p256_spki(key: &p256::ecdsa::SigningKey) -> SubjectPublicKeyInfoOwned {
    use p256::pkcs8::EncodePublicKey;
    let doc = key
        .verifying_key()
        .to_public_key_der()
        .expect("P-256 public key DER");
    SubjectPublicKeyInfoOwned::from_der(doc.as_bytes()).expect("SPKI")
}

fn alg_ecdsa_sha256() -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid: oid::ECDSA_SHA256,
        parameters: None,
    }
}

/// ECDSA P-256/SHA-256 DER signature of `msg`.
fn p256_der_sign(key: &p256::ecdsa::SigningKey, msg: &[u8]) -> Vec<u8> {
    let sig: p256::ecdsa::Signature = key.sign(msg);
    sig.to_der().as_bytes().to_vec()
}

/// The subject name of a test Intel certificate with common name `cn`.
pub fn test_intel_name(cn: &str) -> String {
    format!("CN={cn},O=vopenshell test Intel,L=Santa Clara,ST=CA,C=US")
}

/// A test certificate with a P-256 key (`subject_key`), signed with
/// ECDSA P-256/SHA-256 by `issuer_key`, valid from 2020-01-01 to
/// `not_after`.
pub fn test_p256_cert(
    subject: &str,
    issuer: &str,
    serial: u8,
    subject_key: &p256::ecdsa::SigningKey,
    extensions: Vec<Extension>,
    not_after: u64,
    issuer_key: &p256::ecdsa::SigningKey,
) -> Vec<u8> {
    build_cert(
        subject,
        issuer,
        serial,
        p256_spki(subject_key),
        extensions,
        not_after,
        alg_ecdsa_sha256(),
        &|m: &[u8]| p256_der_sign(issuer_key, m),
    )
}

/// The extensions of a test end-entity certificate (keyUsage
/// digitalSignature, basicConstraints cA false) plus `extra`.
pub fn test_leaf_extensions(extra: Vec<Extension>) -> Vec<Extension> {
    let mut v = vec![
        ext(
            "2.5.29.15",
            true,
            KeyUsage(KeyUsages::DigitalSignature | KeyUsages::NonRepudiation)
                .to_der()
                .expect("ku"),
        ),
        ext(
            "2.5.29.19",
            true,
            BasicConstraints {
                ca: false,
                path_len_constraint: None,
            }
            .to_der()
            .expect("bc"),
        ),
    ];
    v.extend(extra);
    v
}

/// The extensions of a test CA certificate (basicConstraints with
/// `path_len`, keyUsage keyCertSign and cRLSign).
pub fn test_ca_extensions(path_len: Option<u8>) -> Vec<Extension> {
    ca_exts(path_len)
}

/// CA extensions like [`test_ca_extensions`] whose keyUsage allows
/// certificate signing but not CRL signing (keyCertSign without cRLSign).
pub fn test_ca_extensions_without_crl_sign(path_len: Option<u8>) -> Vec<Extension> {
    let mut exts = ca_exts(path_len);
    exts[1] = ext(
        "2.5.29.15",
        true,
        KeyUsage(KeyUsages::KeyCertSign.into())
            .to_der()
            .expect("ku"),
    );
    exts
}

fn der_oid(id: &str) -> Vec<u8> {
    tlv(0x06, const_oid::ObjectIdentifier::new_unwrap(id).as_bytes())
}

/// The DER value of the Intel SGX extension (OID 1.2.840.113741.1.13.1)
/// as Intel lays it out: PPID, TCB (16 components, PCESVN, CPUSVN), PCE-ID,
/// FMSPC, SGX type.
pub fn test_sgx_extension(
    fmspc: [u8; 6],
    pce_id: [u8; 2],
    components: [u8; 16],
    pce_svn: u16,
    cpu_svn: [u8; 16],
) -> Vec<u8> {
    const B: &str = "1.2.840.113741.1.13.1";
    let entry = |id: String, value: Vec<u8>| {
        let mut v = der_oid(&id);
        v.extend(value);
        tlv(0x30, &v)
    };
    let mut tcb = Vec::new();
    for (i, c) in components.iter().enumerate() {
        tcb.extend(entry(format!("{B}.2.{}", i + 1), der_uint(u64::from(*c))));
    }
    tcb.extend(entry(format!("{B}.2.17"), der_uint(u64::from(pce_svn))));
    tcb.extend(entry(format!("{B}.2.18"), tlv(0x04, &cpu_svn)));
    let mut body = Vec::new();
    body.extend(entry(format!("{B}.1"), tlv(0x04, &[0x5a; 16])));
    body.extend(entry(format!("{B}.2"), tlv(0x30, &tcb)));
    body.extend(entry(format!("{B}.3"), tlv(0x04, &pce_id)));
    body.extend(entry(format!("{B}.4"), tlv(0x04, &fmspc)));
    body.extend(entry(format!("{B}.5"), tlv(0x0a, &[1])));
    tlv(0x30, &body)
}

/// PEM of DER certificates (64-column base64, LF line ends).
pub fn test_pem(ders: &[&[u8]]) -> Vec<u8> {
    use base64::Engine as _;
    let mut out = String::new();
    for der in ders {
        out.push_str("-----BEGIN CERTIFICATE-----\n");
        let b64 = base64::engine::general_purpose::STANDARD.encode(der);
        for chunk in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).expect("ascii"));
            out.push('\n');
        }
        out.push_str("-----END CERTIFICATE-----\n");
    }
    out.into_bytes()
}

/// Intel's date form (`YYYY-MM-DDThh:mm:ssZ`) of unix seconds.
pub fn intel_time(secs: u64) -> String {
    let t = der::DateTime::from_unix_duration(Duration::from_secs(secs)).expect("date");
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        t.year(),
        t.month(),
        t.day(),
        t.hour(),
        t.minutes(),
        t.seconds()
    )
}

/// One SVN of a TCB level (Intel's `{"svn": n}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct TestSvn {
    /// The SVN.
    pub svn: u8,
}

/// The TCB of a TDX platform TCB level.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TestTdxTcb {
    /// SGX TCB components (16).
    pub sgxtcbcomponents: Vec<TestSvn>,
    /// PCESVN.
    pub pcesvn: u16,
    /// TDX TCB components (16).
    pub tdxtcbcomponents: Vec<TestSvn>,
}

/// A platform TCB level of a TDX TCB info.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TestTcbLevel {
    /// The level's TCB.
    pub tcb: TestTdxTcb,
    /// The level's date.
    pub tcb_date: String,
    /// The level's status.
    pub tcb_status: String,
    /// Advisories (omitted when empty).
    #[serde(rename = "advisoryIDs", skip_serializing_if = "Vec::is_empty")]
    pub advisory_ids: Vec<String>,
}

/// An ISVSVN (TDX module identity or QE identity level).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct TestIsvSvn {
    /// The ISVSVN.
    pub isvsvn: u16,
}

/// A TCB level keyed by one ISVSVN.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TestIsvTcbLevel {
    /// The level's ISVSVN.
    pub tcb: TestIsvSvn,
    /// The level's date.
    pub tcb_date: String,
    /// The level's status.
    pub tcb_status: String,
    /// Advisories (omitted when empty).
    #[serde(rename = "advisoryIDs", skip_serializing_if = "Vec::is_empty")]
    pub advisory_ids: Vec<String>,
}

/// The TDX module (`tdxModule`) of a TCB info.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TestTdxModule {
    /// MRSIGNER (96 hex digits).
    pub mrsigner: String,
    /// Attributes (16 hex digits).
    pub attributes: String,
    /// Attributes mask (16 hex digits).
    pub attributes_mask: String,
}

/// One TDX module identity of a TCB info.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TestTdxModuleIdentity {
    /// `TDX_<major version>`.
    pub id: String,
    /// MRSIGNER.
    pub mrsigner: String,
    /// Attributes.
    pub attributes: String,
    /// Attributes mask.
    pub attributes_mask: String,
    /// Levels.
    pub tcb_levels: Vec<TestIsvTcbLevel>,
}

/// A TDX TCB info as the test PKI signs it (Intel's field order).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TestTcbInfo {
    /// `TDX`.
    pub id: String,
    /// 3.
    pub version: u32,
    /// Issue date.
    pub issue_date: String,
    /// Next update.
    pub next_update: String,
    /// FMSPC (12 hex digits).
    pub fmspc: String,
    /// PCE-ID (4 hex digits).
    pub pce_id: String,
    /// TCB type (0).
    pub tcb_type: u32,
    /// Evaluation data number.
    pub tcb_evaluation_data_number: u32,
    /// The TDX module.
    pub tdx_module: TestTdxModule,
    /// TDX module identities.
    pub tdx_module_identities: Vec<TestTdxModuleIdentity>,
    /// Platform TCB levels.
    pub tcb_levels: Vec<TestTcbLevel>,
}

/// A TD QE identity as the test PKI signs it (Intel's field order).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TestQeIdentity {
    /// `TD_QE`.
    pub id: String,
    /// 2.
    pub version: u32,
    /// Issue date.
    pub issue_date: String,
    /// Next update.
    pub next_update: String,
    /// Evaluation data number.
    pub tcb_evaluation_data_number: u32,
    /// MISCSELECT (8 hex digits).
    pub miscselect: String,
    /// MISCSELECT mask.
    pub miscselect_mask: String,
    /// ATTRIBUTES (32 hex digits).
    pub attributes: String,
    /// ATTRIBUTES mask.
    pub attributes_mask: String,
    /// MRSIGNER (64 hex digits).
    pub mrsigner: String,
    /// ISVPRODID.
    pub isvprodid: u16,
    /// Levels.
    pub tcb_levels: Vec<TestIsvTcbLevel>,
}

/// The parts of a version 4 TDX quote, for building valid and broken
/// quotes ([`TdxQuoteParts::encode`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TdxQuoteParts {
    /// Header and TD report body (the signed part).
    pub signed: Vec<u8>,
    /// Quote signature (raw `r||s`).
    pub signature: [u8; 64],
    /// Attestation key (raw `x||y`).
    pub attestation_key: [u8; 64],
    /// Certification data type (6).
    pub cert_data_type: u16,
    /// QE report.
    pub qe_report: [u8; 384],
    /// QE report signature (raw `r||s`).
    pub qe_report_signature: [u8; 64],
    /// QE authentication data.
    pub qe_auth_data: Vec<u8>,
    /// Inner certification data type (5).
    pub inner_cert_data_type: u16,
    /// PEM PCK chain.
    pub pck_chain_pem: Vec<u8>,
}

impl TdxQuoteParts {
    /// The quote bytes, with the sizes computed from the parts.
    pub fn encode(&self) -> Vec<u8> {
        let mut inner = Vec::new();
        inner.extend_from_slice(&self.qe_report);
        inner.extend_from_slice(&self.qe_report_signature);
        inner.extend_from_slice(&(self.qe_auth_data.len() as u16).to_le_bytes());
        inner.extend_from_slice(&self.qe_auth_data);
        inner.extend_from_slice(&self.inner_cert_data_type.to_le_bytes());
        inner.extend_from_slice(&(self.pck_chain_pem.len() as u32).to_le_bytes());
        inner.extend_from_slice(&self.pck_chain_pem);
        let mut sd = Vec::new();
        sd.extend_from_slice(&self.signature);
        sd.extend_from_slice(&self.attestation_key);
        sd.extend_from_slice(&self.cert_data_type.to_le_bytes());
        sd.extend_from_slice(&(inner.len() as u32).to_le_bytes());
        sd.extend_from_slice(&inner);
        let mut q = self.signed.clone();
        q.extend_from_slice(&(sd.len() as u32).to_le_bytes());
        q.extend_from_slice(&sd);
        q
    }
}

/// A test Intel PKI that signs gcp-tdx-format evidence: a test "Intel SGX
/// Root CA", a PCK Platform CA, a PCK leaf with the SGX extension, a TCB
/// signing certificate, CRLs, a QE attestation key, and signed TCB info and
/// QE identity. Its root is not the built-in one, so nothing it signs
/// passes with [`TrustAnchors::builtin_for`].
pub struct TdxTestPki {
    /// Test Intel SGX Root CA (self-signed).
    pub root_der: Vec<u8>,
    /// Test PCK Platform CA (signed by the root).
    pub pck_ca_der: Vec<u8>,
    /// Test PCK leaf (signed by the PCK CA) with the SGX extension.
    pub pck_leaf_der: Vec<u8>,
    /// Test TCB signing certificate (signed by the root).
    pub tcb_signing_der: Vec<u8>,
    /// MRSIGNER of the test QE.
    pub qe_mrsigner: [u8; 32],
    /// QE authentication data of the test quotes.
    pub qe_auth_data: Vec<u8>,
    root_key: p256::ecdsa::SigningKey,
    pck_ca_key: p256::ecdsa::SigningKey,
    pck_key: p256::ecdsa::SigningKey,
    tcb_key: p256::ecdsa::SigningKey,
    attestation_key: p256::ecdsa::SigningKey,
}

impl std::fmt::Debug for TdxTestPki {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TdxTestPki").finish_non_exhaustive()
    }
}

impl TdxTestPki {
    /// The shared instance.
    pub fn get() -> &'static TdxTestPki {
        static PKI: OnceLock<TdxTestPki> = OnceLock::new();
        PKI.get_or_init(TdxTestPki::generate)
    }

    fn generate() -> TdxTestPki {
        let root_key = test_p256_key("intel-root");
        let pck_ca_key = test_p256_key("intel-pck-platform-ca");
        let pck_key = test_p256_key("intel-pck-leaf");
        let tcb_key = test_p256_key("intel-tcb-signing");
        let attestation_key = test_p256_key("tdx-qe-attestation-key");
        let root_name = test_intel_name("Intel SGX Root CA");
        let ca_name = test_intel_name(crate::evidence::tdx::cn::PCK_PLATFORM_CA);
        let far = 2_366_841_600; // 2045-01-01
        let root_der = test_p256_cert(
            &root_name,
            &root_name,
            tdx_serial::ROOT,
            &root_key,
            ca_exts(Some(1)),
            far,
            &root_key,
        );
        let pck_ca_der = test_p256_cert(
            &ca_name,
            &root_name,
            tdx_serial::PCK_CA,
            &pck_ca_key,
            ca_exts(Some(0)),
            far,
            &root_key,
        );
        let sgx = test_sgx_extension(
            TDX_TEST_FMSPC,
            TDX_TEST_PCE_ID,
            TDX_TEST_TCB_COMPONENTS,
            TDX_TEST_PCE_SVN,
            TDX_TEST_TCB_COMPONENTS,
        );
        let pck_leaf_der = test_p256_cert(
            &test_intel_name(crate::evidence::tdx::cn::PCK_LEAF),
            &ca_name,
            tdx_serial::PCK_LEAF,
            &pck_key,
            test_leaf_extensions(vec![ext("1.2.840.113741.1.13.1", false, sgx)]),
            far,
            &pck_ca_key,
        );
        let tcb_signing_der = test_p256_cert(
            &test_intel_name(crate::evidence::tdx::cn::TCB_SIGNING),
            &root_name,
            tdx_serial::TCB_SIGNING,
            &tcb_key,
            test_leaf_extensions(Vec::new()),
            far,
            &root_key,
        );
        TdxTestPki {
            root_der,
            pck_ca_der,
            pck_leaf_der,
            tcb_signing_der,
            qe_mrsigner: sha256(b"vopenshell.test.td-qe.mrsigner").0,
            qe_auth_data: sha256(b"vopenshell.test.td-qe.auth").0.to_vec(),
            root_key,
            pck_ca_key,
            pck_key,
            tcb_key,
            attestation_key,
        }
    }

    /// The test root's key (for building other test certificates and
    /// CRLs).
    pub fn root_key(&self) -> &p256::ecdsa::SigningKey {
        &self.root_key
    }

    /// The test PCK CA's key.
    pub fn pck_ca_key(&self) -> &p256::ecdsa::SigningKey {
        &self.pck_ca_key
    }

    /// The test PCK leaf's key (signs QE reports).
    pub fn pck_key(&self) -> &p256::ecdsa::SigningKey {
        &self.pck_key
    }

    /// The test TCB signing key (signs TCB info and QE identity).
    pub fn tcb_key(&self) -> &p256::ecdsa::SigningKey {
        &self.tcb_key
    }

    /// The attestation key as raw `x||y`.
    pub fn attestation_key_raw(&self) -> [u8; 64] {
        let p = self.attestation_key.verifying_key().to_encoded_point(false);
        p.as_bytes()[1..].try_into().expect("uncompressed point")
    }

    /// The embedded PCK chain: leaf, PCK CA and (untrusted) root, as PEM.
    pub fn pck_chain_pem(&self) -> Vec<u8> {
        test_pem(&[&self.pck_leaf_der, &self.pck_ca_der, &self.root_der])
    }

    /// The header and TD report body of a test quote for `rd`.
    pub fn signed_part(&self, rd: &Digest64) -> Vec<u8> {
        use crate::evidence::tdx::{HEADER_LEN as H, INTEL_QE_VENDOR_ID, SIGNED_LEN};
        let mut q = vec![0u8; SIGNED_LEN];
        q[0..2].copy_from_slice(&4u16.to_le_bytes());
        q[2..4].copy_from_slice(&2u16.to_le_bytes());
        q[4..8].copy_from_slice(&0x81u32.to_le_bytes());
        q[12..28].copy_from_slice(&INTEL_QE_VENDOR_ID);
        let mut put = |off: usize, v: &[u8]| q[H + off..H + off + v.len()].copy_from_slice(v);
        put(0, &TDX_TEST_TEE_TCB_SVN);
        put(16, &Sha384::digest(b"vopenshell.test.tdx.mrseam"));
        put(120, &TDX_TEST_TD_ATTRIBUTES.to_le_bytes());
        put(128, &TDX_TEST_XFAM.to_le_bytes());
        put(136, &values::tdx_mrtd().0);
        put(232, &Sha384::digest(b"vopenshell.test.tdx.mrowner"));
        for i in 0..3 {
            put(
                328 + 48 * i,
                &Sha384::digest(format!("vopenshell.test.tdx.rtmr{i}").as_bytes()),
            );
        }
        put(520, &rd.0);
        q
    }

    /// The test QE report binding `attestation_key` and `qe_auth_data`.
    pub fn qe_report(&self, attestation_key: &[u8; 64], qe_auth_data: &[u8]) -> [u8; 384] {
        let mut r = [0u8; 384];
        r[0x30] = 0x11; // ATTRIBUTES: INIT, MODE64BIT
        r[0x38] = 0xe7; // XFRM (masked out by Intel's QE identity)
        r[0x40..0x60].copy_from_slice(&sha256(b"vopenshell.test.td-qe.mrenclave").0);
        r[0x80..0xa0].copy_from_slice(&self.qe_mrsigner);
        r[0x100..0x102].copy_from_slice(&TDX_TEST_QE_ISVPRODID.to_le_bytes());
        r[0x102..0x104].copy_from_slice(&TDX_TEST_QE_ISVSVN.to_le_bytes());
        let mut h = Sha256::new();
        h.update(attestation_key);
        h.update(qe_auth_data);
        r[0x140..0x160].copy_from_slice(&h.finalize());
        r
    }

    /// Signs `parts.signed` with the attestation key and `parts.qe_report`
    /// with the PCK key (raw `r||s`), leaving everything else as it is.
    pub fn sign_parts(&self, parts: &mut TdxQuoteParts) {
        let sig: p256::ecdsa::Signature = self.attestation_key.sign(&parts.signed);
        parts.signature = sig.to_bytes().into();
        let sig: p256::ecdsa::Signature = self.pck_key.sign(&parts.qe_report);
        parts.qe_report_signature = sig.to_bytes().into();
    }

    /// The parts of a valid quote for `rd`; `tweak` changes the header and
    /// TD report body before they are signed.
    pub fn quote_parts(&self, rd: &Digest64, tweak: impl FnOnce(&mut [u8])) -> TdxQuoteParts {
        let mut signed = self.signed_part(rd);
        tweak(&mut signed);
        let key = self.attestation_key_raw();
        let mut parts = TdxQuoteParts {
            signed,
            signature: [0; 64],
            attestation_key: key,
            cert_data_type: 6,
            qe_report: self.qe_report(&key, &self.qe_auth_data),
            qe_report_signature: [0; 64],
            qe_auth_data: self.qe_auth_data.clone(),
            inner_cert_data_type: 5,
            pck_chain_pem: self.pck_chain_pem(),
        };
        self.sign_parts(&mut parts);
        parts
    }

    /// A valid version 4 TDX quote for `rd` (REPORTDATA = rd, MRTD =
    /// [`values::tdx_mrtd`], TD attributes SEPT_VE_DISABLE): `tweak`
    /// changes the header and TD report body before they are signed.
    pub fn tdx_quote(&self, rd: &Digest64, tweak: impl FnOnce(&mut [u8])) -> Vec<u8> {
        self.quote_parts(rd, tweak).encode()
    }

    /// The test TCB info (valid from a day before [`TEST_NOW`] for 30
    /// days): an `UpToDate` level matching the test platform, an
    /// `OutOfDate` level for TDX late microcode SVN 8, and module
    /// identities `TDX_03` and `TDX_01`.
    pub fn tcb_info(&self) -> TestTcbInfo {
        let svns = |v: &[u8]| -> Vec<TestSvn> {
            let mut out: Vec<TestSvn> = v.iter().map(|&svn| TestSvn { svn }).collect();
            out.resize(16, TestSvn { svn: 0 });
            out
        };
        let level = |sgx: &[u8], tdx: &[u8], date: &str, status: &str, adv: &[&str]| TestTcbLevel {
            tcb: TestTdxTcb {
                sgxtcbcomponents: svns(sgx),
                pcesvn: TDX_TEST_PCE_SVN,
                tdxtcbcomponents: svns(tdx),
            },
            tcb_date: date.into(),
            tcb_status: status.into(),
            advisory_ids: adv.iter().map(|s| s.to_string()).collect(),
        };
        let isv = |isvsvn: u16, status: &str, adv: &[&str]| TestIsvTcbLevel {
            tcb: TestIsvSvn { isvsvn },
            tcb_date: "2025-08-13T00:00:00Z".into(),
            tcb_status: status.into(),
            advisory_ids: adv.iter().map(|s| s.to_string()).collect(),
        };
        let module = |id: &str, levels: Vec<TestIsvTcbLevel>| TestTdxModuleIdentity {
            id: id.into(),
            mrsigner: "0".repeat(96),
            attributes: "0".repeat(16),
            attributes_mask: "F".repeat(16),
            tcb_levels: levels,
        };
        TestTcbInfo {
            id: "TDX".into(),
            version: 3,
            issue_date: intel_time(TEST_NOW - 86_400),
            next_update: intel_time(TEST_NOW + 29 * 86_400),
            fmspc: hex::encode(TDX_TEST_FMSPC),
            pce_id: hex::encode(TDX_TEST_PCE_ID),
            tcb_type: 0,
            tcb_evaluation_data_number: TDX_TEST_EVALUATION_DATA_NUMBER,
            tdx_module: TestTdxModule {
                mrsigner: "0".repeat(96),
                attributes: "0".repeat(16),
                attributes_mask: "F".repeat(16),
            },
            tdx_module_identities: vec![
                module("TDX_03", vec![isv(5, "UpToDate", &[])]),
                module(
                    "TDX_01",
                    vec![
                        isv(11, "UpToDate", &[]),
                        isv(6, "OutOfDate", &["INTEL-SA-01192"]),
                    ],
                ),
            ],
            tcb_levels: vec![
                level(
                    &TDX_TEST_TCB_COMPONENTS,
                    &[5, 0, 9],
                    "2025-08-13T00:00:00Z",
                    "UpToDate",
                    &[],
                ),
                level(
                    &[8, 8, 2, 2, 4, 1, 0, 6],
                    &[5, 0, 8],
                    "2025-05-14T00:00:00Z",
                    "OutOfDate",
                    &["INTEL-SA-01245", "INTEL-SA-01312"],
                ),
            ],
        }
    }

    /// The test QE identity (valid from a day before [`TEST_NOW`] for 30
    /// days): the test QE's MRSIGNER and ISVPRODID, ISVSVN 4 `UpToDate`.
    pub fn qe_identity(&self) -> TestQeIdentity {
        let isv = |isvsvn: u16, status: &str, adv: &[&str]| TestIsvTcbLevel {
            tcb: TestIsvSvn { isvsvn },
            tcb_date: "2025-08-13T00:00:00Z".into(),
            tcb_status: status.into(),
            advisory_ids: adv.iter().map(|s| s.to_string()).collect(),
        };
        TestQeIdentity {
            id: "TD_QE".into(),
            version: 2,
            issue_date: intel_time(TEST_NOW - 86_400),
            next_update: intel_time(TEST_NOW + 29 * 86_400),
            tcb_evaluation_data_number: TDX_TEST_EVALUATION_DATA_NUMBER,
            miscselect: "00000000".into(),
            miscselect_mask: "FFFFFFFF".into(),
            attributes: "11000000000000000000000000000000".into(),
            attributes_mask: "FBFFFFFFFFFFFFFF0000000000000000".into(),
            mrsigner: hex::encode_upper(self.qe_mrsigner),
            isvprodid: TDX_TEST_QE_ISVPRODID,
            tcb_levels: vec![
                isv(TDX_TEST_QE_ISVSVN, "UpToDate", &[]),
                isv(2, "OutOfDate", &["INTEL-SA-00837"]),
            ],
        }
    }

    /// `{"<key>":<value>,"signature":"<hex>"}` with the test TCB signing
    /// key's signature over the exact bytes of the compact value, and the
    /// issuer chain (TCB signing certificate, root).
    pub fn sign_json(&self, key: &str, value: &impl Serialize) -> SignedJson {
        let text = serde_json::to_string(value).expect("JSON");
        let sig: p256::ecdsa::Signature = self.tcb_key.sign(text.as_bytes());
        SignedJson {
            body: format!(
                "{{\"{key}\":{text},\"signature\":\"{}\"}}",
                hex::encode(sig.to_bytes())
            )
            .into_bytes(),
            issuer_chain_der: vec![self.tcb_signing_der.clone(), self.root_der.clone()],
        }
    }

    /// A DER CRL named `issuer`, signed by `issuer_key`, listing `revoked`
    /// serial numbers, valid from `this_update` to `next_update`.
    pub fn crl(
        &self,
        issuer: &str,
        issuer_key: &p256::ecdsa::SigningKey,
        revoked: &[u8],
        this_update: u64,
        next_update: u64,
    ) -> Vec<u8> {
        use x509_cert::crl::{CertificateList, RevokedCert, TbsCertList};
        let entries: Vec<RevokedCert> = revoked
            .iter()
            .map(|&s| RevokedCert {
                serial_number: SerialNumber::new(&[s]).expect("serial"),
                revocation_date: utc(this_update),
                crl_entry_extensions: None,
            })
            .collect();
        let tbs = TbsCertList {
            version: Version::V2,
            signature: alg_ecdsa_sha256(),
            issuer: Name::from_str(issuer).expect("issuer"),
            this_update: utc(this_update),
            next_update: Some(utc(next_update)),
            revoked_certificates: if entries.is_empty() {
                None
            } else {
                Some(entries)
            },
            // CRL number 1 (non-critical), as in Intel's CRLs.
            crl_extensions: Some(vec![ext("2.5.29.20", false, der_uint(1))]),
        };
        let sig = p256_der_sign(issuer_key, &tbs.to_der().expect("tbs"));
        CertificateList {
            tbs_cert_list: tbs,
            signature_algorithm: alg_ecdsa_sha256(),
            signature: BitString::from_bytes(&sig).expect("bit string"),
        }
        .to_der()
        .expect("CRL")
    }

    /// The test root CA CRL (valid a day before [`TEST_NOW`] for a year)
    /// listing `revoked`.
    pub fn root_ca_crl(&self, revoked: &[u8]) -> Vec<u8> {
        self.crl(
            &test_intel_name("Intel SGX Root CA"),
            &self.root_key,
            revoked,
            TEST_NOW - 86_400,
            TEST_NOW + 365 * 86_400,
        )
    }

    /// The test PCK CRL (valid a day before [`TEST_NOW`] for 30 days)
    /// listing `revoked`.
    pub fn pck_crl(&self, revoked: &[u8]) -> Vec<u8> {
        self.crl(
            &test_intel_name(crate::evidence::tdx::cn::PCK_PLATFORM_CA),
            &self.pck_ca_key,
            revoked,
            TEST_NOW - 86_400,
            TEST_NOW + 29 * 86_400,
        )
    }

    /// Complete collateral for the test quotes: signed TCB info and QE
    /// identity, and CRLs that revoke an unrelated serial (99) only.
    pub fn collateral(&self) -> TdxCollateral {
        TdxCollateral {
            tcb_info: Some(self.sign_json("tcbInfo", &self.tcb_info())),
            qe_identity: Some(self.sign_json("enclaveIdentity", &self.qe_identity())),
            pck_crl_der: Some(self.pck_crl(&[99])),
            root_ca_crl_der: Some(self.root_ca_crl(&[99])),
        }
    }

    /// [`TdxTestPki::collateral`] with a changed TCB info (re-signed).
    pub fn collateral_with_tcb_info(&self, edit: impl FnOnce(&mut TestTcbInfo)) -> TdxCollateral {
        let mut t = self.tcb_info();
        edit(&mut t);
        TdxCollateral {
            tcb_info: Some(self.sign_json("tcbInfo", &t)),
            ..self.collateral()
        }
    }

    /// [`TdxTestPki::collateral`] with a changed QE identity (re-signed).
    pub fn collateral_with_qe_identity(
        &self,
        edit: impl FnOnce(&mut TestQeIdentity),
    ) -> TdxCollateral {
        let mut q = self.qe_identity();
        edit(&mut q);
        TdxCollateral {
            qe_identity: Some(self.sign_json("enclaveIdentity", &q)),
            ..self.collateral()
        }
    }
}

// ---------------------------------------------------------------------------
// Complete fixtures.

// ---------------------------------------------------------------------------
// Synthetic TD boot (gcp-tdx RTMR references).

/// The host entry of [`TdBoot::standard`] (two ACPI variants).
pub const TD_HOST: &str = "c3-test-4";
/// The second host entry of [`td_boot_reference`] (one ACPI variant).
pub const TD_HOST_8: &str = "c3-test-8";
/// A host entry that only a local policy names ([`td_boot_host`]).
pub const TD_HOST_LOCAL: &str = "c3-test-local";

/// `EFI_GLOBAL_VARIABLE` (8be4df61-93ca-11d2-aa0d-00e098032b8c), as UEFI
/// stores a GUID.
const EFI_GLOBAL_VARIABLE: [u8; 16] = [
    0x61, 0xdf, 0xe4, 0x8b, 0xca, 0x93, 0xd2, 0x11, 0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c,
];
/// `EFI_IMAGE_SECURITY_DATABASE_GUID` (d719b2cb-3d3a-4596-a3bc-dad00e67656f).
const EFI_IMAGE_SECURITY_DATABASE: [u8; 16] = [
    0xcb, 0xb2, 0x19, 0xd7, 0x3a, 0x3d, 0x96, 0x45, 0xa3, 0xbc, 0xda, 0xd0, 0x0e, 0x67, 0x65, 0x6f,
];

/// A `UEFI_VARIABLE_DATA` event body: the GUID, the name length (UTF-16
/// units), the data length, the UTF-16LE name and the data.
pub fn uefi_variable_data(guid: &[u8; 16], name: &str, value: &[u8]) -> Vec<u8> {
    let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut d = guid.to_vec();
    d.extend_from_slice(&((name.len() / 2) as u64).to_le_bytes());
    d.extend_from_slice(&(value.len() as u64).to_le_bytes());
    d.extend_from_slice(&name);
    d.extend_from_slice(value);
    d
}

fn sha384_of(data: &[u8]) -> [u8; 48] {
    Sha384::digest(data).into()
}

/// One event of a [`TdBoot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TdEvent {
    /// The CC MR index (1 to 4 for RTMR0 to RTMR3).
    pub mr_index: u32,
    /// The event type.
    pub event_type: u32,
    /// The SHA-384 digest extended.
    pub digest: [u8; 48],
    /// The event data.
    pub data: Vec<u8>,
}

impl TdEvent {
    /// An event whose digest is SHA-384 of its data.
    pub fn measured(mr_index: u32, event_type: u32, data: Vec<u8>) -> Self {
        Self {
            mr_index,
            event_type,
            digest: sha384_of(&data),
            data,
        }
    }
}

/// The Secure Boot variables of the synthetic release, as
/// EV_EFI_VARIABLE_DRIVER_CONFIG event bodies: SecureBoot (`secure_boot`
/// on or off), PK, KEK, db and dbx.
fn secure_boot_variables(secure_boot: bool) -> [Vec<u8>; 5] {
    [
        uefi_variable_data(&EFI_GLOBAL_VARIABLE, "SecureBoot", &[u8::from(secure_boot)]),
        uefi_variable_data(&EFI_GLOBAL_VARIABLE, "PK", b"vopenshell.test.pk"),
        uefi_variable_data(&EFI_GLOBAL_VARIABLE, "KEK", b"vopenshell.test.kek"),
        uefi_variable_data(&EFI_IMAGE_SECURITY_DATABASE, "db", b"vopenshell.test.db"),
        uefi_variable_data(&EFI_IMAGE_SECURITY_DATABASE, "dbx", b"vopenshell.test.dbx"),
    ]
}

/// The db authority event body of the synthetic release.
fn db_authority_variable() -> Vec<u8> {
    uefi_variable_data(
        &EFI_IMAGE_SECURITY_DATABASE,
        "db",
        b"vopenshell.test.db.uki-authenticode",
    )
}

/// The boot variables a synthetic host gives: BootOrder, Boot0001 and
/// Boot0000, as (name, value). Their events' digests cover the value only.
fn boot_variables() -> [(&'static str, &'static [u8]); 3] {
    [
        ("BootOrder", &[1, 0, 0, 0]),
        ("Boot0001", b"vopenshell.test.boot0001"),
        ("Boot0000", b"vopenshell.test.boot0000"),
    ]
}

/// The digests of synthetic host `label`'s ACPI triple `k`.
fn td_acpi(label: &str, k: usize) -> [Digest48; 3] {
    [0, 1, 2].map(|j| {
        Digest48(sha384_of(
            format!("vopenshell.test.tdx.acpi.{label}.{k}.{j}").as_bytes(),
        ))
    })
}

/// The host entry of synthetic host `label` with `acpi` ACPI variants, the
/// test quotes' TD attributes and XFAM.
pub fn td_boot_host(label: &str, acpi: usize) -> TdxHostReference {
    TdxHostReference {
        label: label.into(),
        td_hob: Digest48(sha384_of(
            format!("vopenshell.test.tdx.td_hob.{label}").as_bytes(),
        )),
        acpi: (0..acpi).map(|k| td_acpi(label, k)).collect(),
        boot_variables: boot_variables()
            .iter()
            .map(|(_, v)| Digest48(sha384_of(v)))
            .collect(),
        td_attributes: TDX_TEST_TD_ATTRIBUTES.into(),
        xfam: TDX_TEST_XFAM.into(),
    }
}

/// SHA-384 of the synthetic Google TDVF binary.
pub fn td_boot_firmware_sha384() -> Digest48 {
    Digest48(sha384_of(b"vopenshell.test.tdx.firmware"))
}

/// The synthetic firmware's CFV digest.
pub fn td_boot_cfv() -> Digest48 {
    Digest48(sha384_of(b"vopenshell.test.tdx.cfv"))
}

/// A synthetic TD boot: the CC event log Google's TDVF writes on a C3 VM
/// (RTMR0: an SP800-155 EV_NO_ACTION record, the TD HOB, the CFV, the five
/// Secure Boot variables, the separator, three ACPI tables, three boot
/// variables and the db authority), the UEFI boot path (RTMR1) and
/// systemd-stub's UKI sections (RTMR2); nothing in RTMR3. The digests are
/// what the appraisal compares; the data is plausible but synthetic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TdBoot {
    /// The events, in log order.
    pub events: Vec<TdEvent>,
}

impl TdBoot {
    /// The boot on host `TD_HOST` with its first ACPI variant, Secure Boot
    /// on: [`td_boot_reference`] predicts it.
    pub fn standard() -> Self {
        Self::on(TD_HOST, 0)
    }

    /// The boot on synthetic host `label` ([`td_boot_host`]) with its ACPI
    /// triple `acpi`, Secure Boot on.
    pub fn on(label: &str, acpi: usize) -> Self {
        use ccel::{
            EV_EFI_ACTION, EV_EFI_BOOT_SERVICES_APPLICATION, EV_EFI_GPT_EVENT,
            EV_EFI_HANDOFF_TABLES2, EV_EFI_PLATFORM_FIRMWARE_BLOB2, EV_EFI_VARIABLE_AUTHORITY,
            EV_EFI_VARIABLE_BOOT, EV_EFI_VARIABLE_DRIVER_CONFIG, EV_IPL, EV_NO_ACTION,
            EV_PLATFORM_CONFIG_FLAGS, EV_SEPARATOR,
        };
        let host = td_boot_host(label, acpi + 1);
        let mut e = vec![TdEvent {
            mr_index: 1,
            event_type: EV_NO_ACTION,
            digest: [0; 48],
            data: b"SP800-155 Event3\0vopenshell.test.rim".to_vec(),
        }];
        e.push(TdEvent {
            mr_index: 1,
            event_type: EV_EFI_HANDOFF_TABLES2,
            digest: host.td_hob.0,
            data: b"\x08TdxTable".to_vec(),
        });
        e.push(TdEvent {
            mr_index: 1,
            event_type: EV_EFI_PLATFORM_FIRMWARE_BLOB2,
            digest: td_boot_cfv().0,
            data: b"\x29Fv(48DB5E17-707C-472D-91CD-1613E7EF51B0)".to_vec(),
        });
        for v in secure_boot_variables(true) {
            e.push(TdEvent::measured(1, EV_EFI_VARIABLE_DRIVER_CONFIG, v));
        }
        e.push(TdEvent::measured(1, EV_SEPARATOR, vec![0; 4]));
        for d in &host.acpi[acpi] {
            e.push(TdEvent {
                mr_index: 1,
                event_type: EV_PLATFORM_CONFIG_FLAGS,
                digest: d.0,
                data: b"ACPI DATA".to_vec(),
            });
        }
        for (name, value) in boot_variables() {
            e.push(TdEvent {
                mr_index: 1,
                event_type: EV_EFI_VARIABLE_BOOT,
                digest: sha384_of(value),
                data: uefi_variable_data(&EFI_GLOBAL_VARIABLE, name, value),
            });
        }
        e.push(TdEvent::measured(
            1,
            EV_EFI_VARIABLE_AUTHORITY,
            db_authority_variable(),
        ));
        // RTMR1: the boot path.
        e.push(TdEvent::measured(
            2,
            EV_EFI_ACTION,
            b"Calling EFI Application from Boot Option".to_vec(),
        ));
        e.push(TdEvent::measured(2, EV_SEPARATOR, vec![0; 4]));
        e.push(TdEvent::measured(
            2,
            EV_EFI_GPT_EVENT,
            sha256(b"vopenshell.test.gpt").0.to_vec(),
        ));
        // UEFI_IMAGE_LOAD_EVENT: where the UKI was loaded, its length, its
        // link-time address and an end-of-device-path node; the digest is
        // the UKI's Authenticode hash.
        let mut load = Vec::new();
        for v in [0x7e5c_0000u64, 0x0160_0000, 0, 4] {
            load.extend_from_slice(&v.to_le_bytes());
        }
        load.extend_from_slice(&[0x7f, 0xff, 0x04, 0x00]);
        e.push(TdEvent {
            mr_index: 2,
            event_type: EV_EFI_BOOT_SERVICES_APPLICATION,
            digest: sha384_of(b"vopenshell.test.uki.authenticode"),
            data: load,
        });
        e.push(TdEvent::measured(
            2,
            EV_EFI_ACTION,
            b"Exit Boot Services Invocation".to_vec(),
        ));
        e.push(TdEvent::measured(
            2,
            EV_EFI_ACTION,
            b"Exit Boot Services Returned with Success".to_vec(),
        ));
        // RTMR2: systemd-stub's UKI sections, name then contents.
        let cmdline = format!("roothash={} panic=10", values::release_id());
        for (name, contents) in [
            (".linux", b"vopenshell.test.kernel".to_vec()),
            (".osrel", b"ID=debian\n".to_vec()),
            (".cmdline", cmdline.into_bytes()),
        ] {
            e.push(TdEvent::measured(
                3,
                EV_IPL,
                format!("{name}\0").into_bytes(),
            ));
            e.push(TdEvent::measured(3, EV_IPL, contents));
        }
        Self { events: e }
    }

    /// The CC event log (SHA-384 only, as Google's TDVF writes it).
    pub fn ccel(&self) -> Vec<u8> {
        let events: Vec<ccel::LogEvent<'_>> = self
            .events
            .iter()
            .map(|e| ccel::LogEvent {
                mr_index: e.mr_index,
                event_type: e.event_type,
                digest: e.digest,
                data: &e.data,
            })
            .collect();
        ccel::encode(&events)
    }

    /// RTMR0 to RTMR3 as the events extend them.
    pub fn rtmrs(&self) -> [[u8; 48]; 4] {
        let mut out = [[0u8; 48]; 4];
        for e in &self.events {
            if e.event_type == ccel::EV_NO_ACTION || !(1..=4).contains(&e.mr_index) {
                continue;
            }
            let r = &mut out[e.mr_index as usize - 1];
            let mut h = Sha384::new();
            h.update(*r);
            h.update(e.digest);
            *r = h.finalize().into();
        }
        out
    }

    /// The `n`-th (0-based) event that extends RTMR `rtmr`.
    pub fn event_mut(&mut self, rtmr: u32, n: usize) -> &mut TdEvent {
        self.events
            .iter_mut()
            .filter(|e| e.mr_index == rtmr + 1 && e.event_type != ccel::EV_NO_ACTION)
            .nth(n)
            .expect("event present")
    }

    /// Secure Boot off: SecureBoot is 0, and no db authority event (the
    /// firmware authorized no image with db).
    pub fn secure_boot_off(&mut self) {
        let off = secure_boot_variables(false)[0].clone();
        *self.event_mut(0, 2) = TdEvent::measured(1, ccel::EV_EFI_VARIABLE_DRIVER_CONFIG, off);
        self.events
            .retain(|e| e.event_type != ccel::EV_EFI_VARIABLE_AUTHORITY);
    }
}

/// The digests of `events` that extend RTMR `rtmr`, in order.
fn td_digests(boot: &TdBoot, rtmr: u32) -> Vec<[u8; 48]> {
    boot.events
        .iter()
        .filter(|e| e.mr_index == rtmr + 1 && e.event_type != ccel::EV_NO_ACTION)
        .map(|e| e.digest)
        .collect()
}

/// The TDX reference of a release with RTMR references for
/// [`TdBoot::standard`]: MRTD [`values::tdx_mrtd`] from the synthetic
/// TDVF, RTMR1 and RTMR2 as predicted from the boot, RTMR0's CFV, Secure
/// Boot events and db authority, and the hosts `TD_HOST` (two ACPI
/// variants) and `TD_HOST_8` (one).
pub fn td_boot_reference() -> TdxReference {
    let boot = TdBoot::standard();
    let rtmrs = boot.rtmrs();
    let rtmr0 = td_digests(&boot, 0);
    let secure_boot: [Digest48; 5] = [2, 3, 4, 5, 6].map(|i| Digest48(rtmr0[i]));
    TdxReference {
        mrtd: values::tdx_mrtd(),
        min_tcb_evaluation_data_number: 0,
        firmware_sha384: Some(td_boot_firmware_sha384()),
        rtmr1: Some(Digest48(rtmrs[1])),
        rtmr2: Some(Digest48(rtmrs[2])),
        rtmr0: Some(Rtmr0Reference {
            cfv: td_boot_cfv(),
            secure_boot,
            db_authority: Digest48(*rtmr0.last().expect("db authority")),
            hosts: vec![td_boot_host(TD_HOST, 2), td_boot_host(TD_HOST_8, 1)],
        }),
    }
}

/// How the fixture's image reaches the CVM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageKind {
    /// A `docker save` tar uploaded with the request
    /// ([`values::tar_sha256`]), loaded as [`values::image_id`].
    Upload,
}

/// The deployment a fixture's ledger records at stage `Deployed`: ADMIT,
/// IMAGE, READBACK and CLOSED. ADMIT's sandbox `demo` has the default route
/// (port 8080) and the route `term` (port 7681); in restricted mode it names
/// the owner key and callers 1 and 2. A `PreDeploy` fixture stops at GATEWAY_READY whatever
/// its deployment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Deployment {
    /// The image source.
    pub image: ImageKind,
    /// Admit provider `gh` (type `github`), so upstream treats the sandbox
    /// as networked and adds its baseline paths.
    pub provider: bool,
    /// The sandbox's policy YAML.
    pub policy_yaml: &'static str,
    /// The workspace root READBACK records when `include_workdir` is in
    /// effect for the policy.
    pub workspace_root: &'static str,
    /// The route `term` accepts WebSocket sessions, at most one at a time.
    pub websocket: bool,
    /// The owner's interactive declaration.
    pub interactive: bool,
    /// The sandbox's signed resource limits, if any; READBACK then records
    /// the matching ones (as Docker reports them).
    pub resources: Option<vopenshell_protocol::SandboxResources>,
    /// Per-caller isolation (restricted mode): callers 1, 2 and 3 (not the
    /// owner) with sandboxes `demo-1`..`demo-3`, each limited to half a
    /// CPU and 256 MiB unless `resources` says otherwise.
    pub per_caller: bool,
}

impl Deployment {
    /// An uploaded image; no provider; [`values::POLICY_YAML`] and the
    /// workspace root `/sandbox`; `term` accepts WebSocket sessions; the
    /// sandbox is declared interactive.
    pub const STANDARD: Self = Self {
        image: ImageKind::Upload,
        provider: false,
        policy_yaml: values::POLICY_YAML,
        workspace_root: "/sandbox",
        websocket: true,
        interactive: true,
        resources: None,
        per_caller: false,
    };

    /// [`Deployment::STANDARD`] with per-caller isolation.
    pub const PER_CALLER: Self = Self {
        per_caller: true,
        resources: Some(vopenshell_protocol::SandboxResources {
            cpu_millis: Some(500),
            memory_bytes: Some(256 << 20),
        }),
        ..Self::STANDARD
    };

    /// [`Deployment::STANDARD`] with provider `gh`.
    pub const PROVIDER: Self = Self {
        provider: true,
        ..Self::STANDARD
    };
}

/// What to build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FixtureSpec {
    /// Platform.
    pub platform: Platform,
    /// Access mode (OWNER_KEY and every request).
    pub access: AccessMode,
    /// Stage the ledger is at (and the stage the request requires).
    pub stage: Stage,
    /// The deployment (stage `Deployed` only).
    pub deployment: Deployment,
}

impl FixtureSpec {
    /// Mock platform, [`Deployment::STANDARD`].
    pub fn mock(access: AccessMode, stage: Stage) -> Self {
        Self {
            platform: Platform::Mock,
            access,
            stage,
            deployment: Deployment::STANDARD,
        }
    }

    /// gcp-snp format signed by [`TestPki`], [`Deployment::STANDARD`].
    pub fn gcp(access: AccessMode, stage: Stage) -> Self {
        Self {
            platform: Platform::GcpSnp,
            ..Self::mock(access, stage)
        }
    }

    /// gcp-tdx format: the vTPM half signed by [`TestPki`], the TDX quote
    /// and Intel collateral by [`TdxTestPki`]; [`Deployment::STANDARD`].
    pub fn gcp_tdx(access: AccessMode, stage: Stage) -> Self {
        Self {
            platform: Platform::GcpTdx,
            ..Self::mock(access, stage)
        }
    }

    /// Changes the deployment.
    pub fn with_deployment(mut self, deployment: Deployment) -> Self {
        self.deployment = deployment;
        self
    }
}

/// A complete, consistent appraisal input.
#[derive(Debug, Clone)]
pub struct Fixture {
    /// What was built.
    pub spec: FixtureSpec,
    /// The owner's public key.
    pub owner_pubkey: [u8; 32],
    /// The caller's context (nonce, TLS key, owner key, access mode, stage).
    pub request: RequestContext,
    /// The bundle.
    pub bundle: EvidenceBundle,
    /// The release manifest.
    pub manifest: ReleaseManifest,
    /// Anchors that accept this fixture's signers.
    pub anchors: TrustAnchors,
    /// Collateral.
    pub collateral: Collateral,
    /// Local policy (`allow_mock` set for the mock platform).
    pub policy: LocalPolicy,
    /// Appraisal time.
    pub now_unix: u64,
    /// gcp-tdx: TD report fields every (re-)signed quote gets
    /// ([`Fixture::with_tdx_rtmrs`]); empty for every other fixture.
    pub tdx_overrides: TdxQuoteOverrides,
}

/// TD report fields of the gcp-tdx test quotes that differ from
/// [`TdxTestPki::signed_part`]'s, applied before every signature (and
/// before a caller's own tweak). Empty, the quotes are unchanged.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TdxQuoteOverrides {
    /// RTMR0 to RTMR3.
    pub rtmrs: Option<[[u8; 48]; 4]>,
    /// TD_ATTRIBUTES.
    pub td_attributes: Option<u64>,
    /// XFAM.
    pub xfam: Option<u64>,
    /// MROWNER.
    pub mrowner: Option<[u8; 48]>,
}

impl TdxQuoteOverrides {
    /// Writes the fields into the header and TD report body of a quote.
    pub fn apply(&self, signed: &mut [u8]) {
        let mut put = |at: usize, v: &[u8]| signed[at..at + v.len()].copy_from_slice(v);
        if let Some(rtmrs) = &self.rtmrs {
            for (i, r) in rtmrs.iter().enumerate() {
                put(ccel::rtmr_offset(i), r);
            }
        }
        if let Some(a) = self.td_attributes {
            put(ccel::TD_ATTRIBUTES_OFFSET, &a.to_le_bytes());
        }
        if let Some(x) = self.xfam {
            put(ccel::XFAM_OFFSET, &x.to_le_bytes());
        }
        if let Some(m) = &self.mrowner {
            put(ccel::MROWNER_OFFSET, m);
        }
    }
}

/// Fixed fixture values.
pub mod values {
    use super::*;

    /// Boot ID of every fixture.
    pub fn boot_id() -> BootId {
        BootId(*b"vos-test-boot-01")
    }

    /// The caller's nonce.
    pub fn nonce() -> Vec<u8> {
        (0u8..32).collect()
    }

    /// SHA-256 of the endpoint's TLS SPKI.
    pub fn endpoint_spki_sha256() -> Digest32 {
        sha256(b"vopenshell.test.endpoint-spki")
    }

    /// Release ID (stands for the dm-verity root hash).
    pub fn release_id() -> String {
        sha256(b"vopenshell.test.release").to_hex()
    }

    /// MRTD of the gcp-tdx fixtures' quote and manifest.
    pub fn tdx_mrtd() -> vopenshell_protocol::Digest48 {
        let h = Sha384::digest(b"vopenshell.test.mrtd");
        vopenshell_protocol::Digest48(h.into())
    }

    /// The GCE instance the test AK certificate names ([`TestPki`]); with
    /// RTMR references the test quotes' MROWNER is its
    /// [`GceInstance::mrowner`], as Google's host sets it.
    pub fn gce_instance() -> GceInstance {
        GceInstance {
            project_number: 123_456_789_012,
            zone: "us-central1-a".into(),
            instance_id: 4_242_424_242_424_242,
        }
    }

    /// The policy YAML of [`Deployment::STANDARD`]: Landlock
    /// `hard_requirement`, `include_workdir` with the working directory
    /// `/sandbox` listed read-write, no network rules.
    pub const POLICY_YAML: &str = "version: 1
filesystem_policy:
  include_workdir: true
  read_only: [/usr, /lib, /etc]
  read_write: [/sandbox, /tmp]
landlock:
  compatibility: hard_requirement
";

    /// [`POLICY_YAML`] without the `landlock` section, so Landlock is best
    /// effort (refused by `policy.landlock`).
    pub const POLICY_BEST_EFFORT_YAML: &str = "version: 1
filesystem_policy:
  include_workdir: true
  read_only: [/usr, /lib, /etc]
  read_write: [/sandbox, /tmp]
";

    /// [`POLICY_YAML`] with the read-only path `/usr/`, which is not
    /// normalized (refused by `policy.landlock`; upstream accepts it).
    pub const POLICY_UNNORMALIZED_YAML: &str = "version: 1
filesystem_policy:
  include_workdir: true
  read_only: [/usr/, /lib, /etc]
  read_write: [/sandbox, /tmp]
landlock:
  compatibility: hard_requirement
";

    /// [`POLICY_YAML`] with the read-only path `/proc/self/root`, beneath
    /// `/proc` (refused by `policy.landlock`; upstream accepts it).
    pub const POLICY_BENEATH_PROC_YAML: &str = "version: 1
filesystem_policy:
  include_workdir: true
  read_only: [/usr, /lib, /etc, /proc/self/root]
  read_write: [/sandbox, /tmp]
landlock:
  compatibility: hard_requirement
";

    /// [`POLICY_YAML`] with the read-only path `/sandbox/ref` beneath the
    /// read-write `/sandbox` (refused by `policy.landlock`; upstream accepts
    /// it).
    pub const POLICY_RO_BENEATH_RW_YAML: &str = "version: 1
filesystem_policy:
  include_workdir: true
  read_only: [/usr, /lib, /etc, /sandbox/ref]
  read_write: [/sandbox, /tmp]
landlock:
  compatibility: hard_requirement
";

    /// A policy with the read-only path `/tmp/cache` and no read-write
    /// `/tmp`: accepted for a sandbox upstream does not treat as networked,
    /// refused for one it does, since upstream then adds `/tmp` read-write.
    pub const POLICY_TMP_CACHE_YAML: &str = "version: 1
filesystem_policy:
  include_workdir: true
  read_only: [/usr, /lib, /etc, /tmp/cache]
  read_write: [/sandbox]
landlock:
  compatibility: hard_requirement
";

    /// OpenShell's reported policy hash for `yaml`.
    pub fn policy_hash(yaml: &str) -> String {
        format!("sha256:{}", sha256(yaml.as_bytes()).to_hex())
    }

    /// The base gateway.toml (the manifest pins its SHA-256).
    pub const GATEWAY_TOML_BASE: &str =
        "# vopenshell test gateway.toml\n[openshell]\nversion = 1\n";

    /// `openshell-gateway --version`.
    pub const GATEWAY_VERSION: &str = "openshell-gateway 0.1.3-dev.61+g8719fc9f3";

    /// The provisioning certificate's notAfter.
    pub fn provision_not_after() -> u64 {
        TEST_NOW + 12 * 3600
    }

    /// SHA-256 of the uploaded tar.
    pub fn tar_sha256() -> Digest32 {
        sha256(b"vopenshell.test.image.tar.agent")
    }

    /// The Docker image ID of the uploaded image (a stand-in digest; on the
    /// appliance the index or manifest digest, not the config digest).
    pub fn image_id() -> String {
        format_sha256_ref(&sha256(b"vopenshell.test.image.config.agent"))
    }

    /// The workload container ID of `sandbox`.
    pub fn workload_id(sandbox: &str) -> String {
        sha256(format!("vopenshell.test.container.workload.{sandbox}").as_bytes()).to_hex()
    }

    /// The supervisor container ID of `sandbox`.
    pub fn supervisor_id(sandbox: &str) -> String {
        sha256(format!("vopenshell.test.container.supervisor.{sandbox}").as_bytes()).to_hex()
    }

    /// The pinned supervisor image ID (`sha256:<hex>`).
    pub fn supervisor_image_id() -> String {
        format_sha256_ref(&sha256(b"vopenshell.test.supervisor"))
    }

    /// Caller key `n` (an Ed25519 public key derived from a public label).
    pub fn caller_key(n: u8) -> [u8; 32] {
        ed25519_dalek::SigningKey::from_bytes(&label_seed(&format!("caller-{n}")))
            .verifying_key()
            .to_bytes()
    }

    /// Unit invocation ID.
    pub fn invocation(unit: &str) -> String {
        sha256(unit.as_bytes()).to_hex()[..32].to_string()
    }

    /// The units of every `live` record.
    pub fn units() -> LiveUnits {
        LiveUnits {
            dockerd: invocation("docker.service"),
            openshell_gateway: invocation("openshell-gateway.service"),
            vopenshell_guest: invocation("vopenshell-guest-endpoint.service"),
        }
    }
}

fn manifest(platform: Platform) -> ReleaseManifest {
    ReleaseManifest {
        version: 1,
        platform,
        release_id: values::release_id(),
        image_name: "vos-test-image".into(),
        openshell_commit: "8719fc9f37a93dd96435cf6753ae53c8ee8809e6".into(),
        golden_pcrs: vopenshell_protocol::GOLDEN_PCRS
            .iter()
            .map(|&i| (i, synthetic_pcr(i)))
            .collect(),
        recorded_pcrs: BTreeMap::new(),
        artifacts: [
            (
                crate::runtimes::openshell::ARTIFACT_GATEWAY_TOML.to_string(),
                sha256(values::GATEWAY_TOML_BASE.as_bytes()),
            ),
            (
                crate::runtimes::openshell::ARTIFACT_SUPERVISOR_IMAGE.to_string(),
                sha256(b"vopenshell.test.supervisor"),
            ),
        ]
        .into(),
        tcb_floor: match platform {
            Platform::GcpSnp | Platform::Mock => Some(TcbVersion {
                bootloader: 3,
                tee: 0,
                snp: 8,
                microcode: 115,
            }),
            Platform::GcpTdx => None,
        },
        tdx: match platform {
            Platform::GcpSnp | Platform::Mock => None,
            Platform::GcpTdx => Some(TdxReference {
                mrtd: values::tdx_mrtd(),
                min_tcb_evaluation_data_number: 0,
                firmware_sha384: None,
                rtmr1: None,
                rtmr2: None,
                rtmr0: None,
            }),
        },
    }
}

/// The deploy request of a spec's deployment: in restricted mode the
/// callers are the owner key and callers 1 and 2.
fn deploy_request(spec: &FixtureSpec, owner: &[u8; 32]) -> DeployRequest {
    let d = spec.deployment;
    DeployRequest {
        version: DEPLOY_REQUEST_VERSION,
        boot_id: values::boot_id(),
        access: spec.access,
        callers: if d.per_caller {
            [1, 2, 3]
                .map(values::caller_key)
                .iter()
                .map(|k| Base64Bytes(k.to_vec()))
                .collect()
        } else if spec.access == AccessMode::Restricted {
            std::iter::once(*owner)
                .chain([1, 2].map(values::caller_key))
                .map(|k| Base64Bytes(k.to_vec()))
                .collect()
        } else {
            Vec::new()
        },
        image: match d.image {
            ImageKind::Upload => ImageSource::Upload {
                tar_sha256: values::tar_sha256(),
                tar_size: 4096,
            },
        },
        providers: if d.provider {
            vec![ProviderRef {
                name: "gh".into(),
                provider_type: "github".into(),
            }]
        } else {
            Vec::new()
        },
        sandbox: SandboxSpec {
            name: "demo".into(),
            policy_yaml: d.policy_yaml.into(),
            command: vec![
                "python3".into(),
                "-m".into(),
                "http.server".into(),
                "8080".into(),
            ],
            env: BTreeMap::from([("LOG_LEVEL".to_string(), "info".to_string())]),
            services: vec![
                ServiceSpec::default_route(8080),
                ServiceSpec {
                    name: "term".into(),
                    port: 7681,
                    websocket: d.websocket,
                    max_request_bytes: 1024 * 1024,
                    max_sessions: u32::from(d.websocket),
                },
            ],
            interactive: d.interactive,
            resources: d.resources,
        },
        isolation: d
            .per_caller
            .then_some(vopenshell_protocol::Isolation::PerCaller),
    }
}

/// Upstream settings snapshots: global (`settings_global`) and sandbox
/// scope (`settings`), agent policy proposals off.
fn settings_global() -> serde_json::Value {
    serde_json::json!({"scope": "global", "settings": {
        "agent_policy_proposals_enabled": "false",
        "proposal_approval_mode": "manual"}})
}

fn settings_sandbox() -> serde_json::Value {
    serde_json::json!({"settings": {
        "agent_policy_proposals_enabled": {"scope": "global", "value": "false"},
        "proposal_approval_mode": {"scope": "global", "value": "manual"}}})
}

/// The effective policy OpenShell reports for the sandbox `s` with the
/// admitted `providers`: its policy after upstream's conversion (the model
/// of `vopenshell-policy-check`), plus the rule of each provider and, when
/// the sandbox is then networked, the supervisor's baseline paths that the
/// policy does not list, appended in upstream's order.
fn effective_policy(s: &SandboxSpec, providers: &[ProviderRef]) -> serde_json::Value {
    let mut v = vopenshell_policy_check::model_conversion(&s.policy_yaml).expect("policy");
    for p in providers {
        let key = provider_rule_key(&p.name);
        v["network_policies"][&key] = serde_json::json!({
            "name": key,
            "endpoints": [{"host": "api.github.com", "port": 443}],
            "binaries": [{"path": "/usr/bin/gh"}]
        });
    }
    let networked = v
        .get("network_policies")
        .and_then(serde_json::Value::as_object)
        .is_some_and(|m| !m.is_empty());
    if networked {
        let fs = &mut v["filesystem_policy"];
        let list = |fs: &serde_json::Value, key: &str| -> Vec<String> {
            fs[key]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|p| p.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default()
        };
        let (ro, rw) = (list(fs, "read_only"), list(fs, "read_write"));
        let added_ro = vopenshell_policy_check::baseline_read_only_additions(&ro, &rw);
        let added_rw: Vec<String> =
            vopenshell_policy_check::baseline_read_write_additions(&ro, &rw)
                .into_iter()
                .filter(|p| !added_ro.contains(p))
                .collect();
        fs["read_only"] = serde_json::json!([ro, added_ro].concat());
        fs["read_write"] = serde_json::json!([rw, added_rw].concat());
    }
    v
}

/// The PIDs limit READBACK records for a sandbox with limits (upstream's
/// default `sandbox_pids_limit`).
const FIXTURE_PIDS_LIMIT: i64 = 2048;

fn workload_projection(
    container_id: &str,
    image_id: &str,
    resources: Option<&vopenshell_protocol::SandboxResources>,
) -> WorkloadProjection {
    WorkloadProjection {
        container_id: container_id.into(),
        image_id: image_id.into(),
        network_mode: "none".into(),
        cap_drop: vec!["ALL".into()],
        cap_add: Vec::new(),
        privileged: false,
        readonly_rootfs: false,
        no_new_privileges: true,
        security_opt: vec![
            "apparmor=unconfined".into(),
            "no-new-privileges:true".into(),
        ],
        pid_mode: String::new(),
        ipc_mode: "private".into(),
        uts_mode: String::new(),
        userns_mode: String::new(),
        cgroupns_mode: "private".into(),
        devices: Vec::new(),
        device_requests: Vec::new(),
        mounts: vec![MountSummary {
            kind: "volume".into(),
            destination: "/sandbox".into(),
            read_only: false,
            source: None,
            volume: None,
        }],
        resources: resources
            .map(|r| vopenshell_protocol::ResourcesReadback::expected(r, FIXTURE_PIDS_LIMIT)),
    }
}

fn live_container(
    id: &str,
    name: String,
    started_at: String,
    image_id: &str,
    role: ContainerRole,
    owner: &str,
) -> LiveContainer {
    LiveContainer {
        id: id.into(),
        name,
        running: true,
        started_at,
        restart_count: 0,
        image_id: image_id.into(),
        role,
        owner: owner.into(),
    }
}

/// Builds a ledger body by body, applying each to a [`LedgerTracker`] so
/// every fixture ledger satisfies the ledger rules.
struct LedgerBuilder {
    tracker: LedgerTracker,
    bodies: Vec<EventBody>,
}

impl LedgerBuilder {
    fn push(&mut self, body: EventBody) {
        if let Err(e) = self.tracker.apply(&body) {
            panic!("fixture {} refused: {e}", body.kind());
        }
        self.bodies.push(body);
    }

    /// GENESIS, OWNER_KEY, ENDPOINT_KEY, GATEWAY_READY.
    fn boot(spec: &FixtureSpec, owner: &ed25519_dalek::SigningKey) -> Self {
        let mut b = Self {
            tracker: vopenshell_policy_check::ledger_tracker(),
            bodies: Vec::new(),
        };
        b.push(EventBody::Genesis(GenesisBody {
            boot_id: values::boot_id(),
            platform: spec.platform,
            release_id: values::release_id(),
            pcr8_start: Digest32::ZERO,
            attestd_version: "0.1.0".into(),
        }));
        b.push(EventBody::OwnerKey(OwnerKeyBody {
            owner_pubkey_b64: Base64Bytes(owner.verifying_key().to_bytes().to_vec()),
            access: spec.access,
        }));
        b.push(EventBody::EndpointKey(EndpointKeyBody {
            spki_sha256: values::endpoint_spki_sha256(),
        }));
        b.push(EventBody::GatewayReady(GatewayReadyBody {
            gateway_version: values::GATEWAY_VERSION.into(),
            gateway_toml_sha256: sha256(values::GATEWAY_TOML_BASE.as_bytes()),
            ca_cert_sha256: sha256(b"vopenshell.test.ca.crt"),
            ca_key_destroyed: true,
            provision_cert_sha256: sha256(b"vopenshell.test.provision.crt"),
            provision_cert_not_after: values::provision_not_after(),
        }));
        b
    }

    /// ADMIT, IMAGE, READBACK and CLOSED of `req`. The sandbox reads back
    /// exactly its admitted routes and, when `include_workdir` is in effect
    /// for its policy, `workspace_root`; CLOSED re-reads it unchanged.
    fn deploy(
        &mut self,
        req: DeployRequest,
        owner: &ed25519_dalek::SigningKey,
        workspace_root: &str,
    ) {
        self.push(EventBody::Admit(Box::new(AdmitBody {
            request_sha256: req.digest().expect("digest"),
            signature_b64: sign_deploy(owner, &req),
            request: req.clone(),
        })));
        let image_id = values::image_id();
        self.push(EventBody::Image(ImageBody {
            image_id: image_id.clone(),
            repo_digests: Vec::new(),
        }));
        let s = &req.sandbox;
        let effective = effective_policy(s, &req.providers);
        let include = vopenshell_policy_check::include_workdir_effective(&s.policy_yaml)
            .expect("include_workdir");
        let mut containers = Vec::new();
        let mut entries = Vec::new();
        for name in req.sandbox_names() {
            let (w, sup) = (values::workload_id(&name), values::supervisor_id(&name));
            containers.push(live_container(
                &w,
                format!("openshell-sandbox-{name}"),
                "2026-10-05T21:50:00.123456789Z".into(),
                &image_id,
                ContainerRole::Workload,
                &name,
            ));
            containers.push(live_container(
                &sup,
                format!("openshell-supervisor-{name}"),
                "2026-10-05T21:49:59.987654321Z".into(),
                &values::supervisor_image_id(),
                ContainerRole::Supervisor,
                &name,
            ));
            let mut workload = workload_projection(&w, &image_id, s.resources.as_ref());
            if req.is_per_caller() {
                for m in &mut workload.mounts {
                    m.volume = Some(format!("openshell-channel-{name}"));
                }
            }
            entries.push(SandboxReadback {
                sandbox: name.clone(),
                admission: AdmissionTuple {
                    state: "accepted".into(),
                    policy_version: 1,
                    policy_hash: values::policy_hash(&s.policy_yaml),
                    config_revision: 1,
                    provider_env_revision: u64::from(!req.providers.is_empty()),
                },
                effective_policy_sha256: sha256(&canonical_bytes(&effective).expect("canonical")),
                effective_policy: effective.clone(),
                settings: settings_sandbox(),
                workload,
                workload_container_id: w,
                supervisor_container_id: sup,
                supervisor_image_id: values::supervisor_image_id(),
                services: s.services.iter().map(ServiceReadback::expected).collect(),
                workspace_root: include.then(|| workspace_root.to_string()),
            });
        }
        let mut live = LiveState {
            containers,
            units: values::units(),
        };
        live.normalize();
        let mut entries = entries.into_iter();
        let readback = ReadbackBody {
            settings_global: settings_global(),
            sandbox: entries.next().expect("one sandbox"),
            live,
            more_sandboxes: entries.collect(),
        };
        let closed = ClosedBody {
            destroyed: CLOSED_DESTROYED.map(String::from).to_vec(),
            admin_rpc_without_cert_refused: true,
            server_cert_as_client_refused: true,
            sandbox: readback.sandbox.state().expect("sandbox state"),
            settings_global_sha256: readback.settings_global_sha256().expect("settings"),
            more_sandboxes: readback
                .more_sandboxes
                .iter()
                .map(|sb| sb.state().expect("sandbox state"))
                .collect(),
        };
        self.push(EventBody::Readback(Box::new(readback)));
        self.push(EventBody::Closed(Box::new(closed)));
    }
}

/// The ledger bodies for a spec, in order, and the `live` of its READBACK
/// (empty before deploy).
fn ledger_bodies(
    spec: &FixtureSpec,
    owner: &ed25519_dalek::SigningKey,
) -> (Vec<EventBody>, LiveState) {
    let mut b = LedgerBuilder::boot(spec, owner);
    if spec.stage == Stage::Deployed {
        b.deploy(
            deploy_request(spec, &owner.verifying_key().to_bytes()),
            owner,
            spec.deployment.workspace_root,
        );
    }
    let live = b
        .tracker
        .readback_live()
        .cloned()
        .unwrap_or_else(|| LiveState {
            containers: Vec::new(),
            units: values::units(),
        });
    (b.bodies, live)
}

/// The PCR 8 value after extending every event's recomputed digest from
/// zero, ignoring the phase rules (what a vTPM would hold).
pub fn raw_ledger_head(events: &[LedgerEvent]) -> Digest32 {
    events.iter().fold(Digest32::ZERO, |head, ev| {
        let d = event_digest(ev.seq, ev.kind, &ev.body).unwrap_or(ev.digest);
        pcr_extend(&head, &d)
    })
}

impl Fixture {
    /// Builds a complete fixture for `spec`.
    pub fn build(spec: &FixtureSpec) -> Fixture {
        let owner = test_owner_key();
        let (bodies, live) = ledger_bodies(spec, &owner);
        let events: Vec<LedgerEvent> = bodies
            .iter()
            .enumerate()
            .map(|(seq, b)| {
                LedgerEvent::new(seq as u64, b.kind(), b.to_value().expect("body")).expect("event")
            })
            .collect();
        let test_tpm = |pki: &TestPki| TpmEvidence {
            ak_public_b64: Base64Bytes(pki.ak_tpmt_public.clone()),
            ak_cert_der_b64: Base64Bytes(pki.ak_cert_der.clone()),
            ak_intermediates_der_b64: Vec::new(),
            quote_attest_b64: Base64Bytes::default(),
            quote_signature_b64: Base64Bytes::default(),
            pcr_bank: HashAlg::Sha256,
            pcrs: BTreeMap::new(),
            event_log_b64: None,
        };
        let (anchors, tpm, snp, tdx, mock) = match spec.platform {
            Platform::Mock => (
                TrustAnchors {
                    mock_signer_pubkeys: vec![MockSigner::fixed().public_key()],
                    ..TrustAnchors::default()
                },
                None,
                None,
                None,
                Some(
                    MockSigner::fixed()
                        .sign(&Digest64::ZERO, &synthetic_pcrs(&Digest32::ZERO))
                        .expect("mock"),
                ),
            ),
            Platform::GcpSnp => {
                let pki = TestPki::get();
                (
                    pki.anchors(),
                    Some(test_tpm(pki)),
                    Some(SnpEvidence {
                        report_b64: Base64Bytes::default(),
                        vmpl: vopenshell_protocol::evidence::GCE_SNP_REPORT_VMPL,
                        cert_table_b64: None,
                        vcek_der_b64: Some(Base64Bytes(pki.vcek_der.clone())),
                    }),
                    None,
                    None,
                )
            }
            Platform::GcpTdx => {
                let pki = TestPki::get();
                (
                    pki.tdx_anchors(),
                    Some(test_tpm(pki)),
                    None,
                    Some(TdxEvidence {
                        quote_b64: Base64Bytes::default(),
                        ccel_b64: None,
                    }),
                    None,
                )
            }
        };
        let bundle = EvidenceBundle {
            version: EVIDENCE_VERSION,
            platform: spec.platform,
            nonce_b64: Base64Bytes(values::nonce()),
            boot_id: values::boot_id(),
            endpoint_spki_sha256: values::endpoint_spki_sha256(),
            live,
            ledger: events,
            rd: Digest64::ZERO,
            tpm,
            snp,
            tdx,
            mock,
        };
        let mut f = Fixture {
            spec: *spec,
            owner_pubkey: owner.verifying_key().to_bytes(),
            request: RequestContext {
                nonce: values::nonce(),
                tls_peer_spki_sha256: Some(values::endpoint_spki_sha256()),
                expected_owner_pubkey: owner.verifying_key().to_bytes(),
                expected_access: spec.access,
                stage: spec.stage,
            },
            bundle,
            manifest: manifest(spec.platform),
            anchors,
            collateral: match spec.platform {
                Platform::GcpSnp | Platform::Mock => Collateral::default(),
                Platform::GcpTdx => Collateral {
                    tdx: Some(TdxTestPki::get().collateral()),
                    ..Collateral::default()
                },
            },
            policy: LocalPolicy {
                allow_mock: spec.platform == Platform::Mock,
                ..LocalPolicy::default()
            },
            now_unix: TEST_NOW,
            tdx_overrides: TdxQuoteOverrides::default(),
        };
        f.resign();
        f
    }

    /// Gives a gcp-tdx fixture RTMR references: the manifest's TDX
    /// reference becomes [`td_boot_reference`], every quote from now on has
    /// `boot`'s RTMRs and the MROWNER of [`values::gce_instance`] (the AK
    /// certificate's instance), the bundle carries `boot`'s CC event log if
    /// `with_ccel` (none otherwise), and the evidence is attested again. The
    /// policy is left as it is (no anchor: the default `td+vtpm`).
    pub fn with_tdx_rtmrs(&mut self, boot: &TdBoot, with_ccel: bool) {
        assert_eq!(self.bundle.platform, Platform::GcpTdx, "gcp-tdx only");
        self.manifest.tdx = Some(td_boot_reference());
        self.tdx_overrides.rtmrs = Some(boot.rtmrs());
        self.tdx_overrides.mrowner = Some(values::gce_instance().mrowner().expect("instance").0);
        self.bundle.tdx.as_mut().expect("tdx section").ccel_b64 =
            with_ccel.then(|| Base64Bytes(boot.ccel()));
        self.resign();
    }

    /// Re-attests the current bundle state like an honest attester would:
    /// recomputes PCR 8 from the ledger (ignoring phase rules), rd from the
    /// bundle's nonce and `live`, and fresh platform evidence.
    pub fn resign(&mut self) {
        self.resign_with_report_tweak(|_| {});
    }

    /// Like [`Fixture::resign`], with a change to the SNP report before it
    /// is signed (gcp-snp), or to the TDX quote's header and TD report body
    /// before they are signed (gcp-tdx, after [`Fixture::tdx_overrides`]);
    /// mock ignores it.
    pub fn resign_with_report_tweak(&mut self, tweak: impl FnOnce(&mut [u8])) {
        let (rd, pcrs) = self.rebind_rd();
        self.attest(&rd, pcrs, tweak);
    }

    /// Like [`Fixture::resign`], with `edit` applied to the PCR values the
    /// platform quotes (the vTPM's on gcp-snp and gcp-tdx, the mock
    /// signer's on mock), for example a PCR 8 that is not the ledger head.
    pub fn resign_with_pcrs(&mut self, edit: impl FnOnce(&mut BTreeMap<u8, Digest32>)) {
        let (rd, mut pcrs) = self.rebind_rd();
        edit(&mut pcrs);
        self.attest(&rd, pcrs, |_| {});
    }

    /// Fresh platform evidence for `rd` and `pcrs`.
    fn attest(
        &mut self,
        rd: &Digest64,
        pcrs: BTreeMap<u8, Digest32>,
        tweak: impl FnOnce(&mut [u8]),
    ) {
        let b = &mut self.bundle;
        match b.platform {
            Platform::Mock => {
                b.mock = Some(MockSigner::fixed().sign(rd, &pcrs).expect("mock evidence"));
            }
            Platform::GcpSnp => {
                let pki = TestPki::get();
                let report = pki.snp_report(rd, tweak);
                let qd = compute_qd(rd, &report);
                let (attest, sig) = pki.quote(&qd, &pcrs);
                let tpm = b.tpm.as_mut().expect("tpm section");
                tpm.quote_attest_b64 = Base64Bytes(attest);
                tpm.quote_signature_b64 = Base64Bytes(sig);
                tpm.pcrs = pcrs;
                b.snp.as_mut().expect("snp section").report_b64 = Base64Bytes(report);
            }
            Platform::GcpTdx => {
                let overrides = self.tdx_overrides.clone();
                let quote = TestPki::get().tdx_quote(rd, |q| {
                    overrides.apply(q);
                    tweak(q);
                });
                self.attest_tdx_quote(rd, pcrs, quote);
            }
        }
    }

    /// Like [`Fixture::resign`] for gcp-tdx, with `edit` applied to the
    /// parts of the TDX quote (for example its embedded PCK chain) before
    /// the quote and the QE report are signed again.
    pub fn resign_with_tdx_parts(&mut self, edit: impl FnOnce(&mut TdxQuoteParts)) {
        assert_eq!(self.bundle.platform, Platform::GcpTdx, "gcp-tdx only");
        let (rd, pcrs) = self.rebind_rd();
        let pki = TdxTestPki::get();
        let overrides = self.tdx_overrides.clone();
        let mut parts = pki.quote_parts(&rd, |q| overrides.apply(q));
        edit(&mut parts);
        pki.sign_parts(&mut parts);
        self.attest_tdx_quote(&rd, pcrs, parts.encode());
    }

    /// Recomputes PCR 8 from the ledger and rd from the bundle (stored in
    /// the bundle); returns rd and the quoted PCRs.
    fn rebind_rd(&mut self) -> (Digest64, BTreeMap<u8, Digest32>) {
        let b = &mut self.bundle;
        let head = raw_ledger_head(&b.ledger);
        let ak_public_sha256 = match b.platform {
            Platform::Mock => sha256(&MockSigner::fixed().public_key()),
            Platform::GcpSnp | Platform::GcpTdx => sha256(&TestPki::get().ak_tpmt_public),
        };
        let rd = compute_rd(&RdInput {
            nonce: b.nonce_b64.as_slice(),
            boot_id: b.boot_id,
            ak_public_sha256,
            endpoint_spki_sha256: b.endpoint_spki_sha256,
            live_hash: b.live.live_hash().expect("live hash"),
            ledger_len: b.ledger.len() as u64,
            ledger_head: head,
        })
        .expect("rd");
        b.rd = rd;
        (rd, synthetic_pcrs(&head))
    }

    /// Stores `quote` as the bundle's TDX quote and a vTPM quote over
    /// `qd = compute_qd(rd, quote)` and `pcrs`.
    fn attest_tdx_quote(&mut self, rd: &Digest64, pcrs: BTreeMap<u8, Digest32>, quote: Vec<u8>) {
        let b = &mut self.bundle;
        let qd = compute_qd(rd, &quote);
        let (attest, sig) = TestPki::get().quote(&qd, &pcrs);
        let tpm = b.tpm.as_mut().expect("tpm section");
        tpm.quote_attest_b64 = Base64Bytes(attest);
        tpm.quote_signature_b64 = Base64Bytes(sig);
        tpm.pcrs = pcrs;
        b.tdx.as_mut().expect("tdx section").quote_b64 = Base64Bytes(quote);
    }

    /// The appraisal input.
    pub fn input(&self) -> AppraisalInput<'_> {
        AppraisalInput {
            evidence: &self.bundle,
            request: &self.request,
            collateral: &self.collateral,
            reference: &self.manifest,
            policy: &self.policy,
            anchors: &self.anchors,
            now_unix: self.now_unix,
            claim_tree_version: ClaimTreeVersion::CURRENT,
        }
    }

    /// Appraises the fixture.
    pub fn appraise(&self) -> ClaimTree {
        crate::appraise(&self.input())
    }

    /// The position of the `n`-th (0-based) event of `kind`.
    pub fn event_index(&self, kind: EventKind, n: usize) -> usize {
        self.bundle
            .ledger
            .iter()
            .enumerate()
            .filter(|(_, e)| e.kind == kind)
            .nth(n)
            .map(|(i, _)| i)
            .expect("event present")
    }

    /// Replaces the body of the `n`-th (0-based) event of `kind` with
    /// `edit(body)` and recomputes its digest (the ledger stays internally
    /// consistent; call [`Fixture::resign`] to re-attest it).
    pub fn edit_nth_event(
        &mut self,
        kind: EventKind,
        n: usize,
        edit: impl FnOnce(&mut serde_json::Value),
    ) {
        let i = self.event_index(kind, n);
        let ev = &mut self.bundle.ledger[i];
        edit(&mut ev.body);
        ev.digest = event_digest(ev.seq, ev.kind, &ev.body).expect("digest");
    }

    /// [`Fixture::edit_nth_event`] of the first event of `kind`.
    pub fn edit_event(&mut self, kind: EventKind, edit: impl FnOnce(&mut serde_json::Value)) {
        self.edit_nth_event(kind, 0, edit);
    }

    /// Appends an event with a correct digest.
    pub fn push_event(&mut self, kind: EventKind, body: serde_json::Value) {
        let seq = self.bundle.ledger.len() as u64;
        self.bundle
            .ledger
            .push(LedgerEvent::new(seq, kind, body).expect("event"));
    }

    /// Keeps the first `len` events, sets evidence-time `live` to the
    /// `live` of READBACK if it is left (an empty record without it), as an
    /// honest attester would show it, and re-attests.
    pub fn truncate(&mut self, len: usize) {
        self.bundle.ledger.truncate(len);
        self.bundle.live = self
            .bundle
            .ledger
            .iter()
            .find(|e| e.kind == EventKind::Readback)
            .map(|e| serde_json::from_value(e.body["live"].clone()).expect("READBACK live"))
            .unwrap_or_else(|| LiveState {
                containers: Vec::new(),
                units: values::units(),
            });
        self.resign();
    }

    /// Changes READBACK's body with `edit` and CLOSED's re-read to match it
    /// (the sandbox state and the global settings digest of the edited
    /// READBACK, as a guest that reports consistently would write them),
    /// recomputes both digests and re-attests. A READBACK that no longer
    /// parses leaves CLOSED as it was.
    pub fn edit_readback(&mut self, edit: impl FnOnce(&mut serde_json::Value)) {
        self.edit_event(EventKind::Readback, edit);
        let i = self.event_index(EventKind::Readback, 0);
        let reread = serde_json::from_value::<ReadbackBody>(self.bundle.ledger[i].body.clone())
            .ok()
            .and_then(|rb| Some((rb.sandbox.state().ok()?, rb.settings_global_sha256().ok()?)));
        if let Some((state, settings)) = reread
            && self
                .bundle
                .ledger
                .iter()
                .any(|e| e.kind == EventKind::Closed)
        {
            let more: Vec<serde_json::Value> =
                serde_json::from_value::<ReadbackBody>(self.bundle.ledger[i].body.clone())
                    .map(|rb| {
                        rb.more_sandboxes
                            .iter()
                            .filter_map(|sb| sb.state().ok())
                            .map(|st| serde_json::to_value(st).expect("state"))
                            .collect()
                    })
                    .unwrap_or_default();
            self.edit_event(EventKind::Closed, |b| {
                b["sandbox"] = serde_json::to_value(state).expect("state");
                b["settings_global_sha256"] = serde_json::to_value(settings).expect("digest");
                if !more.is_empty() {
                    b["more_sandboxes"] = serde_json::Value::Array(more);
                }
            });
        }
        self.resign();
    }

    /// Changes evidence-time `live` with `edit`, normalizes it and
    /// re-attests.
    pub fn edit_live(&mut self, edit: impl FnOnce(&mut LiveState)) {
        edit(&mut self.bundle.live);
        self.bundle.live.normalize();
        self.resign();
    }
}

/// The ids of every failing check, sorted: each claim with status FAIL
/// that has no children (the top-level claims that aggregate their
/// children are left out). Not deduplicated, so a duplicate id shows
/// twice.
pub fn failing_checks(tree: &ClaimTree) -> Vec<String> {
    fn walk(c: &vopenshell_protocol::Claim, out: &mut Vec<String>) {
        if c.status == ClaimStatus::Fail && c.children.is_empty() {
            out.push(c.id.clone());
        }
        for ch in &c.children {
            walk(ch, out);
        }
    }
    let mut out = Vec::new();
    for c in &tree.claims {
        walk(c, &mut out);
    }
    out.sort();
    out
}

// ---------------------------------------------------------------------------
// Fixture files.

/// A self-contained appraisal vector: inputs and the expected outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FixtureFile {
    /// File stem.
    pub name: String,
    /// What the vector shows.
    pub description: String,
    /// Expected verdict.
    pub expected_verdict: Verdict,
    /// Expected failing checks ([`failing_checks`]).
    pub expected_failures: Vec<String>,
    /// Appraisal time.
    pub now_unix: u64,
    /// Caller context.
    pub request: RequestRecord,
    /// Local policy.
    pub policy: PolicyRecord,
    /// Trust anchors (test anchors, never the built-in ones).
    pub anchors: AnchorsRecord,
    /// Collateral.
    pub collateral: CollateralRecord,
    /// Release manifest.
    pub manifest: ReleaseManifest,
    /// The bundle.
    pub bundle: EvidenceBundle,
}

impl FixtureFile {
    /// Serializes a fixture with its expected outcome.
    pub fn from_fixture(
        name: &str,
        description: &str,
        f: &Fixture,
        expected_verdict: Verdict,
        expected_failures: &[&str],
    ) -> Self {
        let mut failures: Vec<String> = expected_failures.iter().map(|s| s.to_string()).collect();
        failures.sort();
        Self {
            name: name.into(),
            description: description.into(),
            expected_verdict,
            expected_failures: failures,
            now_unix: f.now_unix,
            request: RequestRecord::from_request(&f.request),
            policy: PolicyRecord::from_policy(&f.policy),
            anchors: AnchorsRecord::from_anchors(&f.anchors),
            collateral: CollateralRecord::from_collateral(&f.collateral),
            manifest: f.manifest.clone(),
            bundle: f.bundle.clone(),
        }
    }

    /// Rebuilds the appraisal inputs.
    pub fn parts(&self) -> Result<(RequestContext, LocalPolicy, TrustAnchors, Collateral), String> {
        let e = |e: crate::record::RecordError| e.to_string();
        Ok((
            self.request.to_request().map_err(e)?,
            self.policy.to_policy().map_err(e)?,
            self.anchors.to_anchors().map_err(e)?,
            self.collateral.to_collateral(),
        ))
    }

    /// Appraises the vector.
    pub fn appraise(&self) -> Result<ClaimTree, String> {
        let (request, policy, anchors, collateral) = self.parts()?;
        Ok(crate::appraise(&AppraisalInput {
            evidence: &self.bundle,
            request: &request,
            collateral: &collateral,
            reference: &self.manifest,
            policy: &policy,
            anchors: &anchors,
            now_unix: self.now_unix,
            claim_tree_version: ClaimTreeVersion::CURRENT,
        }))
    }
}

/// The digest of a fixture's ADMIT.
fn admit_digest(f: &Fixture) -> Digest32 {
    let i = f.event_index(EventKind::Admit, 0);
    Digest32::from_hex(
        f.bundle.ledger[i].body["request_sha256"]
            .as_str()
            .expect("request_sha256"),
    )
    .expect("digest")
}

/// Every fixture vector under `crates/verifier/tests/fixtures/mock/`.
pub fn fixture_catalog() -> Vec<FixtureFile> {
    use AccessMode::{Public, Restricted};
    use EventKind as K;
    use Stage::{Deployed, PreDeploy};
    let mut out = Vec::new();
    let mut add = |name: &str,
                   desc: &str,
                   spec: FixtureSpec,
                   change: &dyn Fn(&mut Fixture),
                   verdict: Verdict,
                   failures: &[&str]| {
        let mut f = Fixture::build(&spec);
        change(&mut f);
        out.push(FixtureFile::from_fixture(name, desc, &f, verdict, failures));
    };
    let none = |_: &mut Fixture| {};
    let with = |access, deployment| FixtureSpec::mock(access, Deployed).with_deployment(deployment);

    // Passing vectors.
    add(
        "mock-restricted-deployed",
        "Mock platform, restricted access (the owner key and callers 1 and 2), one deployment: an uploaded image, sandbox demo declared interactive with the default route and the WebSocket route term, read back with exactly those routes and the workspace root /sandbox, and CLOSED: every claim passes (with the mock assumption).",
        FixtureSpec::mock(Restricted, Deployed),
        &none,
        Verdict::Pass,
        &[],
    );
    add(
        "mock-restricted-predeploy",
        "Mock platform before deploy: the ledger ends at GATEWAY_READY.",
        FixtureSpec::mock(Restricted, PreDeploy),
        &none,
        Verdict::Pass,
        &[],
    );
    add(
        "mock-restricted-callers-expectations",
        "Mock platform, restricted access (the owner key and callers 1 and 2), and every expectation about the deployment set: the request digest, the image (the pinned digest), the policy YAML and policy hash, the whole caller set and caller 2's key.",
        with(Restricted, Deployment::STANDARD),
        &|f| {
            f.policy.expected_deploy = Some(admit_digest(f));
            f.policy.expected_image =
                Some(parse_sha256_ref(&values::image_id()).expect("image id"));
            f.policy.expected_policy = Some(values::POLICY_YAML.into());
            f.policy.expected_policy_hash = Some(values::policy_hash(values::POLICY_YAML));
            f.policy.expected_callers =
                Some([f.owner_pubkey, values::caller_key(1), values::caller_key(2)].into());
            f.policy.caller_pubkey = Some(values::caller_key(2));
        },
        Verdict::Pass,
        &[],
    );
    add(
        "mock-restricted-provider",
        "Mock platform, restricted access: the deployment admits provider gh, so upstream treats the sandbox as networked; its provider rule and baseline paths are listed, and the Landlock rules hold with them.",
        with(Restricted, Deployment::PROVIDER),
        &none,
        Verdict::Pass,
        &[],
    );
    // Resource limits: the sandbox declares a CPU and a memory limit and
    // READBACK records what Docker reports for its workload container.
    let limited = Deployment {
        resources: Some(vopenshell_protocol::SandboxResources {
            cpu_millis: Some(1500),
            memory_bytes: Some(512 << 20),
        }),
        ..Deployment::STANDARD
    };
    add(
        "mock-restricted-resource-limits",
        "Mock platform, restricted access: the sandbox declares a CPU limit of 1500 millicores and a memory limit of 512 MiB, and READBACK records exactly those limits for the workload container with upstream's PIDs limit 2048; workload.resources passes.",
        with(Restricted, limited),
        &none,
        Verdict::Pass,
        &[],
    );
    add(
        "neg-resources-cpu-mismatch",
        "With resource limits: READBACK shows the workload container without the signed CPU limit (NanoCpus 0): refused at replay.",
        with(Restricted, limited),
        &|f| {
            f.edit_event(K::Readback, |b| {
                b["sandbox"]["workload"]["resources"]["nano_cpus"] = serde_json::json!(0)
            });
            f.resign();
        },
        Verdict::Fail,
        &["ledger.replay"],
    );
    add(
        "neg-resources-cgroup-unlimited",
        "With resource limits: Docker reports the signed memory limit, but the workload container's own cgroup reads memory.max max: refused at replay.",
        with(Restricted, limited),
        &|f| {
            f.edit_event(K::Readback, |b| {
                b["sandbox"]["workload"]["resources"]["cgroup"]["memory_max"] =
                    serde_json::json!(-1)
            });
            f.resign();
        },
        Verdict::Fail,
        &["ledger.replay"],
    );
    add(
        "neg-resources-not-read-back",
        "With resource limits: READBACK records no resource limits for the workload container: refused at replay.",
        with(Restricted, limited),
        &|f| {
            f.edit_event(K::Readback, |b| {
                b["sandbox"]["workload"]
                    .as_object_mut()
                    .expect("workload projection")
                    .remove("resources");
            });
            f.resign();
        },
        Verdict::Fail,
        &["ledger.replay"],
    );
    add(
        "neg-resources-not-signed",
        "Without resource limits: READBACK records resource limits for the workload container that the request does not sign: refused at replay.",
        with(Restricted, Deployment::STANDARD),
        &|f| {
            f.edit_event(K::Readback, |b| {
                b["sandbox"]["workload"]["resources"] = serde_json::json!({
                    "nano_cpus": 0, "memory_bytes": 0, "pids_limit": 2048,
                    "cgroup": {"cpu_quota": -1, "cpu_period": 100000,
                        "memory_max": -1, "pids_max": 2048}
                })
            });
            f.resign();
        },
        Verdict::Fail,
        &["ledger.replay"],
    );
    add(
        "mock-public-no-websocket",
        "Mock platform, public access: no route accepts WebSocket sessions and the sandbox is not declared interactive, so the access mode and what is not proven carry no session text.",
        with(
            Public,
            Deployment {
                websocket: false,
                interactive: false,
                ..Deployment::STANDARD
            },
        ),
        &none,
        Verdict::Pass,
        &[],
    );
    add(
        "gcp-testpki-restricted-deployed",
        "gcp-snp format signed by the test PKI (test AMD chain, test Google chain), restricted access, one deployment.",
        FixtureSpec::gcp(Restricted, Deployed),
        &none,
        Verdict::Pass,
        &[],
    );
    add(
        "gcp-testpki-public-predeploy",
        "gcp-snp format signed by the test PKI, public access, before deploy.",
        FixtureSpec::gcp(Public, PreDeploy),
        &none,
        Verdict::Pass,
        &[],
    );
    add(
        "gcp-testpki-restricted-expectations",
        "gcp-snp test PKI with every optional local expectation set (the request digest, the uploaded image's ID, the policy YAML, the policy hash in upper case, the whole caller set, the owner as caller key, a TCB floor) and the VCEK supplied as collateral instead of in the bundle.",
        FixtureSpec::gcp(Restricted, Deployed),
        &|f| {
            f.policy.expected_deploy = Some(admit_digest(f));
            f.policy.expected_image =
                Some(parse_sha256_ref(&values::image_id()).expect("image ID"));
            f.policy.expected_policy = Some(values::POLICY_YAML.into());
            f.policy.expected_policy_hash = Some(
                values::policy_hash(values::POLICY_YAML)
                    .to_uppercase()
                    .replace("SHA256:", "sha256:"),
            );
            f.policy.expected_callers =
                Some([f.owner_pubkey, values::caller_key(1), values::caller_key(2)].into());
            f.policy.caller_pubkey = Some(f.owner_pubkey);
            f.policy.min_tcb = Some(TcbVersion {
                bootloader: 4,
                tee: 0,
                snp: 29,
                microcode: 222,
            });
            f.collateral.vcek_der = f
                .bundle
                .snp
                .as_mut()
                .unwrap()
                .vcek_der_b64
                .take()
                .map(|v| v.0);
        },
        Verdict::Pass,
        &[],
    );

    add(
        "gcp-tdx-testpki-restricted-deployed",
        "gcp-tdx format: a version 4 TDX quote signed by the test Intel PKI (test Intel SGX root, PCK Platform CA, PCK leaf, TCB signing certificate) with its signed TCB info, QE identity and CRLs as collateral, and the vTPM half signed by the test Google chain; restricted access, one deployment.",
        FixtureSpec::gcp_tdx(Restricted, Deployed),
        &none,
        Verdict::Pass,
        &[],
    );
    add(
        "gcp-tdx-testpki-public-predeploy",
        "gcp-tdx format signed by the test Intel and Google PKIs, public access, before deploy.",
        FixtureSpec::gcp_tdx(Public, PreDeploy),
        &none,
        Verdict::Pass,
        &[],
    );

    add(
        "gcp-tdx-testpki-versioned-module-identity",
        "gcp-tdx: a versioned TDX module (TEE_TCB_SVN[1] = 1) whose MRSIGNERSEAM and SEAMATTRIBUTES are non-zero and match the TCB info's module identity TDX_01 but not its legacy tdxModule (left zero): as in Intel's QVL, the selected identity is the module's reference, so the quote passes.",
        FixtureSpec::gcp_tdx(Restricted, Deployed),
        &|f| {
            const MRSIGNERSEAM: usize = crate::evidence::tdx::HEADER_LEN + 64;
            const SEAMATTRIBUTES: usize = crate::evidence::tdx::HEADER_LEN + 112;
            let signer = Sha384::digest(b"vopenshell.test.tdx.mrsignerseam");
            let attrs = [0x01, 0, 0, 0, 0, 0, 0, 0];
            f.resign_with_report_tweak(|q| {
                q[MRSIGNERSEAM..MRSIGNERSEAM + 48].copy_from_slice(&signer);
                q[SEAMATTRIBUTES..SEAMATTRIBUTES + 8].copy_from_slice(&attrs);
            });
            f.collateral.tdx = Some(TdxTestPki::get().collateral_with_tcb_info(|t| {
                let m = t
                    .tdx_module_identities
                    .iter_mut()
                    .find(|m| m.id == "TDX_01")
                    .expect("TDX_01");
                m.mrsigner = hex::encode_upper(signer);
                m.attributes = hex::encode_upper(attrs);
            }));
        },
        Verdict::Pass,
        &[],
    );

    // Not ready: never PASS, never FAIL for a legitimate intermediate state.
    add(
        "notready-deploy-in-progress",
        "The ledger ends at READBACK: the deployment is in progress (CLOSED is not recorded yet), so ledger.stage, the workload checks, deploy.closed and live are NOT CHECKED; verdict NOT_READY, never PASS.",
        FixtureSpec::mock(Restricted, Deployed),
        &|f| {
            let i = f.event_index(K::Readback, 0);
            f.truncate(i + 1);
        },
        Verdict::NotReady,
        &[],
    );
    add(
        "neg-gcp-missing-vcek",
        "No VCEK in the bundle or collateral: NOT_READY, never PASS.",
        FixtureSpec::gcp(Restricted, Deployed),
        &|f| {
            f.bundle.snp.as_mut().unwrap().vcek_der_b64 = None;
        },
        Verdict::NotReady,
        &[],
    );

    // Negative vectors: platform and binding.
    add(
        "neg-mock-bad-signature",
        "The mock signature is altered after signing.",
        FixtureSpec::mock(Restricted, Deployed),
        &|f| {
            f.bundle.mock.as_mut().unwrap().signature_b64.0[0] ^= 1;
        },
        Verdict::Fail,
        &["platform.mock.quote"],
    );
    add(
        "neg-gcp-bad-quote-signature",
        "The vTPM quote signature is altered after signing.",
        FixtureSpec::gcp(Restricted, Deployed),
        &|f| {
            let s = &mut f.bundle.tpm.as_mut().unwrap().quote_signature_b64.0;
            let n = s.len();
            s[n - 1] ^= 1;
        },
        Verdict::Fail,
        &["platform.tpm.quote"],
    );
    add(
        "neg-gcp-bad-report-signature",
        "A signed byte of the SNP report is altered after signing (REPORT_DATA still matches).",
        FixtureSpec::gcp(Restricted, Deployed),
        &|f| {
            f.bundle.snp.as_mut().unwrap().report_b64.0[0x90] ^= 1;
        },
        Verdict::Fail,
        &["platform.snp", "platform.tpm.quote"],
    );
    add(
        "neg-wrong-nonce",
        "The caller appraises with a different nonce than the one the evidence answers (replayed evidence).",
        FixtureSpec::mock(Restricted, Deployed),
        &|f| {
            f.request.nonce = vec![0xee; 32];
        },
        Verdict::Fail,
        &[
            "freshness.nonce",
            "platform.mock.quote",
            "platform.mock.report_data",
        ],
    );
    add(
        "neg-gcp-wrong-nonce",
        "gcp-snp: the caller's nonce differs from the one bound into rd.",
        FixtureSpec::gcp(Restricted, Deployed),
        &|f| {
            f.request.nonce = vec![0xee; 32];
        },
        Verdict::Fail,
        &[
            "freshness.nonce",
            "platform.snp.report_data",
            "platform.tpm.quote",
        ],
    );
    add(
        "neg-tampered-ledger",
        "A READBACK field is changed after attestation; the event digest no longer matches.",
        FixtureSpec::mock(Restricted, Deployed),
        &|f| {
            let i = f.event_index(K::Readback, 0);
            f.bundle.ledger[i].body["sandbox"]["workload"]["privileged"] = serde_json::json!(true);
        },
        Verdict::Fail,
        &["ledger.replay"],
    );
    add(
        "neg-tampered-ledger-recomputed",
        "A GATEWAY_READY field is changed and its digest recomputed (the ledger replays), but the quoted PCR 8 and rd still cover the original ledger.",
        FixtureSpec::gcp(Restricted, Deployed),
        &|f| {
            f.edit_event(K::GatewayReady, |b| {
                b["provision_cert_not_after"] =
                    serde_json::json!(values::provision_not_after() + 3600)
            });
        },
        Verdict::Fail,
        &[
            "freshness.nonce",
            "platform.snp.report_data",
            "platform.tpm.quote",
        ],
    );
    add(
        "neg-wrong-pcr",
        "The manifest's golden PCR 11 differs from the quoted value.",
        FixtureSpec::gcp(Restricted, Deployed),
        &|f| {
            f.manifest.golden_pcrs.insert(11, sha256(b"another image"));
        },
        Verdict::Fail,
        &["boot.golden_pcrs"],
    );
    add(
        "neg-gcp-debug",
        "The SNP guest policy allows debugging (report validly signed).",
        FixtureSpec::gcp(Restricted, Deployed),
        &|f| {
            f.resign_with_report_tweak(|r| {
                let p = u64::from_le_bytes(r[8..16].try_into().unwrap())
                    | crate::evidence::snp::POLICY_DEBUG;
                r[8..16].copy_from_slice(&p.to_le_bytes());
            });
        },
        Verdict::Fail,
        &["platform.snp"],
    );
    add(
        "neg-mock-not-allowed",
        "Mock evidence appraised without --allow-mock.",
        FixtureSpec::mock(Restricted, Deployed),
        &|f| {
            f.policy.allow_mock = false;
        },
        Verdict::Fail,
        &["platform.mock"],
    );
    add(
        "neg-channel-mismatch",
        "The TLS peer key of the connection differs from ENDPOINT_KEY (a relay).",
        FixtureSpec::gcp(Public, Deployed),
        &|f| {
            f.request.tls_peer_spki_sha256 = Some(sha256(b"relay key"));
        },
        Verdict::Fail,
        &["channel.endpoint_key"],
    );
    add(
        "neg-offline-no-channel",
        "Offline appraisal without a TLS peer key cannot pass the channel claim.",
        FixtureSpec::mock(Restricted, Deployed),
        &|f| {
            f.request.tls_peer_spki_sha256 = None;
        },
        Verdict::Fail,
        &["channel.endpoint_key"],
    );
    add(
        "neg-unmeasured",
        "GENESIS records an unmeasured image (no dm-verity root).",
        FixtureSpec::mock(Restricted, Deployed),
        &|f| {
            f.edit_event(K::Genesis, |b| {
                b["release_id"] = serde_json::json!("unmeasured")
            });
            f.resign();
        },
        Verdict::Fail,
        &["boot.release_id"],
    );
    add(
        "neg-gcp-real-anchors",
        "Test-PKI evidence appraised with anchors that do not include the test roots (the real AMD chain and Google root).",
        FixtureSpec::gcp(Restricted, Deployed),
        &|f| {
            let real = TrustAnchors::builtin().expect("builtin anchors");
            f.anchors = real;
        },
        Verdict::Fail,
        &["platform.snp", "platform.tpm.ak_cert"],
    );

    // Negative vectors: gcp-tdx.
    add(
        "neg-gcp-tdx-missing-collateral",
        "gcp-tdx without Intel collateral (TCB info, QE identity, CRLs): the quote's signatures and PCK chain verify, but its TCB cannot be appraised: NOT_READY, never PASS.",
        FixtureSpec::gcp_tdx(Restricted, Deployed),
        &|f| f.collateral.tdx = None,
        Verdict::NotReady,
        &[],
    );
    add(
        "neg-gcp-tdx-bad-quote-signature",
        "gcp-tdx: a byte of the TDX quote's ECDSA signature is altered after signing (the vTPM quote's qd covers the quote, so it fails too).",
        FixtureSpec::gcp_tdx(Restricted, Deployed),
        &|f| {
            f.bundle.tdx.as_mut().unwrap().quote_b64.0
                [crate::evidence::tdx::SIG_DATA_OFFSET + 5] ^= 1;
        },
        Verdict::Fail,
        &["platform.tdx", "platform.tpm.quote"],
    );
    add(
        "neg-gcp-tdx-wrong-nonce",
        "gcp-tdx: the caller's nonce differs from the one bound into rd (REPORTDATA and qd).",
        FixtureSpec::gcp_tdx(Restricted, Deployed),
        &|f| {
            f.request.nonce = vec![0xee; 32];
        },
        Verdict::Fail,
        &[
            "freshness.nonce",
            "platform.tdx.report_data",
            "platform.tpm.quote",
        ],
    );
    add(
        "neg-gcp-tdx-debug",
        "gcp-tdx: TD_ATTRIBUTES has the DEBUG bit set (quote validly signed).",
        FixtureSpec::gcp_tdx(Restricted, Deployed),
        &|f| {
            f.resign_with_report_tweak(|q| {
                q[crate::evidence::tdx::TD_ATTRIBUTES_OFFSET] |= 1;
            });
        },
        Verdict::Fail,
        &["platform.tdx"],
    );
    add(
        "neg-gcp-tdx-real-anchors",
        "gcp-tdx test-PKI evidence appraised with the built-in gcp-tdx anchors (the real Intel SGX root and Google root), which do not include the test roots.",
        FixtureSpec::gcp_tdx(Restricted, Deployed),
        &|f| {
            f.anchors = TrustAnchors::builtin_for(Platform::GcpTdx).expect("builtin anchors");
        },
        Verdict::Fail,
        &["platform.tdx", "platform.tpm.ak_cert"],
    );
    add(
        "neg-gcp-tdx-tcb-out-of-date",
        "gcp-tdx: the quote's TEE_TCB_SVN reports TDX late microcode SVN 8, so the matching TCB level of Intel's TCB info is OutOfDate (with its advisories), not UpToDate.",
        FixtureSpec::gcp_tdx(Restricted, Deployed),
        &|f| {
            f.resign_with_report_tweak(|q| {
                q[crate::evidence::tdx::TEE_TCB_SVN_OFFSET + 2] = 8;
            });
        },
        Verdict::Fail,
        &["platform.tdx"],
    );
    add(
        "neg-gcp-tdx-revoked-pck",
        "gcp-tdx: the PCK CRL (signed by the PCK Platform CA) lists the PCK leaf's serial number.",
        FixtureSpec::gcp_tdx(Restricted, Deployed),
        &|f| {
            let pki = TdxTestPki::get();
            f.collateral.tdx.as_mut().unwrap().pck_crl_der =
                Some(pki.pck_crl(&[99, tdx_serial::PCK_LEAF]));
        },
        Verdict::Fail,
        &["platform.tdx"],
    );
    add(
        "neg-gcp-tdx-expired-tcb-info",
        "gcp-tdx: Intel's (validly signed) TCB info passed its nextUpdate ten days before the appraisal time.",
        FixtureSpec::gcp_tdx(Restricted, Deployed),
        &|f| {
            f.collateral.tdx = Some(TdxTestPki::get().collateral_with_tcb_info(|t| {
                t.issue_date = intel_time(TEST_NOW - 40 * 86_400);
                t.next_update = intel_time(TEST_NOW - 10 * 86_400);
            }));
        },
        Verdict::Fail,
        &["platform.tdx"],
    );
    add(
        "neg-gcp-tdx-low-eval-number",
        "gcp-tdx: the release manifest requires tcbEvaluationDataNumber 21; Intel's TCB info and QE identity have 20.",
        FixtureSpec::gcp_tdx(Restricted, Deployed),
        &|f| {
            f.manifest
                .tdx
                .as_mut()
                .unwrap()
                .min_tcb_evaluation_data_number = 21;
        },
        Verdict::Fail,
        &["platform.tdx"],
    );
    add(
        "neg-gcp-tdx-mrtd-mismatch",
        "gcp-tdx: the quote verifies, but its MRTD (launch firmware) differs from the release manifest's.",
        FixtureSpec::gcp_tdx(Restricted, Deployed),
        &|f| {
            let h = Sha384::digest(b"another firmware");
            f.manifest.tdx.as_mut().unwrap().mrtd = vopenshell_protocol::Digest48(h.into());
        },
        Verdict::Fail,
        &["boot.tdx_mrtd"],
    );
    add(
        "neg-gcp-tdx-qe-identity-mismatch",
        "gcp-tdx: Intel's (validly signed) QE identity names another QE MRSIGNER than the quote's QE report.",
        FixtureSpec::gcp_tdx(Restricted, Deployed),
        &|f| {
            f.collateral.tdx = Some(TdxTestPki::get().collateral_with_qe_identity(|q| {
                q.mrsigner = "AB".repeat(32);
            }));
        },
        Verdict::Fail,
        &["platform.tdx"],
    );
    add(
        "neg-gcp-tdx-tampered-tcb-info-json",
        "gcp-tdx: one byte of the signed tcbInfo value in Intel's TCB info body is changed after signing (tcbEvaluationDataNumber 20 to 29), so Intel's signature over the raw bytes fails.",
        FixtureSpec::gcp_tdx(Restricted, Deployed),
        &|f| {
            let body = &mut f
                .collateral
                .tdx
                .as_mut()
                .unwrap()
                .tcb_info
                .as_mut()
                .unwrap()
                .body;
            let needle = b"\"tcbEvaluationDataNumber\":20";
            let i = body
                .windows(needle.len())
                .position(|w| w == needle)
                .expect("evaluation data number");
            body[i + needle.len() - 1] = b'9';
        },
        Verdict::Fail,
        &["platform.tdx"],
    );

    add(
        "neg-gcp-tdx-tampered-tcb-info-missing-root-crl",
        "gcp-tdx: as neg-gcp-tdx-tampered-tcb-info-json (a byte of Intel's signed tcbInfo value changed after signing), and the Intel SGX Root CA CRL is missing as well: a failure of the collateral that is there outranks the missing item (FAIL, not NOT_READY).",
        FixtureSpec::gcp_tdx(Restricted, Deployed),
        &|f| {
            let c = f.collateral.tdx.as_mut().unwrap();
            let body = &mut c.tcb_info.as_mut().unwrap().body;
            let needle = b"\"tcbEvaluationDataNumber\":20";
            let i = body
                .windows(needle.len())
                .position(|w| w == needle)
                .expect("evaluation data number");
            body[i + needle.len() - 1] = b'9';
            c.root_ca_crl_der = None;
        },
        Verdict::Fail,
        &["platform.tdx"],
    );
    add(
        "neg-gcp-tdx-crl-issuer-without-crlsign",
        "gcp-tdx: the quote's PCK Platform CA certificate (Intel's name and the CA's key, signed by the root) has a keyUsage with keyCertSign but without cRLSign; the PCK leaf still chains through it, but the PCK CRL it signed is refused (RFC 5280 6.3.3 (f)).",
        FixtureSpec::gcp_tdx(Restricted, Deployed),
        &|f| {
            let pki = TdxTestPki::get();
            let ca = test_p256_cert(
                &test_intel_name(crate::evidence::tdx::cn::PCK_PLATFORM_CA),
                &test_intel_name("Intel SGX Root CA"),
                tdx_serial::PCK_CA,
                pki.pck_ca_key(),
                test_ca_extensions_without_crl_sign(Some(0)),
                2_366_841_600,
                pki.root_key(),
            );
            f.resign_with_tdx_parts(|p| {
                p.pck_chain_pem = test_pem(&[&pki.pck_leaf_der, &ca, &pki.root_der]);
            });
        },
        Verdict::Fail,
        &["platform.tdx"],
    );
    add(
        "neg-gcp-tdx-zero-mrtd",
        "gcp-tdx: a validly signed quote whose MRTD is all zero, appraised with a release manifest whose MRTD is the all-zero placeholder: the two are equal, but an all-zero MRTD is never a recorded reference or a launch measurement.",
        FixtureSpec::gcp_tdx(Restricted, Deployed),
        &|f| {
            use crate::evidence::tdx::MRTD_OFFSET;
            f.manifest.tdx.as_mut().unwrap().mrtd = vopenshell_protocol::Digest48::ZERO;
            f.resign_with_report_tweak(|q| q[MRTD_OFFSET..MRTD_OFFSET + 48].fill(0));
        },
        Verdict::Fail,
        &["boot.tdx_mrtd"],
    );

    // gcp-tdx with RTMR references (the synthetic TD boot of TdBoot).
    use crate::input::TdxAnchor::Td;
    let tdx = || FixtureSpec::gcp_tdx(Restricted, Deployed);
    // RTMR references, the standard boot with its CC event log, `anchor`.
    fn rtmrs(f: &mut Fixture, anchor: Option<crate::input::TdxAnchor>) {
        f.with_tdx_rtmrs(&TdBoot::standard(), true);
        f.policy.tdx_anchor = anchor;
    }
    fn on_boot(f: &mut Fixture, boot: &TdBoot) {
        f.with_tdx_rtmrs(boot, true);
    }
    fn other_instance() -> vopenshell_protocol::GceInstance {
        vopenshell_protocol::GceInstance {
            instance_id: 1,
            ..values::gce_instance()
        }
    }
    add(
        "gcp-tdx-testpki-tdvtpm-restricted",
        "gcp-tdx with RTMR references (the default anchor td+vtpm): the release manifest predicts RTMR1 and RTMR2 and gives RTMR0's template (the CFV, Secure Boot events and two recorded hosts) and the MRTD computed from the TDVF; the quote's RTMRs and MROWNER (the AK certificate's instance) match, its CC event log replays, and the ledger is anchored by both the verified PCR 8 and REPORTDATA.",
        tdx(),
        &|f| rtmrs(f, None),
        Verdict::Pass,
        &[],
    );
    add(
        "gcp-tdx-testpki-td-restricted",
        "gcp-tdx with RTMR references and the anchor td: REPORTDATA anchors the ledger, the RTMRs and MRTD identify the image, MROWNER names the AK certificate's instance; the vTPM claims pass as corroboration.",
        tdx(),
        &|f| rtmrs(f, Some(Td)),
        Verdict::Pass,
        &[],
    );
    add(
        "gcp-tdx-testpki-td-ccel-absent",
        "gcp-tdx, anchor td, the evidence without a CC event log: boot.tdx_ccel is INFO and every RTMR is appraised from the quote alone.",
        tdx(),
        &|f| {
            f.with_tdx_rtmrs(&TdBoot::standard(), false);
            f.policy.tdx_anchor = Some(Td);
        },
        Verdict::Pass,
        &[],
    );
    add(
        "gcp-tdx-testpki-td-no-google-anchors",
        "gcp-tdx, anchor td, no Google EK/AK root pinned and the expected instance given locally: the vTPM claims and the vTPM's firmware and golden PCRs cannot be checked and are INFO (not required in a TD-anchored appraisal); MROWNER is compared with the local expectation.",
        tdx(),
        &|f| {
            rtmrs(f, Some(Td));
            f.anchors.google_ak_roots_der.clear();
            f.policy.expected_gce_instance = Some(values::gce_instance());
        },
        Verdict::Pass,
        &[],
    );
    add(
        "gcp-tdx-testpki-td-no-google-anchors-no-instance",
        "gcp-tdx, anchor td, no Google EK/AK root pinned and no expected instance: the vTPM claims and the vTPM's firmware and golden PCRs are INFO (not required in a TD-anchored appraisal), MROWNER has no expectation and is INFO, and so is P3 (no machine identity is required); the TD quote alone anchors the ledger and identifies the image.",
        tdx(),
        &|f| {
            rtmrs(f, Some(Td));
            f.anchors.google_ak_roots_der.clear();
        },
        Verdict::Pass,
        &[],
    );
    add(
        "gcp-tdx-testpki-rtmr0-second-acpi",
        "gcp-tdx, td+vtpm: the host gave its second recorded ACPI variant; RTMR0 matches that candidate.",
        tdx(),
        &|f| on_boot(f, &TdBoot::on(TD_HOST, 1)),
        Verdict::Pass,
        &[],
    );
    add(
        "gcp-tdx-testpki-rtmr0-local-host",
        "gcp-tdx, td+vtpm: the boot ran on a host the manifest does not record; the caller's local host reference (--tdx-host-reference) gives the RTMR0 candidate.",
        tdx(),
        &|f| {
            on_boot(f, &TdBoot::on(TD_HOST_LOCAL, 0));
            f.policy.tdx_host_references = vec![td_boot_host(TD_HOST_LOCAL, 1)];
        },
        Verdict::Pass,
        &[],
    );
    add(
        "neg-gcp-tdx-td-vtpm-bad-signature",
        "gcp-tdx, anchor td: a byte of the vTPM quote's signature is altered; a vTPM check that ran and failed stays a FAIL in a TD-anchored appraisal (the vTPM's PCRs are then INFO).",
        tdx(),
        &|f| {
            rtmrs(f, Some(Td));
            f.bundle.tpm.as_mut().unwrap().quote_signature_b64.0[20] ^= 1;
        },
        Verdict::Fail,
        &["platform.tpm.quote"],
    );
    add(
        "neg-gcp-tdx-td-ak-unchained",
        "gcp-tdx, anchor td: the Google AK intermediates are withheld, so the AK certificate does not chain to the pinned root: a FAIL, which stays a FAIL in a TD-anchored appraisal (only an unpinned root is missing collateral).",
        tdx(),
        &|f| {
            rtmrs(f, Some(Td));
            f.anchors.google_ak_intermediates_der.clear();
        },
        Verdict::Fail,
        &["platform.tpm.ak_cert"],
    );
    add(
        "neg-gcp-tdx-td-golden-pcr-mismatch",
        "gcp-tdx, anchor td: the vTPM's PCR 7 differs from the manifest's golden value; corroboration that fails stays a FAIL.",
        tdx(),
        &|f| {
            rtmrs(f, Some(Td));
            f.manifest
                .golden_pcrs
                .insert(7, vopenshell_protocol::Digest32([0x55; 32]));
        },
        Verdict::Fail,
        &["boot.golden_pcrs"],
    );
    add(
        "neg-gcp-tdx-td-pcr8-contradiction",
        "gcp-tdx, anchor td: REPORTDATA binds the ledger, but the verified vTPM quote's PCR 8 is another head: the vTPM contradicts the TD-bound ledger.",
        tdx(),
        &|f| {
            rtmrs(f, Some(Td));
            f.resign_with_pcrs(|p| {
                p.insert(LEDGER_PCR, Digest32([0x88; 32]));
            });
        },
        Verdict::Fail,
        &["ledger.replay"],
    );
    add(
        "neg-gcp-tdx-td-tampered-ledger-recomputed",
        "gcp-tdx, anchor td: an event body of the ledger is edited after attestation and its digest recomputed (the ledger replays): REPORTDATA does not bind the new head, so nothing that reads the ledger passes.",
        tdx(),
        &|f| {
            rtmrs(f, Some(Td));
            f.edit_event(K::GatewayReady, |b| {
                b["provision_cert_not_after"] =
                    serde_json::json!(values::provision_not_after() + 3600);
            });
        },
        Verdict::Fail,
        &[
            "freshness.nonce",
            "ledger.replay",
            "platform.tdx.report_data",
            "platform.tpm.quote",
        ],
    );
    add(
        "neg-gcp-tdx-td-truncated-ledger",
        "gcp-tdx, anchor td: the ledger loses its last event (CLOSED) after attestation (it still replays): REPORTDATA does not bind it.",
        tdx(),
        &|f| {
            rtmrs(f, Some(Td));
            f.bundle.ledger.pop();
        },
        Verdict::Fail,
        &[
            "freshness.nonce",
            "ledger.replay",
            "platform.tdx.report_data",
            "platform.tpm.quote",
        ],
    );
    add(
        "neg-gcp-tdx-td-missing-collateral",
        "gcp-tdx, anchor td, without Intel collateral: REPORTDATA matches but the quote is not verified, so the ledger is not anchored (no claim that reads it passes): NOT_READY, never PASS.",
        tdx(),
        &|f| {
            rtmrs(f, Some(Td));
            f.collateral.tdx = None;
        },
        Verdict::NotReady,
        &[],
    );
    add(
        "neg-gcp-tdx-tdvtpm-missing-collateral",
        "gcp-tdx, td+vtpm, without Intel collateral: the verified PCR 8 alone does not anchor the ledger, which needs REPORTDATA too: NOT_READY.",
        tdx(),
        &|f| {
            rtmrs(f, None);
            f.collateral.tdx = None;
        },
        Verdict::NotReady,
        &[],
    );
    add(
        "neg-gcp-tdx-rtmr1-mismatch",
        "gcp-tdx, td+vtpm: the manifest's predicted RTMR1 is another build's; the detail lists the CC event log's RTMR1 events.",
        tdx(),
        &|f| {
            rtmrs(f, None);
            f.manifest.tdx.as_mut().unwrap().rtmr1 =
                Some(Digest48(Sha384::digest(b"another boot path").into()));
        },
        Verdict::Fail,
        &["boot.tdx_rtmr1"],
    );
    add(
        "neg-gcp-tdx-rtmr2-mismatch",
        "gcp-tdx, td+vtpm: the boot measured another kernel command line (another dm-verity root) into RTMR2 than the release's UKI; the CC event log replays and shows it.",
        tdx(),
        &|f| {
            let mut boot = TdBoot::standard();
            *boot.event_mut(2, 5) = TdEvent::measured(
                3,
                ccel::EV_IPL,
                format!("roothash={} panic=10", sha256(b"another root").to_hex()).into_bytes(),
            );
            on_boot(f, &boot);
        },
        Verdict::Fail,
        &["boot.tdx_rtmr2"],
    );
    add(
        "neg-gcp-tdx-rtmr3-nonzero",
        "gcp-tdx, td+vtpm: something extended RTMR3 after boot (an event in the CC event log, which replays).",
        tdx(),
        &|f| {
            let mut boot = TdBoot::standard();
            boot.events
                .push(TdEvent::measured(4, 0x0000_0006, b"runtime".to_vec()));
            on_boot(f, &boot);
        },
        Verdict::Fail,
        &["boot.tdx_rtmr3"],
    );
    add(
        "neg-gcp-tdx-rtmr0-unknown-acpi",
        "gcp-tdx, td+vtpm: the host gave an ACPI variant that is not recorded; the CC event log locates the difference in the ACPI tables and prints a host entry to review.",
        tdx(),
        &|f| on_boot(f, &TdBoot::on(TD_HOST, 2)),
        Verdict::Fail,
        &["boot.tdx_rtmr0"],
    );
    add(
        "neg-gcp-tdx-rtmr0-unknown-host",
        "gcp-tdx, td+vtpm: the boot ran on a host shape no entry records (another TD HOB and ACPI tables).",
        tdx(),
        &|f| on_boot(f, &TdBoot::on("c3-test-16", 0)),
        Verdict::Fail,
        &["boot.tdx_rtmr0"],
    );
    add(
        "neg-gcp-tdx-rtmr0-secureboot-off",
        "gcp-tdx, anchor td: Secure Boot is off (SecureBoot = 0, no db authority event), which would let an addon in; the CC event log locates the difference in the release's Secure Boot events.",
        tdx(),
        &|f| {
            let mut boot = TdBoot::standard();
            boot.secure_boot_off();
            on_boot(f, &boot);
            f.policy.tdx_anchor = Some(Td);
        },
        Verdict::Fail,
        &["boot.tdx_rtmr0"],
    );
    add(
        "neg-gcp-tdx-rtmr0-td-attributes",
        "gcp-tdx, td+vtpm: RTMR0 matches a recorded host, but the TD attributes the host chose (PKS set, allowed by the TD attributes policy) are not that host's.",
        tdx(),
        &|f| {
            rtmrs(f, None);
            f.tdx_overrides.td_attributes =
                Some(TDX_TEST_TD_ATTRIBUTES | crate::evidence::tdx::TD_ATTR_PKS);
            f.resign();
        },
        Verdict::Fail,
        &["boot.tdx_rtmr0"],
    );
    add(
        "neg-gcp-tdx-rtmr0-xfam",
        "gcp-tdx, td+vtpm: RTMR0 matches a recorded host, but the XFAM the host chose is not that host's.",
        tdx(),
        &|f| {
            rtmrs(f, None);
            f.tdx_overrides.xfam = Some(TDX_TEST_XFAM | 0x18);
            f.resign();
        },
        Verdict::Fail,
        &["boot.tdx_rtmr0"],
    );
    add(
        "neg-gcp-tdx-ccel-replay-mismatch",
        "gcp-tdx, td+vtpm: a digest of the CC event log's RTMR1 events is altered; the log parses but does not replay to the quote.",
        tdx(),
        &|f| {
            rtmrs(f, None);
            let mut boot = TdBoot::standard();
            boot.event_mut(1, 2).digest[0] ^= 1;
            f.bundle.tdx.as_mut().unwrap().ccel_b64 = Some(Base64Bytes(boot.ccel()));
        },
        Verdict::Fail,
        &["boot.tdx_ccel"],
    );
    add(
        "neg-gcp-tdx-ccel-truncated",
        "gcp-tdx, td+vtpm: the CC event log lacks its last byte, so it does not parse.",
        tdx(),
        &|f| {
            rtmrs(f, None);
            f.bundle
                .tdx
                .as_mut()
                .unwrap()
                .ccel_b64
                .as_mut()
                .unwrap()
                .0
                .pop();
        },
        Verdict::Fail,
        &["boot.tdx_ccel"],
    );
    add(
        "neg-gcp-tdx-mrowner-mismatch",
        "gcp-tdx, anchor td: the caller expects another GCE instance than the one MROWNER (and the AK certificate) names.",
        tdx(),
        &|f| {
            rtmrs(f, Some(Td));
            f.policy.expected_gce_instance = Some(other_instance());
        },
        Verdict::Fail,
        &["platform.tdx.mrowner"],
    );
    add(
        "neg-gcp-tdx-tdvtpm-mrowner-vs-ak",
        "gcp-tdx, td+vtpm: the quote's MROWNER names another instance than the AK certificate, so the TD quote and the vTPM do not name one instance.",
        tdx(),
        &|f| {
            rtmrs(f, None);
            f.tdx_overrides.mrowner = Some(other_instance().mrowner().unwrap().0);
            f.resign();
        },
        Verdict::Fail,
        &["platform.tdx.mrowner"],
    );
    add(
        "neg-gcp-tdx-host-reference-collision",
        "gcp-tdx, td+vtpm: a local host reference reuses the label of a manifest host, so the set is invalid.",
        tdx(),
        &|f| {
            rtmrs(f, None);
            f.policy.tdx_host_references = vec![td_boot_host(TD_HOST, 1)];
        },
        Verdict::Fail,
        &["evidence.shape"],
    );
    add(
        "neg-gcp-tdx-td-legacy-manifest",
        "gcp-tdx: the local policy asks for the anchor td, but the release manifest has no RTMR references: refused, never ignored.",
        tdx(),
        &|f| f.policy.tdx_anchor = Some(Td),
        Verdict::Fail,
        &["evidence.shape"],
    );
    add(
        "neg-gcp-tdx-expected-instance-legacy",
        "gcp-tdx: the local policy expects a GCE instance, but the release manifest has no RTMR references (no MROWNER claim): refused, never ignored.",
        tdx(),
        &|f| f.policy.expected_gce_instance = Some(values::gce_instance()),
        Verdict::Fail,
        &["evidence.shape"],
    );
    add(
        "neg-gcp-snp-td-policy",
        "gcp-snp: the local policy asks for the TDX anchor td and adds a TDX host reference: refused, never ignored.",
        FixtureSpec::gcp(Restricted, Deployed),
        &|f| {
            f.policy.tdx_anchor = Some(Td);
            f.policy.tdx_host_references = vec![td_boot_host(TD_HOST_LOCAL, 1)];
        },
        Verdict::Fail,
        &["evidence.shape"],
    );

    // Negative vectors: owner, access and expectations.
    add(
        "neg-wrong-owner-key",
        "The caller expects a different owner key than OWNER_KEY and the ADMIT signer.",
        FixtureSpec::mock(Restricted, Deployed),
        &|f| {
            f.request.expected_owner_pubkey =
                MockSigner::from_seed(label_seed("someone else")).public_key();
        },
        Verdict::Fail,
        &["deploy.admit", "ledger.owner_key"],
    );
    add(
        "neg-wrong-access",
        "The caller expects public access; OWNER_KEY and the request record restricted access.",
        FixtureSpec::mock(Restricted, Deployed),
        &|f| {
            f.request.expected_access = Public;
        },
        Verdict::Fail,
        &["access.mode", "deploy.admit"],
    );
    add(
        "neg-expect-callers",
        "Restricted access: the caller expects only caller 1, but the deployment also lists the owner key and caller 2.",
        FixtureSpec::mock(Restricted, Deployed),
        &|f| {
            f.policy.expected_callers = Some([values::caller_key(1)].into());
        },
        Verdict::Fail,
        &["access.callers"],
    );
    add(
        "neg-caller-not-allowed",
        "Restricted access: the caller's own key is not one the deployment lists.",
        FixtureSpec::mock(Restricted, Deployed),
        &|f| {
            f.policy.caller_pubkey = Some(values::caller_key(9));
        },
        Verdict::Fail,
        &["access.callers"],
    );
    add(
        "neg-expect-deploy",
        "The caller expects another deployment (request digest) than ADMIT records.",
        FixtureSpec::mock(Restricted, Deployed),
        &|f| {
            f.policy.expected_deploy = Some(sha256(b"another request"));
        },
        Verdict::Fail,
        &["deploy.admit"],
    );
    add(
        "neg-expect-image",
        "The caller expects another image than the image the deployment loaded and runs.",
        with(Restricted, Deployment::STANDARD),
        &|f| {
            f.policy.expected_image = Some(sha256(b"another image"));
        },
        Verdict::Fail,
        &["deploy.image"],
    );
    add(
        "neg-expect-policy",
        "The caller expects another policy YAML than ADMIT's.",
        FixtureSpec::mock(Restricted, Deployed),
        &|f| {
            f.policy.expected_policy = Some(values::POLICY_TMP_CACHE_YAML.into());
        },
        Verdict::Fail,
        &["policy.effective"],
    );
    add(
        "neg-policy-hash",
        "The caller expects a different OpenShell policy hash for the sandbox.",
        FixtureSpec::mock(Public, Deployed),
        &|f| {
            f.policy.expected_policy_hash = Some(format!("sha256:{}", sha256(b"other policy")));
        },
        Verdict::Fail,
        &["policy.readback"],
    );
    add(
        "neg-predeploy-expect-image",
        "Before deploy (the ledger ends at GATEWAY_READY), the caller expects an image: nothing is deployed yet, so deploy.admit fails rather than the expectation being ignored.",
        FixtureSpec::mock(Restricted, PreDeploy),
        &|f| {
            f.policy.expected_image =
                Some(parse_sha256_ref(&values::image_id()).expect("image id"));
        },
        Verdict::Fail,
        &["deploy.admit"],
    );

    // Negative vectors: one ADMIT per boot, the stage and the closing step.
    add(
        "neg-admit-after-closed",
        "A second ADMIT (the same signed request) follows CLOSED; the vTPM extended it, so PCR 8 and rd cover it: refused at replay (a boot admits one deployment).",
        FixtureSpec::mock(Restricted, Deployed),
        &|f| {
            let i = f.event_index(K::Admit, 0);
            let admit = f.bundle.ledger[i].body.clone();
            f.push_event(K::Admit, admit);
            f.resign();
        },
        Verdict::Fail,
        &["ledger.replay"],
    );
    add(
        "neg-second-admit-in-progress",
        "A second ADMIT follows IMAGE while the deployment is in progress: refused at replay.",
        FixtureSpec::mock(Restricted, Deployed),
        &|f| {
            let i = f.event_index(K::Admit, 0);
            let admit = f.bundle.ledger[i].body.clone();
            f.truncate(f.event_index(K::Image, 0) + 1);
            f.push_event(K::Admit, admit);
            f.resign();
        },
        Verdict::Fail,
        &["ledger.replay"],
    );
    add(
        "neg-fault-after-closed",
        "FAULT follows CLOSED (a critical unit failed): the stage check fails, no sandbox is serving any more, and live is no longer accounted for.",
        FixtureSpec::mock(Restricted, Deployed),
        &|f| {
            f.push_event(
                K::Fault,
                serde_json::to_value(FaultBody {
                    writer: Writer::Controller,
                    reason: "openshell-gateway exited".into(),
                })
                .unwrap(),
            );
            f.resign();
        },
        Verdict::Fail,
        &["ledger.stage", "live.matches_readback"],
    );
    add(
        "neg-predeploy-already-deployed",
        "The caller is about to deploy, but the ledger is already closed.",
        FixtureSpec::mock(Restricted, Deployed),
        &|f| {
            f.request.stage = PreDeploy;
        },
        Verdict::Fail,
        &["ledger.stage", "live.predeploy"],
    );
    add(
        "neg-closed-sandbox-changed",
        "CLOSED's re-read of the sandbox shows another policy version than its READBACK: refused at replay.",
        FixtureSpec::mock(Restricted, Deployed),
        &|f| {
            f.edit_event(K::Closed, |b| {
                b["sandbox"]["admission"]["policy_version"] = serde_json::json!(2)
            });
            f.resign();
        },
        Verdict::Fail,
        &["ledger.replay"],
    );
    add(
        "neg-closed-routes-changed",
        "CLOSED re-reads the sandbox with the routes of a re-pointed term route (another services_sha256): refused at replay.",
        FixtureSpec::mock(Restricted, Deployed),
        &|f| {
            let i = f.event_index(K::Readback, 0);
            let mut services = f.bundle.ledger[i].body["sandbox"]["services"].clone();
            services[1]["target_port"] = serde_json::json!(7682);
            let changed = sha256(&canonical_bytes(&services).expect("canonical"));
            f.edit_event(K::Closed, |b| {
                b["sandbox"]["services_sha256"] = serde_json::json!(changed.to_hex())
            });
            f.resign();
        },
        Verdict::Fail,
        &["ledger.replay"],
    );
    add(
        "neg-closed-settings-changed",
        "CLOSED re-reads the global settings with another digest than READBACK's (agent policy proposals turned on in between): refused at replay.",
        FixtureSpec::mock(Restricted, Deployed),
        &|f| {
            let mut settings = settings_global();
            settings["settings"]["agent_policy_proposals_enabled"] = serde_json::json!("true");
            let changed = sha256(&canonical_bytes(&settings).expect("canonical"));
            f.edit_event(K::Closed, |b| {
                b["settings_global_sha256"] = serde_json::json!(changed.to_hex())
            });
            f.resign();
        },
        Verdict::Fail,
        &["ledger.replay"],
    );
    add(
        "neg-closed-probe-not-refused",
        "CLOSED records that an admin RPC without a client certificate was not refused: refused at replay.",
        FixtureSpec::mock(Restricted, Deployed),
        &|f| {
            f.edit_event(K::Closed, |b| {
                b["admin_rpc_without_cert_refused"] = serde_json::json!(false)
            });
            f.resign();
        },
        Verdict::Fail,
        &["ledger.replay"],
    );

    // Negative vectors: the image.

    // Negative vectors: workload and live.
    add(
        "neg-workload-privileged",
        "OpenShell read back a privileged workload container with an added capability.",
        FixtureSpec::mock(Public, Deployed),
        &|f| {
            f.edit_readback(|b| {
                b["sandbox"]["workload"]["privileged"] = serde_json::json!(true);
                b["sandbox"]["workload"]["cap_add"] = serde_json::json!(["SYS_ADMIN"]);
            });
        },
        Verdict::Fail,
        &["workload.confined"],
    );
    add(
        "neg-live-mismatch",
        "The workload container restarted after read-back (new StartedAt, restart count 1); live is re-attested.",
        FixtureSpec::mock(Restricted, Deployed),
        &|f| {
            let id = values::workload_id("demo");
            f.edit_live(|l| {
                let c = l.containers.iter_mut().find(|c| c.id == id).unwrap();
                c.started_at = "2026-10-06T00:00:01.000000000Z".into();
                c.restart_count = 1;
            });
        },
        Verdict::Fail,
        &["live.matches_readback", "workload.live"],
    );
    add(
        "neg-gcp-unit-restart",
        "dockerd restarted after read-back (new InvocationID); live is re-attested.",
        FixtureSpec::gcp(Restricted, Deployed),
        &|f| {
            f.edit_live(|l| l.units.dockerd = values::invocation("docker.service again"));
        },
        Verdict::Fail,
        &["live.matches_readback"],
    );
    add(
        "neg-unknown-container",
        "An extra container the ledger does not account for (its image masked as unknown) is running at evidence time.",
        FixtureSpec::mock(Restricted, Deployed),
        &|f| {
            f.edit_live(|l| {
                l.containers.push(LiveContainer {
                    id: "f".repeat(64),
                    name: "intruder".into(),
                    running: true,
                    started_at: "2026-10-06T00:00:01.000000000Z".into(),
                    restart_count: 0,
                    image_id: UNKNOWN_IMAGE_ID.into(),
                    role: ContainerRole::Unknown,
                    owner: String::new(),
                })
            });
        },
        Verdict::Fail,
        &["live.matches_readback"],
    );
    add(
        "neg-predeploy-unknown-container",
        "Before deploy (the ledger ends at GATEWAY_READY), a container the ledger does not account for (its image masked as unknown) is running; live is re-attested.",
        FixtureSpec::mock(Restricted, PreDeploy),
        &|f| {
            f.edit_live(|l| {
                l.containers.push(LiveContainer {
                    id: "f".repeat(64),
                    name: "intruder".into(),
                    running: true,
                    started_at: "2026-10-06T00:00:01.000000000Z".into(),
                    restart_count: 0,
                    image_id: UNKNOWN_IMAGE_ID.into(),
                    role: ContainerRole::Unknown,
                    owner: String::new(),
                })
            });
        },
        Verdict::Fail,
        &["live.predeploy"],
    );
    add(
        "neg-predeploy-unit-stopped",
        "Before deploy, the gateway unit is not running (no InvocationID); live is re-attested.",
        FixtureSpec::mock(Restricted, PreDeploy),
        &|f| f.edit_live(|l| l.units.openshell_gateway = String::new()),
        Verdict::Fail,
        &["live.predeploy"],
    );
    add(
        "neg-supervisor-replaced",
        "The supervisor container was replaced after read-back (a new container with the pinned image).",
        FixtureSpec::mock(Restricted, Deployed),
        &|f| {
            let old = values::supervisor_id("demo");
            f.edit_live(|l| {
                let c = l.containers.iter_mut().find(|c| c.id == old).unwrap();
                c.id = sha256(b"replacement supervisor").to_hex();
                c.started_at = "2026-10-06T00:00:01.000000000Z".into();
            });
        },
        Verdict::Fail,
        &["live.matches_readback", "workload.live"],
    );

    // Negative vectors: routes and the Landlock path rules.
    add(
        "neg-route-port-mismatch",
        "READBACK shows route term forwarding to port 7682, not the admitted 7681: refused at replay.",
        FixtureSpec::mock(Restricted, Deployed),
        &|f| {
            f.edit_readback(|b| {
                b["sandbox"]["services"][1]["target_port"] = serde_json::json!(7682)
            });
        },
        Verdict::Fail,
        &["ledger.replay"],
    );
    add(
        "neg-missing-services",
        "READBACK records no service routes: refused at replay.",
        FixtureSpec::mock(Restricted, Deployed),
        &|f| {
            f.edit_readback(|b| {
                b["sandbox"]
                    .as_object_mut()
                    .expect("sandbox read-back")
                    .remove("services");
            });
        },
        Verdict::Fail,
        &["ledger.replay"],
    );
    add(
        "neg-missing-workspace-root",
        "include_workdir is in effect for the policy, but READBACK records no workspace root: refused at replay.",
        FixtureSpec::mock(Restricted, Deployed),
        &|f| {
            f.edit_readback(|b| {
                b["sandbox"]
                    .as_object_mut()
                    .expect("sandbox read-back")
                    .remove("workspace_root");
            });
        },
        Verdict::Fail,
        &["ledger.replay"],
    );
    for (name, desc, yaml) in [
        (
            "neg-landlock-best-effort",
            "The policy has no landlock section, so Landlock is best effort (upstream runs the sandbox without its filesystem rules when one of them cannot be applied); OpenShell reports the policy as admitted.",
            values::POLICY_BEST_EFFORT_YAML,
        ),
        (
            "neg-landlock-unnormalized-path",
            "The policy lists the read-only path /usr/, which is not normalized; upstream accepts it and OpenShell reports the policy as admitted.",
            values::POLICY_UNNORMALIZED_YAML,
        ),
        (
            "neg-landlock-beneath-proc",
            "The policy lists the read-only path /proc/self/root, beneath /proc; upstream accepts it and OpenShell reports the policy as admitted.",
            values::POLICY_BENEATH_PROC_YAML,
        ),
        (
            "neg-landlock-read-only-beneath-read-write",
            "The policy lists the read-only path /sandbox/ref beneath the read-write /sandbox, which makes it writable; upstream accepts it and OpenShell reports the policy as admitted.",
            values::POLICY_RO_BENEATH_RW_YAML,
        ),
    ] {
        add(
            name,
            desc,
            with(
                Restricted,
                Deployment {
                    policy_yaml: yaml,
                    ..Deployment::STANDARD
                },
            ),
            &none,
            Verdict::Fail,
            &["policy.landlock"],
        );
    }
    add(
        "neg-landlock-networked-by-provider",
        "The policy lists the read-only path /tmp/cache and no read-write /tmp, which holds for a sandbox without network rules; but the deployment admits provider gh, so upstream treats the sandbox as networked and adds /tmp read-write, which makes /tmp/cache writable.",
        with(
            Restricted,
            Deployment {
                policy_yaml: values::POLICY_TMP_CACHE_YAML,
                ..Deployment::PROVIDER
            },
        ),
        &none,
        Verdict::Fail,
        &["policy.landlock"],
    );
    add(
        "neg-workdir-not-listed",
        "The supervisor runs with the workspace root /data, which the policy (include_workdir true) does not list read-write, so the working directory would add a read-write path the policy does not show.",
        with(
            Restricted,
            Deployment {
                workspace_root: "/data",
                ..Deployment::STANDARD
            },
        ),
        &none,
        Verdict::Fail,
        &["policy.landlock"],
    );
    out
}
