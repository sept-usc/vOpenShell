// SPDX-License-Identifier: Apache-2.0

//! Pinned trust anchors.
//!
//! The certificates live under `crates/verifier/anchors/` (sources and
//! hashes in its README) and are embedded as PEM string constants.
//! [`TrustAnchors::builtin`] decodes them and checks each against its pinned
//! SHA-256, so a changed file fails closed.
//!
//! - Google: the "EK/AK CA Root" is the only accepted AK root. Known
//!   intermediates are embedded for convenience; they carry no trust of
//!   their own (each must chain to the root by signature).
//! - AMD: ARK-Milan and SEV-Milan (ASK) from AMD KDS, identical to the `sev`
//!   crate's built-in copies.
//! - Intel: the "Intel SGX Root CA", the root of the PCK certificates that
//!   certify TDX quoting enclaves and of the TCB signing certificate that
//!   signs Intel's TCB info and QE identity. A root embedded in a quote is
//!   never trusted; only these pinned bytes are.
//!
//! The anchors are chosen per platform ([`TrustAnchors::builtin_for`]): a
//! platform gets only the roots its evidence chains to.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use vopenshell_protocol::Platform;

use crate::error::VerifyError;

/// SHA-256 of the DER Google "EK/AK CA Root" certificate (as pinned by
/// go-tpm-tools and the Python reference verifier).
pub const GOOGLE_EKAK_ROOT_SHA256: &str =
    "594759594b9b61524f6c8ef668f7177f7b9066bc0674f2f49fe9e052be78beb2";

/// SHA-256 of the DER AMD Milan ARK certificate.
pub const AMD_MILAN_ARK_SHA256: &str =
    "69d063b45344d26a2e94e1f4210de49ef555308287d4c174445c95639a540bcd";

/// SHA-256 of the DER AMD Milan ASK certificate.
pub const AMD_MILAN_ASK_SHA256: &str =
    "67d303bd3905fd38db8b20e0793699870e7fa612eaad5dec358293fd8c0bac1b";

/// SHA-256 of the DER "Intel SGX Root CA" certificate (CN=Intel SGX Root CA,
/// ECDSA P-256, valid until 2049-12-31).
pub const INTEL_SGX_ROOT_SHA256: &str =
    "44a0196b2b99f889b8e149e95b807a350e7424964399e885a7cbb8ccfab674d3";

/// Google "EK/AK CA Root" (PEM). Source: go-tpm-tools
/// `server/ca-certs/gcp_ek_ak_ca_root.crt` at commit e71285aa.
pub const GOOGLE_EKAK_ROOT_PEM: &str = include_str!("../anchors/google-ekak-ca-root.pem");

/// Known Google "EK/AK CA Intermediate" certificates (PEM) with their pinned
/// SHA-256. Convenience copies only; see the module docs.
pub const GOOGLE_EKAK_INTERMEDIATES_PEM: [(&str, &str); 2] = [
    (
        include_str!("../anchors/google-ekak-ca-intermediate-v3.pem"),
        "c84de8116dfaf5a908f21e810487791f5437e206d00ad8025050cca6bd2ff627",
    ),
    (
        include_str!("../anchors/google-ekak-ca-intermediate-c5d5570c.pem"),
        "caec277104792bcace4b0d0b4510484613a41a9c2cf3f17814484a576e48e075",
    ),
];

/// AMD ARK-Milan (PEM). Source: <https://kdsintf.amd.com/vcek/v1/Milan/cert_chain>.
pub const AMD_MILAN_ARK_PEM: &str = include_str!("../anchors/amd-milan-ark.pem");

/// AMD SEV-Milan ASK (PEM). Source: <https://kdsintf.amd.com/vcek/v1/Milan/cert_chain>.
pub const AMD_MILAN_ASK_PEM: &str = include_str!("../anchors/amd-milan-ask.pem");

/// Intel SGX Root CA (PEM). Source:
/// <https://certificates.trustedservices.intel.com/Intel_SGX_Provisioning_Certification_RootCA.cer>.
pub const INTEL_SGX_ROOT_PEM: &str = include_str!("../anchors/intel-sgx-root-ca.pem");

/// AMD EPYC product lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AmdProduct {
    /// 3rd gen EPYC (GCE N2D SEV-SNP today).
    Milan,
    /// 4th gen EPYC.
    Genoa,
    /// 5th gen EPYC.
    Turin,
}

impl AmdProduct {
    /// Name as used in AMD KDS URLs.
    pub fn kds_name(self) -> &'static str {
        match self {
            AmdProduct::Milan => "Milan",
            AmdProduct::Genoa => "Genoa",
            AmdProduct::Turin => "Turin",
        }
    }
}

/// The ARK and ASK of one AMD product line (DER).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AmdChain {
    /// Product line.
    pub product: AmdProduct,
    /// AMD Root Key certificate (DER).
    pub ark_der: Vec<u8>,
    /// AMD SEV Key certificate (DER), signed by the ARK; signs VCEKs.
    pub ask_der: Vec<u8>,
}

/// Roots the verifier accepts.
#[derive(Debug, Clone, Default)]
pub struct TrustAnchors {
    /// Google EK/AK CA root certificates (DER).
    pub google_ak_roots_der: Vec<Vec<u8>>,
    /// Pinned Google EK/AK intermediate certificates (DER). Not trusted by
    /// themselves.
    pub google_ak_intermediates_der: Vec<Vec<u8>>,
    /// AMD product lines accepted for SNP reports. A chain in
    /// [`TrustAnchors::amd_chains`] is used only if its product is listed.
    pub amd_products: Vec<AmdProduct>,
    /// ARK/ASK certificates per product line.
    pub amd_chains: Vec<AmdChain>,
    /// Raw Ed25519 keys of accepted mock signers. Consulted only when mock
    /// evidence is allowed; an empty list accepts any signer (mock evidence
    /// proves nothing either way).
    pub mock_signer_pubkeys: Vec<[u8; 32]>,
    /// Intel SGX Root CA certificates (DER) accepted for TDX quotes (PCK
    /// chain) and Intel collateral (TCB signing chain).
    pub intel_sgx_roots_der: Vec<Vec<u8>>,
}

/// Decodes one PEM `CERTIFICATE` block (strict base64, nothing else in the
/// input but whitespace around the block).
pub fn pem_certificate_to_der(pem: &str) -> Result<Vec<u8>, VerifyError> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let bad = |why: &str| VerifyError::MissingCollateral(format!("bad PEM certificate: {why}"));
    let trimmed = pem.trim();
    let body = trimmed
        .strip_prefix(BEGIN)
        .and_then(|s| s.strip_suffix(END))
        .ok_or_else(|| bad("missing BEGIN/END CERTIFICATE lines"))?;
    if body.contains("-----") {
        return Err(bad("more than one PEM block"));
    }
    let b64: String = body.split_whitespace().collect();
    STANDARD.decode(b64).map_err(|e| bad(&e.to_string()))
}

/// The pinned Google EK/AK root and the pinned intermediates.
fn google_ak_anchors() -> Result<(Vec<u8>, Vec<Vec<u8>>), VerifyError> {
    let root = pinned(
        GOOGLE_EKAK_ROOT_PEM,
        GOOGLE_EKAK_ROOT_SHA256,
        "Google EK/AK root",
    )?;
    let intermediates = GOOGLE_EKAK_INTERMEDIATES_PEM
        .iter()
        .map(|(pem, hash)| pinned(pem, hash, "Google EK/AK intermediate"))
        .collect::<Result<Vec<_>, _>>()?;
    Ok((root, intermediates))
}

fn pinned(pem: &str, sha256_hex: &str, what: &str) -> Result<Vec<u8>, VerifyError> {
    let der = pem_certificate_to_der(pem)?;
    if vopenshell_protocol::sha256(&der).to_hex() != sha256_hex {
        return Err(VerifyError::MissingCollateral(format!(
            "embedded {what} does not match its pinned SHA-256"
        )));
    }
    Ok(der)
}

impl TrustAnchors {
    /// The built-in anchors of gcp-snp (and mock): the embedded Google root
    /// and intermediates and the AMD Milan ARK/ASK, each checked against its
    /// pinned hash; AMD Milan accepted. No mock signer and no Intel root.
    /// Equal to [`TrustAnchors::builtin_for`] of [`Platform::GcpSnp`].
    pub fn builtin() -> Result<Self, VerifyError> {
        let (root, intermediates) = google_ak_anchors()?;
        let ark = pinned(AMD_MILAN_ARK_PEM, AMD_MILAN_ARK_SHA256, "AMD Milan ARK")?;
        let ask = pinned(AMD_MILAN_ASK_PEM, AMD_MILAN_ASK_SHA256, "AMD Milan ASK")?;
        Ok(Self {
            google_ak_roots_der: vec![root],
            google_ak_intermediates_der: intermediates,
            amd_products: vec![AmdProduct::Milan],
            amd_chains: vec![AmdChain {
                product: AmdProduct::Milan,
                ark_der: ark,
                ask_der: ask,
            }],
            mock_signer_pubkeys: Vec::new(),
            intel_sgx_roots_der: Vec::new(),
        })
    }

    /// The built-in anchors for evidence of `platform`, each checked
    /// against its pinned hash:
    /// - gcp-snp and mock: exactly [`TrustAnchors::builtin`];
    /// - gcp-tdx: the Google root and intermediates (the vTPM AK) and the
    ///   Intel SGX Root CA; no AMD chain.
    pub fn builtin_for(platform: Platform) -> Result<Self, VerifyError> {
        match platform {
            Platform::GcpSnp | Platform::Mock => Self::builtin(),
            Platform::GcpTdx => {
                let (root, intermediates) = google_ak_anchors()?;
                let intel = pinned(
                    INTEL_SGX_ROOT_PEM,
                    INTEL_SGX_ROOT_SHA256,
                    "Intel SGX Root CA",
                )?;
                Ok(Self {
                    google_ak_roots_der: vec![root],
                    google_ak_intermediates_der: intermediates,
                    amd_products: Vec::new(),
                    amd_chains: Vec::new(),
                    mock_signer_pubkeys: Vec::new(),
                    intel_sgx_roots_der: vec![intel],
                })
            }
        }
    }

    /// The AMD chains whose product line is accepted.
    pub fn accepted_amd_chains(&self) -> Vec<AmdChain> {
        self.amd_chains
            .iter()
            .filter(|c| self.amd_products.contains(&c.product))
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::x509::{build_chain, parse_cert, verify_issued_by};

    #[test]
    fn builtin_anchors_load_and_match_hashes() {
        let a = TrustAnchors::builtin().unwrap();
        assert_eq!(a.google_ak_roots_der.len(), 1);
        assert_eq!(a.google_ak_intermediates_der.len(), 2);
        assert_eq!(a.accepted_amd_chains().len(), 1);
        assert!(a.mock_signer_pubkeys.is_empty());
        assert!(a.intel_sgx_roots_der.is_empty());
    }

    #[test]
    fn builtin_anchors_per_platform() {
        let snp = TrustAnchors::builtin().unwrap();
        let same = |a: &TrustAnchors, b: &TrustAnchors| {
            a.google_ak_roots_der == b.google_ak_roots_der
                && a.google_ak_intermediates_der == b.google_ak_intermediates_der
                && a.amd_products == b.amd_products
                && a.amd_chains == b.amd_chains
                && a.mock_signer_pubkeys == b.mock_signer_pubkeys
                && a.intel_sgx_roots_der == b.intel_sgx_roots_der
        };
        for p in [Platform::GcpSnp, Platform::Mock] {
            assert!(same(&TrustAnchors::builtin_for(p).unwrap(), &snp), "{p}");
        }
        let tdx = TrustAnchors::builtin_for(Platform::GcpTdx).unwrap();
        assert_eq!(tdx.google_ak_roots_der, snp.google_ak_roots_der);
        assert_eq!(
            tdx.google_ak_intermediates_der,
            snp.google_ak_intermediates_der
        );
        assert!(tdx.amd_products.is_empty());
        assert!(tdx.amd_chains.is_empty());
        assert!(tdx.accepted_amd_chains().is_empty());
        assert!(tdx.mock_signer_pubkeys.is_empty());
        assert_eq!(tdx.intel_sgx_roots_der.len(), 1);
        assert_eq!(
            vopenshell_protocol::sha256(&tdx.intel_sgx_roots_der[0]).to_hex(),
            INTEL_SGX_ROOT_SHA256
        );
    }

    #[test]
    fn intel_root_parses_and_is_self_signed() {
        let a = TrustAnchors::builtin_for(Platform::GcpTdx).unwrap();
        let root = parse_cert(&a.intel_sgx_roots_der[0]).unwrap();
        // ECDSA P-256 with SHA-256, self-signed.
        verify_issued_by(&root, &root).unwrap();
        let now = 1_791_244_800; // 2026-10-06T00:00:00Z
        crate::x509::check_validity(&root, now).unwrap();
        // The Intel root does not certify a Google or AMD certificate.
        let google = parse_cert(&a.google_ak_roots_der[0]).unwrap();
        assert!(verify_issued_by(&google, &root).is_err());
    }

    #[test]
    fn embedded_certificates_chain() {
        let a = TrustAnchors::builtin().unwrap();
        // AMD: ARK self-signed, ASK signed by ARK (RSASSA-PSS SHA-384).
        let chain = &a.amd_chains[0];
        let ark = parse_cert(&chain.ark_der).unwrap();
        let ask = parse_cert(&chain.ask_der).unwrap();
        verify_issued_by(&ark, &ark).unwrap();
        verify_issued_by(&ask, &ark).unwrap();
        assert!(verify_issued_by(&ark, &ask).is_err());
        // Google: root self-signed, both intermediates chain to it.
        let root = parse_cert(&a.google_ak_roots_der[0]).unwrap();
        verify_issued_by(&root, &root).unwrap();
        let now = 1_791_244_800; // 2026-10-06T00:00:00Z
        for der in &a.google_ak_intermediates_der {
            let int = parse_cert(der).unwrap();
            let path = build_chain(&int, &[], std::slice::from_ref(&root), now, 0).unwrap();
            assert_eq!(path.len(), 2);
        }
    }

    #[test]
    fn pem_strictness() {
        assert!(pem_certificate_to_der("nope").is_err());
        let two = format!("{AMD_MILAN_ARK_PEM}{AMD_MILAN_ASK_PEM}");
        assert!(pem_certificate_to_der(&two).is_err());
        let tampered = AMD_MILAN_ARK_PEM.replacen("MIIG", "MIIH", 1);
        let der = pem_certificate_to_der(&tampered).unwrap();
        assert_ne!(
            vopenshell_protocol::sha256(&der).to_hex(),
            AMD_MILAN_ARK_SHA256
        );
        assert!(pinned(&tampered, AMD_MILAN_ARK_SHA256, "x").is_err());
    }
}
