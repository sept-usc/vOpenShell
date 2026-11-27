# Verifier trust anchors

Public certificates embedded into `vopenshell-verifier` as `&str` constants
(`include_str!` in `src/anchors.rs`). `TrustAnchors::builtin()` decodes each
one and checks it against the SHA-256 (of the DER) pinned in `src/anchors.rs`,
so a modified file fails closed. Nothing secret belongs here.

| File | Role | SHA-256 of DER | Source |
|---|---|---|---|
| `amd-milan-ark.pem` | AMD ARK-Milan (root, RSA-4096, RSASSA-PSS) | `69d063b45344d26a2e94e1f4210de49ef555308287d4c174445c95639a540bcd` | <https://kdsintf.amd.com/vcek/v1/Milan/cert_chain> (second certificate), fetched 2026-10-06; byte-identical to `sev` 8.0.0 `certs/snp/builtin/milan/ark.pem` |
| `amd-milan-ask.pem` | AMD SEV-Milan (ASK, signs VCEKs) | `67d303bd3905fd38db8b20e0793699870e7fa612eaad5dec358293fd8c0bac1b` | same URL (first certificate); byte-identical to `sev` 8.0.0 `ask.pem` |
| `google-ekak-ca-root.pem` | Google "EK/AK CA Root" (the only accepted AK root) | `594759594b9b61524f6c8ef668f7177f7b9066bc0674f2f49fe9e052be78beb2` | <https://github.com/google/go-tpm-tools/blob/e71285aaff09bae4244805f009886c72088e4236/server/ca-certs/gcp_ek_ak_ca_root.crt> |
| `google-ekak-ca-intermediate-v3.pem` | Google "EK/AK CA Intermediate" (convenience copy, not trusted by itself) | `c84de8116dfaf5a908f21e810487791f5437e206d00ad8025050cca6bd2ff627` | <https://github.com/google/go-tpm-tools/blob/e71285aaff09bae4244805f009886c72088e4236/server/ca-certs/gcp_ek_ak_ca_intermediate_v3.crt> |
| `google-ekak-ca-intermediate-c5d5570c.pem` | Google "EK/AK CA Intermediate" seen in 2026 N2D AK certificates (convenience copy) | `caec277104792bcace4b0d0b4510484613a41a9c2cf3f17814484a576e48e075` | AIA URL of a GCE AK certificate: <http://privateca-content-6a296e11-0000-2725-92a1-883d24f8f850.storage.googleapis.com/c5d5570c2c122e4f7db7/ca.crt>, fetched 2026-10-06 |
| `intel-sgx-root-ca.pem` | Intel "SGX Root CA" (root of the PCK chain that certifies TDX quoting enclaves, and of the TCB signing chain of Intel's TCB info and QE identity; ECDSA P-256, valid to 2049-12-31). Used only for gcp-tdx (`TrustAnchors::builtin_for`) | `44a0196b2b99f889b8e149e95b807a350e7424964399e885a7cbb8ccfab674d3` | <https://certificates.trustedservices.intel.com/Intel_SGX_Provisioning_Certification_RootCA.cer>, fetched 2026-10-09; byte-identical to the last certificate of the PCK chain embedded in a GCE C3 TDX quote captured the same day |

Notes:

- Intermediates are not trust anchors. Every intermediate, whether pinned here,
  carried in the evidence or supplied as collateral, must chain by signature to
  the pinned root. Google issues AK certificates from several intermediates
  under one root; add a new one here (or pass it as collateral) when GCE
  rotates.
- go-tpm-tools also ships the legacy `tpm_ek_root_1` hierarchy
  (`tpm_ek_v1_cloud_host_root`). It is deliberately not accepted for AK
  certificates.
- The AMD chain is checked by hand (RSASSA-PSS SHA-384 for ARK -> ASK ->
  VCEK, ECDSA P-384 SHA-384 for the report) so the verifier does not depend
  on the `sev` crate's platform code.
- Refresh check: `curl -s https://kdsintf.amd.com/vcek/v1/Milan/cert_chain`
  and compare with the two AMD files.
- The anchors are per platform: `TrustAnchors::builtin()` (gcp-snp and mock)
  holds the Google and AMD certificates and no Intel root;
  `TrustAnchors::builtin_for(gcp-tdx)` holds the Google certificates and the
  Intel root and no AMD chain. A root carried inside a TDX quote's
  certification data is never trusted; only the pinned Intel root is.
- Intel refresh check: `curl -s https://certificates.trustedservices.intel.com/Intel_SGX_Provisioning_Certification_RootCA.cer | sha256sum`
  (the file is DER) and compare with the pinned hash.
