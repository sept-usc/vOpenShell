<!-- SPDX-License-Identifier: Apache-2.0 -->

# AMD SEV-SNP test vectors (public)

`report_milan.hex` (an AMD Milan SEV-SNP attestation report, hex) and `vcek_milan.der` (the VCEK of the chip that signed it) are copied unchanged from the `sev` crate 8.0.0 (`tests/certs_data/`, Apache-2.0, https://github.com/virtee/sev). The VCEK is issued by AMD's real Milan ASK, so `evidence::snp::tests::real_amd_milan_vectors` checks the verifier's X.509 rules and VCEK extension parsing against a real AMD certificate on every test run.
