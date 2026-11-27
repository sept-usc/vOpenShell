<!-- SPDX-License-Identifier: Apache-2.0 -->

# Intel TDX quote and Intel collateral from Google Cloud (real hardware)

This directory holds a real Intel TDX DCAP quote and the Intel collateral
that appraises it. `evidence::tdx::tests::real_gcp_tdx_sample_*` run the
verifier's full DCAP verification on these files with the real pinned
Intel SGX Root CA (`crates/verifier/anchors/intel-sgx-root-ca.pem`) at
2026-10-09T12:00:00Z. The tests expect a PASS (TCB status UpToDate) and
the facts measured on the VM, and they check that tampered copies fail.

## Provenance

The quote is `quote.bin`. It was captured on 2026-10-09 at about 11:27 UTC
from a Google Cloud `c3-standard-4` Confidential VM with Intel TDX:

- zone `us-central1-a`;
- an Ubuntu 24.04 probe image;
- read through configfs-tsm (`/sys/kernel/config/tsm/report`, provider
  `tdx_guest`);
- `inblob` set to 64 bytes of `0x41` (`A`), so REPORTDATA is 64 x `A`.

The VM was deleted after the probe. The quote carries no vopenshell rd.

The VM's console output corrupted the capture: an unrelated console line was
interleaved into the zero bytes after the quote. The quote itself is intact.

The committed `quote.bin` is exactly the quote: `0x27C + sig_data_len` =
4935 bytes, with `sig_data_len` = 4299. The configfs `outblob` had zero
padding after those bytes. The verifier refuses any byte after the quote, so
attestd must trim the padding before it computes qd (`quote_from_outblob`
in `crates/attestd/src/platform/gce/tdx.rs`).

Measured facts:

| Field | Value |
|---|---|
| Quote version | 4 |
| Attestation key type | 2 |
| TEE type | 0x81 |
| QE vendor | Intel |
| Certification data | type 6, containing type 5 (a PEM PCK chain: leaf, Intel SGX PCK Platform CA, Intel SGX Root CA) |
| FMSPC | `00806f050000` |
| PCE-ID | `0000` |
| TD attributes | `0x0000000010000000` (SEPT_VE_DISABLE only; debug off) |
| XFAM | `0x00000000000602e7` |
| TEE_TCB_SVN | `0f010a00...` (TDX module identity `TDX_01`, ISVSVN 15) |
| MRSIGNERSEAM | zero |
| MRTD | `c1ee9c16...968270a5` (Google's firmware at capture time) |

MROWNER is Google's hash of the deleted probe instance's ID, project number
and zone. It is not appraised.

The collateral was fetched from Intel PCS at 2026-10-09T11:28:53Z, over
HTTPS, with no API key. Each file is the raw response body. The issuer
chains are the URL-decoded response headers.

| File | Source |
|---|---|
| `tcb-info.json` | `https://api.trustedservices.intel.com/tdx/certification/v4/tcb?fmspc=00806f050000` |
| `tcb-info-issuer-chain.pem` | its `TCB-Info-Issuer-Chain` header (Intel SGX TCB Signing, Intel SGX Root CA) |
| `qe-identity.json` | `https://api.trustedservices.intel.com/tdx/certification/v4/qe/identity` |
| `qe-identity-issuer-chain.pem` | its `SGX-Enclave-Identity-Issuer-Chain` header |
| `pck-crl-platform.der` | `https://api.trustedservices.intel.com/sgx/certification/v4/pckcrl?ca=platform&encoding=der` |
| `pck-crl-issuer-chain.pem` | its `SGX-PCK-CRL-Issuer-Chain` header (Intel SGX PCK Platform CA, Intel SGX Root CA) |
| `intel-root-ca-crl.der` | `https://certificates.trustedservices.intel.com/IntelSGXRootCA.der` |

At capture time:

- the TCB info and the QE identity had `tcbEvaluationDataNumber` 20;
- the TCB info was valid until 2026-11-08T10:54:05Z and the QE identity until
  2026-11-08T10:27:47Z;
- the PCK CRL was valid until 2026-11-08T10:29:06Z;
- the root CA CRL was valid until 2027-02-26.

The tests use dates in that window. The verifier never fetches anything
itself.

## SHA-256

```
66da39eb7de7d6865dca3343a44cb4ac5caf1da34ea347777592240c630ac3a5  quote.bin
e881420a2c7b194e46c5c4ad57a2eed7c5a1898ee4cb96b6cea2438aba29826f  tcb-info.json
c550544e4442d9be583a5eddd48df8ba0149ddeef40efd3737ebe0f885dc3711  tcb-info-issuer-chain.pem
f7c42807655b8fdd405d26217d2fc5aefcee26d09bfa246b2478113ed92e4932  qe-identity.json
c550544e4442d9be583a5eddd48df8ba0149ddeef40efd3737ebe0f885dc3711  qe-identity-issuer-chain.pem
8ea548d1fa20101ccb1fcfa62bfecec723cdfd39d46d7e8c5833110123903a55  pck-crl-platform.der
53455737e6ac56b26ad1023d371783c00dfa085aa55ac5c26f9f99ae6140bae5  pck-crl-issuer-chain.pem
c114be5d5ca7aab2d37817eca55aa8a2353853809904ff3695b31c26bcb7465b  intel-root-ca-crl.der
```

`real_gcp_tdx_sample_provenance` checks these hashes against the files.
