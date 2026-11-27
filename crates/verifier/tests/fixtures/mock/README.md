# Synthetic appraisal vectors

Each `*.json` file is a `test_support::FixtureFile`: a complete appraisal
input (bundle, manifest, request context, local policy, trust anchors,
collateral, time) and the expected outcome (verdict and the sorted ids of
the failing checks). Every ledger records at most one deployment (ADMIT,
IMAGE, READBACK, CLOSED) of one sandbox, `demo`, so every id is
unqualified.

- `mock-*`: the mock platform (Ed25519 mock signer), appraised with
  `allow_mock`. The name gives the access mode and the deployment: an
  uploaded image (`mock-private-deployed`), every expectation set
  (`mock-allowlist-expectations`, callers 1 and 2), an admitted provider
  (`mock-private-provider`), no WebSocket route (`mock-public-no-websocket`), or nothing deployed yet
  (`mock-private-predeploy`).
- `gcp-testpki-*`: the real gcp-snp formats (SEV-SNP report, TPMS_ATTEST
  quote, X.509 chains), signed by the deterministic test PKI. The anchors in
  these files are test roots; the built-in anchors reject this evidence
  (`neg-gcp-real-anchors`).
- `gcp-tdx-testpki-*`: the real gcp-tdx formats (a version 4 Intel TDX
  DCAP quote with an embedded PEM PCK chain, Intel's signed TCB info and QE
  identity as raw JSON bodies, DER CRLs, the vTPM quote), signed by the
  deterministic test Intel PKI (`TdxTestPki`: a test "Intel SGX Root CA",
  PCK Platform CA, PCK leaf, TCB signing certificate, QE attestation key)
  and the test Google chain. The anchors in these files hold the test
  Intel root; the built-in gcp-tdx anchors reject this evidence
  (`neg-gcp-tdx-real-anchors`). `gcp-tdx-testpki-versioned-module-identity`
  passes with a module matched through its identity `TDX_01`, not the
  legacy `tdxModule`. `neg-gcp-tdx-*` covers missing Intel collateral
  (NOT_READY), a bad quote signature, a wrong nonce, debug=1, a TCB that is
  not UpToDate, a revoked PCK certificate, expired TCB info, an evaluation
  data number below the manifest's minimum, an MRTD that differs from the
  manifest, an all-zero MRTD in both quote and manifest, a QE identity that
  does not match the QE, a changed byte in Intel's signed JSON (also with
  the root CA CRL missing: FAIL, not NOT_READY), and a CRL whose issuer's
  keyUsage lacks cRLSign.
- The gcp-tdx RTMR vectors (31; docs/design.md appendix E): a manifest
  with RTMR references (the predicted RTMR1 and RTMR2, RTMR0's template
  with recorded hosts, an MRTD computed from the firmware), evidence with a
  synthetic CC event log that replays to the quote's RTMRs, and a local
  policy that may set the TDX anchor, host references or an expected GCE
  instance. Passing: `gcp-tdx-testpki-tdvtpm-private` (the default
  anchor `td+vtpm`, both ledger anchors), `gcp-tdx-testpki-td-private`
  (anchor `td`, the vTPM claims as corroboration),
  `gcp-tdx-testpki-td-ccel-absent` (no log: `boot.tdx_ccel` INFO),
  `gcp-tdx-testpki-td-no-google-anchors` and `-no-instance` (no Google root
  pinned: the vTPM claims INFO; MROWNER against a local expectation, or
  INFO with P3), `gcp-tdx-testpki-rtmr0-second-acpi` (a host's second ACPI
  variant) and `gcp-tdx-testpki-rtmr0-local-host` (a host from
  `--tdx-host-reference`). FAIL on one claim each:
  `neg-gcp-tdx-rtmr1-mismatch`, `-rtmr2-mismatch` (another command line)
  and `-rtmr3-nonzero`; `neg-gcp-tdx-rtmr0-unknown-acpi`, `-unknown-host`,
  `-secureboot-off` (the log locates the Secure Boot slot),
  `-td-attributes` and `-xfam` (`boot.tdx_rtmr0`);
  `neg-gcp-tdx-ccel-replay-mismatch` and `-ccel-truncated`
  (`boot.tdx_ccel`); `neg-gcp-tdx-mrowner-mismatch` and
  `-tdvtpm-mrowner-vs-ak` (`platform.tdx.mrowner`);
  `neg-gcp-tdx-td-pcr8-contradiction` (`ledger.replay`: the vTPM
  contradicts the TD-bound ledger); `neg-gcp-tdx-td-vtpm-bad-signature`,
  `-td-ak-unchained` and `-td-golden-pcr-mismatch` (a vTPM check that
  fails stays a FAIL in `td`). `neg-gcp-tdx-td-tampered-ledger-recomputed`
  and `-td-truncated-ledger` FAIL `platform.tdx.report_data`,
  `ledger.replay`, `freshness.nonce` and `platform.tpm.quote`, with no
  claim that reads the ledger passing. `neg-gcp-tdx-td-missing-collateral`
  and `-tdvtpm-missing-collateral` give NOT_READY (REPORTDATA in an
  unverified quote anchors nothing). `neg-gcp-tdx-td-legacy-manifest`,
  `-expected-instance-legacy`, `-host-reference-collision` and
  `neg-gcp-snp-td-policy` FAIL `evidence.shape` (RTMR settings without RTMR
  references, a host label used twice, or on gcp-snp).
- `notready-deploy-in-progress`: the deployment in progress (the ledger
  ends at READBACK, CLOSED not recorded yet) must give NOT_READY, never
  PASS.
- `neg-*`: one defect each (bad signature, wrong nonce, tampered ledger,
  wrong PCR, debug=1, wrong owner key or access mode, a second ADMIT after
  CLOSED or while the deployment is in progress, a CLOSED whose re-read of
  the sandbox, its routes or the global settings differs from READBACK, a
  failed CLOSED probe, a FAULT after CLOSED, a restarted workload or replaced
  supervisor, an unknown container, any container or a stopped unit before
  deploy, routes read back on another port or missing, a missing workspace
  root, a policy or working directory that breaks a Landlock rule, an
  expectation that does not hold, and more; see each file's
  `description`).

All keys are derived at run time from public labels; no private key is
stored here. The files are generated by `test_support::fixture_catalog()`;
every ledger is built through `vopenshell_protocol::LedgerTracker`.
`cargo test -p vopenshell-verifier --locked` checks that the files match the
generator and appraise as expected. To regenerate:

```shell
VOS_REGEN_FIXTURES=1 cargo test -p vopenshell-verifier --locked fixtures_match_committed
```
