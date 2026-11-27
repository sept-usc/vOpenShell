# vopenshell-verifier

Pure, offline appraisal of vopenshell evidence: `appraise(&AppraisalInput) -> ClaimTree`.
No network, no filesystem, no clock (the caller passes `now_unix`). Every
check fails closed; missing collateral or anchors give NOT_READY, never PASS.

## Inputs

| Field | Meaning |
|---|---|
| `evidence` | The `EvidenceBundle` from the machine. |
| `request` | The caller's own record: nonce, TLS peer SPKI hash (`None` offline, which fails F1's channel check), expected owner key, expected access mode (`restricted` or `public`), required stage (`PreDeploy` or `Deployed`). |
| `collateral` | VCEK (tried after the bundle's VCEK and its certificate table's; the first that verifies is used), extra Google AK intermediates and, for `gcp-tdx`, Intel's TCB info, QE identity (raw signed JSON bodies with their issuer chains), PCK CRL and root CA CRL, fetched by the client. |
| `reference` | The release manifest (golden PCRs, release ID, gateway.toml and supervisor image pins, and the platform's hardware reference: the SNP TCB floor on `gcp-snp`, the MRTD and the minimum Intel `tcbEvaluationDataNumber` on `gcp-tdx`, and there optionally the RTMR references: the firmware's SHA-384, the predicted RTMR1 and RTMR2, and RTMR0's template inputs with the recorded hosts). |
| `policy` | `allow_mock`, a TCB floor that raises the manifest's (SNP `min_tcb` on `gcp-snp`, the minimum Intel `tcbEvaluationDataNumber` on `gcp-tdx`; set for the other platform, either one FAILs), and optional expectations: the sandbox's policy YAML (`--expect-policy FILE`), its OpenShell policy hash (`--expect-policy-hash HASH`), the request digest (`--expect-deploy SHA256`), the image (`--expect-image sha256:<hex>`: the image ID of the uploaded image), the exact set of effective callers (`--expect-callers`) and the caller's own key (`--caller-key`); for a `gcp-tdx` manifest with RTMR references also the TDX anchor (`td+vtpm`, the default, or `td`), RTMR0 host entries of the caller's own and an expected GCE instance (each set with any other manifest FAILs `evidence.shape`). Expectations apply at both stages, so at `PreDeploy` (nothing deployed) an expectation about the deployment fails `deploy.admit`, and only an empty expected caller set holds. |
| `anchors` | `TrustAnchors::builtin_for(platform)`: the Google EK/AK root plus the AMD Milan ARK/ASK (`gcp-snp`, `builtin()`) or the Intel SGX Root CA (`gcp-tdx`), embedded and hash-pinned (see `anchors/README.md`). |

`record` holds the JSON forms of these inputs (`RequestRecord`,
`PolicyRecord`, `AnchorsRecord`, `CollateralRecord`), with lossless
conversions both ways, used by the fixture vectors
(`tests/fixtures/mock/`). A record names inputs only; a checker compares
recorded anchors with its own pins.

## Output

A claim tree (format version `CLAIM_TREE_VERSION` = 4, the only one this
build writes; `AppraisalInput::claim_tree_version` is recorded in the
tree) with the top-level claims P1 (genuine TEE), P2 (same boot), P3 (machine identity),
P4 (firmware), S1 (system image), D1 (deployment), W1 (workload), W2
(closed), F1 (fresh). Each has its individual checks as children (ids in
`claim_ids`), roots of trust and assumptions; on `gcp-snp` and `gcp-tdx` P2
and everything that depends on it carry "Google host trusted (vTPM
host-managed)", and P2 also the platform's guest-binding assumption (the
SNP report or TDX quote and the vTPM quote are bound by measured guest
code, not by hardware). S1 and the firmware check say that the golden PCR
and firmware reference values are the release manifest's, which the
verifier compares without verifying how they were obtained, and
`not_proven` names which of them the documented recording computes from
the build and which it takes from a first boot. On `gcp-tdx` without RTMR references P4 adds "the MRTD reference value
is a trust-on-first-use recording, not Google's signed launch
endorsement". `not_proven` lists what a PASS does not cover, per platform
(on `gcp-tdx` without RTMR references also: the ledger is in the vTPM, not
in a TDX RTMR; RTMR0 to RTMR3 are not appraised; the quote carries no
instance identity); the provisioning certificate's `notAfter` and an
admitted WebSocket route add items.

On `gcp-tdx` with RTMR references the mode (`input::TdxMode`, from the
manifest and the local policy, never from the evidence) selects the
shape. `td+vtpm` keeps the tree above and adds `platform.tdx.mrowner`
(P3), `boot.tdx_rtmr0` and `boot.tdx_ccel` (P4) and `boot.tdx_rtmr1` to
`boot.tdx_rtmr3` (S1), with the assumptions that MRTD and the CFV are
computed from Google's TDVF, that RTMR0's host inputs are reviewed
recordings, and that the RTMR predictions come from the build. `td` rests
P2 on REPORTDATA (assumption: the measured attestd wrote it, which holds
only if guest root was never compromised before evidence time), P3 on
MROWNER, and P4 and S1 on MRTD and the RTMRs; the vTPM's claims
corroborate (`profiles::corroboration`: a FAIL stays a FAIL, NOT CHECKED
becomes INFO). Its `not_proven` names what that leaves open: an
extend-only history, the first ledger of the boot, Google Cloud
provenance, host inputs beyond digests, Google's endorsement, the
vTPM-only measurements, the references' provenance and a second root
against extracted Intel keys (docs/design.md appendix E.9).

The core gives each platform a fixed shape (`appraise::shape`): which
profile claims go into P1 to P4, with which roots and assumptions, and
which ids are required. If a profile omits a required id, the group gets a
NOT CHECKED claim for it; if the profile reports it only as INFO, the group
gets a NOT CHECKED `<id>/required` claim (except ids that are INFO by
design, such as `boot.snp_measurement`). So a platform group can never pass
on INFO alone, and a new platform cannot inherit another's shape: the match
on `Platform` is exhaustive.

A boot has one deployment and one sandbox, so every check occurs once and
its id is unqualified. D1 holds `ledger.owner_key`, `access.mode`,
`access.callers` and `deploy.admit`; W1 the workload checks
(`runtimes::openshell::WORKLOAD_CHECKS`): `deploy.image`,
`policy.readback`, `policy.effective`, `policy.landlock`,
`workload.confined`, `workload.resources`, `workload.live` and `routes.exposed`; W2
`ledger.stage`, `gateway.ready`, `deploy.closed` and
`live.matches_readback`. At stage `PreDeploy` W1 is INFO without checks, W2
holds `ledger.stage`, `gateway.ready` and `live.predeploy`, and D1 has
`deploy.admit` only when the caller expects something of the deployment.
The core places claims by position, never by id alone: a claim no group
takes is kept as its own top-level claim, and a tree in which an id occurs
twice gets a FAIL `tree.unique_ids`, so a second claim can never hide
behind the first one's PASS.

## Checks

- SNP report: VCEK -> ASK -> ARK (the VCEK and the ASK signed with
  RSASSA-PSS SHA-384, no other algorithm), the VCEK not a CA, ECDSA
  P-384 report signature, VCEK hwID and TCB extensions equal the report,
  debug and migration agent off, VMPL 0 (GCE runs no SVSM), CPUID in the
  product line's range, four TCB values at the floor, REPORT_DATA = rd.
- TDX quote (`evidence::tdx`, `gcp-tdx`): a version 4 DCAP quote parsed
  strictly (exact length, certification data types 6 and 5, a strict PEM
  chain); PCK leaf -> PCK Platform or Processor CA -> the pinned Intel SGX
  Root CA (an embedded root is never trusted); the leaf's SGX extension
  (FMSPC, PCE-ID, TCB); QE report signature and its binding of the
  attestation key; quote signature; TD attributes (debug off, reserved
  bits clear, SEPT_VE_DISABLE set); Intel's root CA and PCK CRLs (issuers
  whose keyUsage, if present, has cRLSign); QE identity and TCB info
  (signatures over the exact JSON bytes by the Intel SGX TCB Signing
  certificate, ids, versions, validity windows, `tcbEvaluationDataNumber`
  at least the minimum, TCB level; the TDX module matched against the
  legacy `tdxModule` when `TEE_TCB_SVN[1]` is 0, else against its identity
  `TDX_<n>` only, as in Intel's QVL) with platform, module and QE all
  UpToDate; REPORTDATA = rd; MRTD = the manifest's and not all zero
  (without RTMR references, RTMR0 to RTMR3 reported, not appraised). Missing Intel collateral is
  NOT_READY only if nothing that is there fails: every check whose inputs
  are present runs (an item that cannot be authenticated, for want of its
  issuer chain or the pinned root, gets every check but its signature),
  and its failure outranks a missing item. The
  real-hardware sample in `tests/data/gcp-tdx-2026-10-09/` passes with the
  real root.
- RTMRs (`profiles::gcp_tdx_rtmr`, `gcp-tdx` with RTMR references): RTMR0
  a candidate of the template (the CFV and the release's Secure Boot
  events with each host's TD HOB, ACPI variant and boot variables, from
  the manifest and the local policy) with that host's TD attributes and
  XFAM; RTMR1 and RTMR2 equal to the manifest's; RTMR3 zero; MROWNER the
  SHA-384 of every expected instance's JSON (the local one, and the AK
  certificate's when it verifies; INFO with none); the CC event log, if
  sent, parsed strictly (`vopenshell_protocol::ccel`) and replaying to
  RTMR0 to RTMR3, used only to explain a mismatch. A value that differs
  FAILs even in an unverified quote; a match PASSes only in a verified one.
- TPM quote: restricted RSA (or P-256) AK, signature, `qualifiedSigner` =
  the AK's Endorsement-hierarchy qualified name, `extraData` = qd, selection
  exactly PCRs 0, 2, 4, 7, 8, 11, 12, 13 (SHA-256), PCR digest.
- AK certificate: chain to the pinned Google root, key equals the AK, a
  production GCE instance identity.
- Ledger: replay from zero equals quoted PCR 8, typed bodies, and every
  rule of `vopenshell_protocol::LedgerTracker` (the one implementation
  shared with attestd, the guest and the client): the linear order
  `GENESIS, OWNER_KEY, ENDPOINT_KEY, GATEWAY_READY, ADMIT, IMAGE, READBACK,
  CLOSED` (FAULT after GENESIS), so a second ADMIT is refused wherever it
  comes; the per-kind size caps; IMAGE and READBACK bound to ADMIT; CLOSED's re-read of the sandbox
  state and the global settings equal to READBACK's. Claims
  that read the ledger are NOT CHECKED unless it is anchored to a verified
  PCR 8; on `gcp-tdx` with RTMR references, in `td+vtpm` also to the head
  the verified REPORTDATA binds, and in `td` to that alone (a verified
  PCR 8 that differs FAILs).
- Stage: `PreDeploy` requires GATEWAY_READY last, and evidence-time `live`
  with no container (no OpenShell or unknown container on the appliance;
  none of the run's scope on mock) and every critical unit running
  (`live.predeploy`). Expectations about a deployment are not ignored
  there: any one given adds `deploy.admit`, which fails without an ADMIT
  (the callers are in `access.callers` at both stages). `Deployed` requires
  CLOSED last. A deployment in progress (ADMIT, IMAGE or READBACK last) is
  NOT CHECKED (verdict NOT_READY, never PASS): the workload checks,
  `deploy.closed` and the live comparison are then NOT CHECKED too, never
  relaxed. Any FAULT fails.
- Access: OWNER_KEY records the expected access mode (`access.mode`);
  `access.callers` lists the effective callers (the callers of the
  deployment once CLOSED is recorded, valid until reboot: in restricted
  mode everyone who may call) and says whether the owner key is one of
  them (an unlisted owner key may not call); PASS in restricted mode, INFO
  in public mode when nothing is expected. In every mode it checks the
  expected set and the caller's own key (accepted in restricted mode only
  if it is an effective caller, the owner key included only if listed; in
  public mode always), so either makes it PASS or FAIL. When an admitted route
  accepts WebSocket sessions, `access.mode` also says how a
  session is authorized in the mode (once, by the signature of a listed caller
  key on its upgrade request; or not at all in public mode), and `not_proven` adds what
  happens inside a session after its upgrade, worded the same way per mode.
- Deployment (`deploy.admit`): the owner signature with the caller's own
  owner key, this boot, the expected access mode and request digest; the
  detail lists the vOpenShell policy admitted (the sandbox, the image
  source, the routes with their limits, the providers, the interactive
  declaration and the caller count). Workload: IMAGE records the image the
  workload runs, and the expected image if set (`deploy.image`); admission accepted, policy hash, proposals
  off at global and sandbox scope, the pinned supervisor image
  (`policy.readback`); the effective policy, the Landlock path rules and the
  service routes (below); a confined workload with no host bind mount
  (`workload.confined`); the CPU and memory limits READBACK recorded equal
  the owner-signed ones, or none recorded when none were signed
  (`workload.resources`); its workload and supervisor containers unchanged
  since READBACK (`workload.live`).
- Closing step (`deploy.closed`): CLOSED destroyed the provisioning
  identity (`provision-cli-home`, `provision-client-key`,
  `provision-client-key-file`), an admin RPC without a client certificate
  and the server certificate as a client were refused, and its re-read of
  the sandbox state and the global settings equals READBACK's. NOT CHECKED
  while the deployment is in progress. The provisioning certificate's
  `notAfter` (guest clock) is not a cutoff for admin access: pinned
  OpenShell checks the client certificate's validity only when a TLS
  connection is established and keeps the authenticated identity for that
  connection, so an admin connection opened before `notAfter` can keep
  working after it. The claim's texts and `not_proven` say so.
- Live (`live.matches_readback`): evidence-time `live` equals READBACK's
  exactly, every critical unit has a running invocation, and every
  container is accounted for by the ledger with its role, owner and image;
  an unknown container fails.
- Effective policy (`policy.effective`, model and rules in
  `crates/policy-check`): the sandbox's policy YAML from ADMIT, parsed with
  upstream's own schema parser (vendored in `third_party/`) and converted as
  upstream converts it (a policy with `network_middlewares` is refused),
  equals READBACK's effective policy except for the supervisor's baseline
  paths and the rules of the admitted providers, which the claim lists. The conversion model is checked against
  vectors produced by upstream's code (`tests/fixtures/policy-vectors.json`,
  `scripts/gen-policy-vectors.sh`).
- Landlock path rules (`policy.landlock`):
  `check_landlock` of `crates/policy-check` on the admitted policy, never
  the effective one: `hard_requirement`, normalized paths, nothing beneath
  `/proc` or `/sys`, beneath `/dev` only `/dev/null`, `/dev/zero`,
  `/dev/full`, `/dev/random`, `/dev/urandom`, `/dev/tty`, `/dev/pts` and
  `/dev/shm`, nothing at or beneath `/.openshell`, the supervisor CA
  directory or `/etc/mtab` (Docker's link to `/proc/mounts`), nothing
  beneath a read-write path (upstream's baseline
  additions included when the sandbox is networked, as `policy.effective`'s
  comparison decides: network rules in the policy or a rule of an admitted
  provider; NOT CHECKED when that comparison fails). READBACK's
  `workspace_root` is recorded exactly when `include_workdir` is in effect
  and is then a listed read-write path. The claim assumes what the measured
  controller checked in the image before ADMIT (no policy path through an
  image symlink other than a usrmerge alias, plain `/proc`, `/sys`, `/dev`,
  `/run` and CA directories), which the verifier cannot see.
- Service routes (`routes.exposed`): READBACK's routes are exactly the
  admitted ones, each with its port and the `strip` authorization mode, and
  CLOSED's re-read kept their `services_sha256`. The detail lists each route
  with its limits, the owner's interactive declaration (which the verifier
  cannot check), who may open WebSocket sessions under the access mode, and
  the time scope: routes are read at READBACK and re-read at CLOSED, not in
  evidence-time `live`. An expected policy does not pin the sandbox's
  routes, whether they accept WebSocket sessions, their limits or its
  interactive declaration; only an expected request digest
  (`--expect-deploy`) does.

## Features and tests

- `mock-signer` exposes `test_support`: the mock platform's Ed25519 signer,
  a test PKI that signs gcp-snp-format evidence (fixed P-384 VCEK, RSA AK),
  a test Intel PKI (`TdxTestPki`: a test "Intel SGX Root CA", PCK Platform
  CA, PCK certificate, TCB signing certificate and QE attestation key) that
  signs gcp-tdx-format quotes, TCB info, QE identities and CRLs, and
  complete fixtures for every access mode and several deployments
  (`Deployment`: an uploaded image, with or without a provider,
  the sandbox's policy, routes and interactive declaration), each ledger
  built through `LedgerTracker`. It adds no verification path; test-signed
  evidence verifies only against the test anchors.
- `cargo test -p vopenshell-verifier --locked` runs the unit tests and the
  vectors in `tests/fixtures/mock/` (among them `gcp-tdx-testpki-*` and the
  `neg-gcp-tdx-*` rejections: missing collateral, a bad quote signature, a
  wrong nonce, debug, a TCB not UpToDate, a revoked PCK certificate, expired
  TCB info, a low evaluation data number, another MRTD, an all-zero MRTD, a
  mismatching QE identity, edited Intel JSON (also with a CRL missing), a
  CRL issuer without cRLSign, the real anchors; the deployment vectors: a
  second ADMIT, a CLOSED whose re-read of the sandbox, its routes or the
  global settings changed, a failed CLOSED probe, a deployment in progress (NOT_READY), routes read back
  on another port or missing, a missing workspace root, and a policy or
  working directory that breaks a Landlock rule; and the 31 gcp-tdx RTMR
  vectors of both anchors, listed in `tests/fixtures/mock/README.md`).
  Regenerate them with `VOS_REGEN_FIXTURES=1 cargo test -p
  vopenshell-verifier --locked fixtures_match_committed`. It also runs
  `evidence::tdx::tests::real_gcp_tdx_sample_*`, which verify the real C3
  quote and Intel collateral in `tests/data/gcp-tdx-2026-10-09/` with the
  real pinned Intel root at a fixed time, and tampered copies of them, and
  `tests::tdx_rtmr::real_gcp_tdx_reports_in_rtmr_modes`, which appraises
  the platform evidence of the six committed gcp-tdx reports of format v1
  (their ledgers, of a format the ledger parser refuses, are not replayed:
  rd is recomputed from the report's nonce and the evidence, with the
  ledger's length and the head of its digest chain): as recorded, every platform claim is the
  recorded one and the verified PCR 8 is that head; with in-memory
  manifest copies that carry RTMR references, in `td+vtpm` and `td`, their
  RTMR0 to RTMR3 and MROWNER pass against the committed host entry and
  firmware.
- The ignored test `real_gce_sample` checks the parsers against captured
  GCE evidence kept outside the repository (`VOS_REAL_SAMPLE_DIR`).
