# vOpenShell v0 design

This is the normative design of vOpenShell v0, as the code in this repository implements it. Every format is defined once, in `crates/protocol`; its vectors are in `crates/protocol/src/vectors.rs`, and `tests/fixtures/protocol_vectors_oracle.py` recomputes them independently. A difference between this document and that code is a bug in one of them.

Sections 0 to 7 define the system: scope, versions, the ledger, the deploy request, the image sources, the two policy layers, the endpoint and the controller, and the verifier. Section 8 covers build and run, section 9 the test plan. The appendices hold the detailed rules, numbered so that code comments can cite them (for example D.8): [A](#a-access-modes-and-call-signature-normative) for access modes and the call signature, [D](#d-calls-streaming-sessions-and-landlock-path-rules-normative) for calls, streaming, sessions and the Landlock path rules, and [E](#e-gcp-tdx-rtmr-appraisal-normative) for the gcp-tdx RTMR appraisal. [Out of scope](#out-of-scope) lists what v0 does not do.

[ARCHITECTURE.md](../ARCHITECTURE.md) explains how the parts fit together, and the [README](../README.md) explains how to use them.

## 0. Scope

vOpenShell runs one AI agent inside a confidential VM (CVM) under upstream OpenShell. Anyone with the right inputs can check, from hardware-signed evidence, which machine, system image, agent image and policy serve a request. v0 provides:

- **Platforms:** `gcp-snp` (Google Cloud N2D with AMD SEV-SNP), `gcp-tdx` (Google Cloud C3 with Intel TDX, with the RTMR appraisal of [appendix E](#e-gcp-tdx-rtmr-appraisal-normative)) and `mock` (a software signer for tests, which proves nothing about hardware).
- **A measured appliance:** a read-only system image (a unified kernel image and a dm-verity root), pinned by a release manifest.
- **A ledger and bound evidence:** an append-only ledger extended into the vTPM's PCR 8, and evidence that binds the hardware report, the vTPM quote, the ledger, the containers that run, the caller's nonce and the endpoint's TLS key (section 2).
- **One deployment per boot:** exactly one sandbox (one workload container and its OpenShell supervisor) from exactly one image, admitted by one owner-signed request (one ADMIT). The deployment closes automatically: a closing step destroys the OpenShell admin identity, and the ledger records CLOSED. This release has exactly one deployment per boot and runs no middleware inside the CVM.
- **One image source:** an image uploaded as a `docker save` tar (section 4).
- **A two-layer security policy:** vOpenShell's own policy, signed into ADMIT or fixed by the release, and the OpenShell sandbox policy nested in it (section 5).
- **Access and serving:** access modes `restricted` (exactly the listed callers may call) and `public` ([appendix A](#a-access-modes-and-call-signature-normative)); 1 to 8 routes with streamed answers, WebSocket sessions and an owner-declared terminal ([appendix D](#d-calls-streaming-sessions-and-landlock-path-rules-normative)); providers whose credentials go only to OpenShell's credential store.
- **Verification:** a read-back of what OpenShell reports (READBACK) and a pure verifier that produces a claim tree (section 7).

Upstream OpenShell runs at commit `8719fc9f37a93dd96435cf6753ae53c8ee8809e6` with one patch, receiver binding ([`third_party/openshell-patches`](../third_party/openshell-patches/README.md)): the supervisor relays traffic to a destination named by host name only through TLS that validates the server. Everything else vOpenShell adds runs beside it. State lives in memory for one boot; a restart is a new boot, with a new ledger, new keys and no agent.

### Principles

- **Pinned upstream.** OpenShell is built from the commit above (`OPENSHELL_COMMIT` in `scripts/lib/common.sh`) with the patches in `third_party/openshell-patches`, applied at build and recorded in `out/openshell-artifacts.json`. A limit taken from upstream names the upstream constant it copies.
- **Fail closed.** A check that cannot be made is NOT CHECKED or FAIL, never PASS. Untrusted input is parsed strictly, with size limits, and unknown fields are refused.
- **Recorded before use.** Every owner input is recorded in the ledger (ADMIT) before anything uses it. Before ADMIT the controller only receives the image and hashes it; its first use is `docker load`, after ADMIT.
- **Checks before ADMIT.** A failure after ADMIT is a FAULT that ends the boot, and there is no rollback. So every check that can be made before ADMIT is made there, and a refusal there records nothing: the session ends with an error, and `/v1/deploy` reopens. One shared predicate, `admit_check` in `crates/protocol` with the policy rules of `crates/policy-check`, runs in the client after it signs and before it uploads (the policy rules already before signing), in the endpoint before it reads the body, and in the controller before it appends ADMIT. The endpoint and the controller add the guest's credential and sandbox-spec limits (`crates/guest/src/deploy_check.rs`). attestd applies the part that needs no secrets again at append. The controller adds the checks that need the provider profiles (section 6). It does not read the image: an image Docker or OpenShell cannot run FAULTs after ADMIT, and the owner reboots and deploys again.
- **One implementation per rule.** The ledger rules exist only in `vopenshell_protocol::LedgerTracker`, which attestd (at append), the verifier (at replay), the guest and the client all use. The policy model and rules exist only in `crates/policy-check`.
- **Signed and recorded structures are exact.** Every field is required on the wire. Lists and maps may be empty but are never absent, and there are no serde defaults. Parsing requires `canonical(parse(x)) == x` for the signed deploy and secrets headers and for every ledger event body, so a second encoding of the same value is refused (a struct sent as an array of its fields, or an explicit `null` for an omitted optional field). Evidence bundles (in the client) and attestd's socket lines, which are JSON but not canonical, must likewise re-encode from their parsed type to the same JSON value.

### Topology

```mermaid
flowchart LR
  subgraph Off["Off the CVM"]
    O["Owner CLI<br/>vopenshell deploy / verify / call"]
    U["Caller or end-user CLI<br/>vopenshell verify / call / session"]
  end
  subgraph CVM["GCE N2D SEV-SNP or C3 TDX VM (measured image)"]
    EP["vopenshell-guest endpoint<br/>:443 TLS, per-boot key"]
    CT["vopenshell-guest controller<br/>(until CLOSED)"]
    AT["vopenshell-attestd<br/>ledger, evidence"]
    GW["openshell-gateway<br/>127.0.0.1:17670"]
    DK["dockerd 29"]
    SB["one sandbox:<br/>supervisor + workload"]
  end
  TPM["Google vTPM"]
  SP["AMD SP (SNP report) or<br/>TDX module and Intel QE (TD quote)"]
  O -- "attested TLS" --> EP
  U -- "attested TLS" --> EP
  EP -- UDS --> AT
  EP -- UDS --> CT
  CT -- "openshell CLI (mTLS, provisioning cert)" --> GW
  CT -- "docker load" --> DK
  CT -- UDS --> AT
  EP -- "HTTP loopback service route" --> GW
  GW --> DK --> SB
  AT --> TPM
  AT --> SP
```

### Roots of trust

Each claim of the verifier names the roots it rests on (`vopenshell_protocol::claims::roots`).

- **R-HW, AMD (gcp-snp).** The SNP report is signed by VCEK, ASK and ARK (Milan). It proves SEV-SNP with debug off and gives the TCB version. Its MEASUREMENT covers only Google's firmware.
- **R-HW, Intel (gcp-tdx).** The TD quote is signed by an attestation key that Intel's quoting enclave (QE) certifies in its QE report, which the PCK certificate's key signs; the PCK certificate chains through the PCK Platform or Processor CA to the pinned Intel SGX Root CA. Intel's collateral, fetched by the client from Intel's Provisioning Certification Service and signed under the same root, gives the TCB status of the platform, the TDX module and the QE (TCB info, QE identity) and revocation (PCK CRL, root CA CRL). The quote proves TDX with debug off and the TCB status. With a release that carries RTMR references, the quote's MRTD and RTMR0 to RTMR3 also identify the firmware and the boot image ([appendix E](#e-gcp-tdx-rtmr-appraisal-normative)). The QE runs on the host, outside the TD; the verifier checks its report against Intel's QE identity.
- **R-PRB, Google's host (assumed honest).** Google's hypervisor manages the vTPM. The PCRs, the ledger in PCR 8, and the link between the hardware report and the vTPM quote rest on this assumption on both platforms. In gcp-tdx's `td` anchor the vTPM only corroborates; of the claims a `td` verdict needs, only MROWNER rests on this root.
- **R-PRA, Google-signed artifacts.** The AK certificate chains to Google's EK/AK CA and names the instance (project, zone, instance).
- **R-PUB, the publisher.** The release manifest pins the golden PCRs (0, 2, 4, 7, 11, 12 and 13), the release ID, the OpenShell commit, the SHA-256 of `gateway.toml` and of the other OpenShell artifacts, and the platform's hardware reference: on gcp-snp the SNP TCB floor; on gcp-tdx the MRTD, the minimum Intel TCB evaluation data number and, optionally, the RTMR references. `record-golden.sh` records PCR 7, PCR 4 (gcp-snp), PCR 2 (gcp-tdx) and PCRs 12 and 13 (zero) only if they equal the values computed from the build. PCR 0, PCR 11, PCR 2 on gcp-snp and PCR 4 on gcp-tdx are trust on first use (TOFU). The manifest has no built-in signature; a verifying party obtains it through a channel it trusts.
- **R-OWN, the owner.** The owner's Ed25519 public key and the access mode are set in instance metadata, and attestd records both (OWNER_KEY) before anything else. Only requests signed by the owner key can deploy. In restricted mode the caller keys that request lists are everyone who may call; the owner key has no call right of its own and may call only if the request lists it.
- **R-LOC, the verifying party.** Its own inputs: the expected owner key and access mode, the release manifest, a raised TCB minimum, and optional expectations of the deployment (section 7).

## 1. Versions

| Item | Value |
|---|---|
| Deploy request (`DEPLOY_REQUEST_VERSION`) | 5, the only accepted version (4 and earlier are refused) |
| Deploy signing message | `"vopenshell.deploy.v5\0" ‖ SHA-256(canonical(request))`, Ed25519 with the owner key, verified with `verify_strict` |
| Event digest domain | `"vopenshell.ev.v1\0"` |
| `rd` and `qd` domains | `"vopenshell.rd.v1\0"`, `"vopenshell.qd.v1\0"` |
| Call signature | v2 only, domain `"vopenshell.call.v2\0"` |
| Mock report and quote domains | `"vopenshell.mock.report.v1\0"`, `"vopenshell.mock.quote.v1\0"` |
| `EVIDENCE_VERSION` | 2 |
| `MANIFEST_VERSION` (release manifest) | 1 |
| Claim tree version | 4 (`ClaimTreeVersion::V4`, the only variant) |
| deploy.toml | `format = 5`, the only format the CLI reads |
| Quoted PCRs | 0, 2, 4, 7, 8, 11, 12, 13 (SHA-256 bank); golden PCRs 0, 2, 4, 7, 11, 12, 13; ledger PCR 8 |
| Platforms | `gcp-snp`, `gcp-tdx`, `mock` |
| Access modes | `restricted`, `public` (the earlier `private` and `allowlist` are refused) |

## 2. Ledger

The ledger is the boot's append-only record. Each event's digest is extended into PCR 8 of the vTPM (SHA-256 bank), so a later compromise can add events but cannot change earlier ones.

**Event kinds**, in the only legal order: `GENESIS, OWNER_KEY, ENDPOINT_KEY, GATEWAY_READY, ADMIT, IMAGE, READBACK, CLOSED`, plus `FAULT`.

**Phases** (wire names): `empty → genesis → owner_key → endpoint_key → gateway_ready → admitted → image_loaded → read_back → closed`. FAULT is legal in every phase except `empty` and `faulted`, CLOSED included, and leads to `faulted`, which is terminal. Nothing but FAULT follows CLOSED. `Phase::next` is the single barrier: ADMIT is legal only in `gateway_ready`, so a second ADMIT is a phase violation in attestd's append, in the verifier's replay and in the client. attestd refuses it with `event ADMIT is not allowed in phase <phase>`.

| Kind | Writer | Body (`crates/protocol/src/events.rs`) |
|---|---|---|
| `GENESIS` | attestd | `boot_id`, `platform`, `release_id` (the dm-verity root hash), `pcr8_start`, `attestd_version` |
| `OWNER_KEY` | attestd (from instance metadata) | `owner_pubkey_b64` (canonical, not of small order), `access` |
| `ENDPOINT_KEY` | endpoint | `spki_sha256`: SHA-256 of the endpoint's TLS public key |
| `GATEWAY_READY` | controller | `gateway_version`, `gateway_toml_sha256`, `ca_cert_sha256`, `ca_key_destroyed` (true), `provision_cert_sha256`, `provision_cert_not_after` |
| `ADMIT` | controller | `request` (the deploy request of section 3, without secrets), `request_sha256`, `signature_b64` |
| `IMAGE` | controller | `image_id` (`sha256:<hex>`), `repo_digests` (at most 4, each 1 to 160 printable characters) |
| `READBACK` | controller | `settings_global`, `sandbox` (a `SandboxReadback`), `live` |
| `CLOSED` | controller | `destroyed`, `admin_rpc_without_cert_refused`, `server_cert_as_client_refused`, `sandbox` (a `SandboxState`), `settings_global_sha256` |
| `FAULT` | any writer, naming itself | `writer`, `reason` (1 to 1024 bytes, a fixed text naming only the step) |

`SandboxReadback` holds `sandbox`, `admission` (state, policy version and hash, revisions), `effective_policy` and `effective_policy_sha256`, `settings`, `workload` (the workload container's projection: network mode, capabilities, privileges, namespaces, devices, mounts, image), `workload_container_id`, `supervisor_container_id`, `supervisor_image_id`, `services` (each `{name, target_port, authorization_mode}`) and `workspace_root`. `SandboxState` is its summary: `sandbox`, `admission`, `effective_policy_sha256`, `settings_sha256`, `services_sha256`.

**Writers.** attestd authenticates each writer by its token file (`/run/vopenshell/{endpoint,controller}.token`) and the peer's uid (`SO_PEERCRED`): the endpoint's token only from the endpoint's uid, the controller's only from root. `EventKind::may_be_written_by` then decides the kind: GENESIS and OWNER_KEY only attestd, ENDPOINT_KEY only the endpoint, GATEWAY_READY to CLOSED only the controller, FAULT any writer, and a FAULT's `writer` must be the authenticated one. attestd's socket ops: `append`; `evidence` (endpoint only); `ledger` (both writers); `live` (controller only; it refuses a record with an unknown container); `status`. attestd serves at most 32 connections, 8 of them kept for uid 0 (the controller and the fault unit).

**Append order.** For each append attestd checks, in order: the token and uid, the writer's right to the kind, `Phase::next`, the event count, the typed parse, its own checks (GENESIS's platform, canonical owner and caller keys, the provisioning certificate's validity at ADMIT, the normalized READBACK `live`, a FAULT's writer), and the ledger tracker; then it extends PCR 8 and reads it back. An extend whose read-back differs is fatal: attestd records nothing more and exits, and its unit's `OnFailure=` powers the VM off (with attestd gone, no FAULT can be appended).

**Size caps** (`crates/protocol/src/ledger.rs`). Size violations fail as `ProtocolError::SizeLimit`.

| Constant | Value |
|---|---|
| `MAX_LEDGER_EVENTS` | 9 (eight events and a FAULT) |
| `MAX_EVENT_BODY_BYTES` | 1 MiB per canonical body |
| `MAX_LEDGER_BYTES` | 3 MiB of canonical bodies, FAULT exempt |
| `MAX_BOOT_BODY_BYTES` | 4 KiB each for GENESIS, OWNER_KEY, ENDPOINT_KEY and GATEWAY_READY |
| `MAX_ADMIT_BODY_BYTES` | `MAX_REQUEST_CANONICAL_BYTES` + 1 KiB = 769 KiB |
| `MAX_IMAGE_BODY_BYTES` | 4 KiB |
| `MAX_READBACK_BODY_BYTES` | 1 MiB |
| `MAX_CLOSED_BODY_BYTES` | 4 KiB |
| FAULT | the 1 MiB event cap only |

A const assert checks that the boot events plus the per-kind caps fit `MAX_LEDGER_BYTES`, so a request that passes `DeployRequest::validate` always fits. READBACK has a tighter bound from the request, `tracker::readback_bound`: twice the policy YAML (the effective policy), 64 KiB (`READBACK_SANDBOX_BYTES`), 256 bytes per route, 2 KiB for the workspace root and 1 KiB for each of the two containers. A const assert keeps it within 1 MiB for every valid request; a READBACK over it is a `LedgerRule` refusal, and the controller FAULTs instead.

**Ledger rules** (`vopenshell_protocol::LedgerTracker`, in `tracker.rs`; transactional, so a refused event leaves the tracker unchanged):

- **ADMIT:** `DeployRequest::validate`; `request_sha256` matches; the request is bound to this boot (`the request is bound to another boot`); its access mode is OWNER_KEY's; its signature verifies with OWNER_KEY's key (`verify_strict`). The owner key may be one of the callers.
- **IMAGE:** the controller takes the image ID from the image it loaded; the tracker checks its form.
- **READBACK:** the sandbox is ADMIT's; its workload runs IMAGE's image ID; it reads back exactly the admitted routes, and a workspace root exactly when `include_workdir` is in effect for its policy (decided by the policy rule the reader installs, `vopenshell_policy_check::include_workdir_effective`); the body is within `readback_bound`; `live` is normalized, every unit and container runs, and its containers are exactly the sandbox's workload and supervisor.
- **CLOSED:** `destroyed` is exactly `["provision-cli-home","provision-client-key","provision-client-key-file"]` (`CLOSED_DESTROYED`); both probe flags are true; `sandbox` equals the state derived from READBACK; `settings_global_sha256` equals `SHA-256(canonical(READBACK.settings_global))`.

After CLOSED the sandbox serves and the callers are effective. After a FAULT nothing serves, and no deployment is accepted.

**Event digest:** `SHA-256("vopenshell.ev.v1\0" ‖ u64be(seq) ‖ lp(kind) ‖ lp(canonical JSON body))`, extended into PCR 8. Canonical JSON has sorted keys and no whitespace. attestd refuses to start unless PCR 8 is zero, and records the starting value in GENESIS.

### Evidence binding

**Boot measurements.** The release manifest pins PCRs 0, 2, 4, 7, 11, 12 and 13; the dm-verity root hash, the release ID, is in the UKI's command line, which systemd-stub measures into PCR 11. attestd waits until `systemd-pcrphase` has measured the `ready` phase before it reads PCR 8 or serves evidence, so every quote sees the final PCR 11, and golden values are recorded at the same point.

**`live`.** For every evidence request, and for READBACK, attestd reads the containers itself (on the appliance every container on the host: ID, name, image, running state, start time, restart count) and the systemd InvocationIDs of dockerd, the gateway and the endpoint; it records an InvocationID only while the unit is active. It classifies each container default-deny: a workload by OpenShell's `openshell.ai/sandbox-name` label naming the admitted sandbox and the role `sandbox`; a supervisor by the role `supervisor` and the pinned supervisor image; anything else is `unknown` and shows the image ID `unknown`. A workload shows its image ID only if it is IMAGE's. `live` is not in the ledger; `SHA-256(canonical(live))` is bound into `rd`. The verifier fails an unknown container, and READBACK refuses one.

**One request, two signed objects.** For a nonce of 16 to 64 bytes (the client sends 32), attestd computes, under the ledger lock:

```text
rd = SHA-512("vopenshell.rd.v1\0" ‖ lp(nonce) ‖ boot_id ‖ SHA-256(AK public) ‖ SHA-256(endpoint SPKI)
             ‖ SHA-256(live) ‖ u64be(ledger length) ‖ ledger head)
qd = SHA-256("vopenshell.qd.v1\0" ‖ rd ‖ SHA-256(hardware report))
```

1. gcp-snp: it requests the SNP report with `REPORT_DATA = rd` at VMPL 0 (GCE runs the guest at VMPL 0 without an SVSM; attestd never requests the extended report). gcp-tdx: it requests a TD quote with `REPORTDATA = rd` through configfs-tsm (`/sys/kernel/config/tsm/report`, provider `tdx_guest`), and removes the `outblob`'s zero padding.
2. It requests a vTPM quote over the quoted PCRs with qualifying data `qd`, where the hardware report is the SNP report or the exact TD quote (signature data and PCK chain included).

The bundle (`EvidenceBundle`) holds the version, platform, `boot_id`, `live`, the ledger events, `rd`, a `tpm` section (quote and signature, AK public area, AK certificate from NV `0x01c10000` and intermediates, PCR values, and the GCE event log if it is at most 256 KiB), and either an `snp` section (gcp-snp), a `tdx` section (gcp-tdx: the quote, at most 16 KiB, and optionally the CC event log of [E.3](#e3-evidence-the-cc-event-log)) or a `mock` section, never two. The AK is the certified RSA key created from Google's template at NV `0x01c10001` in the endorsement hierarchy; its public area must match the certificate. A worst-case bundle fits attestd's 4 MiB line and the client's 8 MiB evidence limit.

**What links the hardware report to the vTPM quote** is measured guest code: attestd puts the AK and the report into `rd` and `qd`. The hardware does not bind Google's vTPM to the SNP report or the TD quote. This link therefore rests on R-PRB, like the PCRs. `tests/gcp/cross-vm.sh` checks that genuine parts of two real VMs do not combine into a passing result.

**The channel.** The client records the TLS key of the connection it has and requires its hash to equal ENDPOINT_KEY. A relay that terminates TLS fails this check; a relay that only forwards bytes passes, because the session still ends inside the CVM.

## 3. Deploy request v5

```text
DeployRequest {
  version: 5, boot_id, access,
  callers:   [Base64Bytes],                  // restricted: 1 to 32, everyone who may call; public: none
  image:     ImageSource,
  providers: [ProviderRef { name, type }],   // at most 1, attached to the sandbox
  sandbox:   SandboxSpec,
}
ImageSource = {"upload": {tar_sha256, tar_size}}
SandboxSpec { name, policy_yaml, command: [String], env: {String: String},
              services: [ServiceSpec], interactive: bool }
ServiceSpec { name, port: u16, websocket: bool, max_request_bytes: u64, max_sessions: u32 }
DeploySecrets { provider_credentials: {provider: {NAME: value}} }
```

The owner signs `"vopenshell.deploy.v5\0" ‖ SHA-256(canonical(request))` with Ed25519 (`deploy_signing_message`). The request names its boot, and a boot admits one ADMIT, so a signed request is valid for exactly one boot and at most once.

**`DeployRequest::validate`** runs in the client, the endpoint, the controller, attestd (when it parses ADMIT) and the verifier. It checks:

- `version` is 5 (`unsupported version N (expected 5)`).
- `callers`: none in public mode (`access mode public takes no callers`); in restricted mode at least one (`restricted mode needs at least one caller (list the owner key for an owner-only deployment)`) and at most 32 (`MAX_CALLERS`); each a valid, canonical Ed25519 key, not of small order; no duplicates. The owner key may be one of them.
- `image`: `tar_size` is 1 to 1 GiB (`MAX_IMAGE_BYTES`).
- `providers`: at most 1 (`MAX_PROVIDERS`), so no two providers can share an environment key, a token grant or a policy rule key; its name a DNS label of 1 to 63 `[a-z0-9-]` that starts and ends with a letter or digit; its type 1 to 64 bytes of `[A-Za-z0-9._-]`.
- `sandbox.name`: 1 to 19 bytes of `[a-z0-9-]` with no leading, trailing or doubled `-` (`MAX_SANDBOX_NAME_LEN`, upstream's routable-name limit). Callers reach it at `/agent/<name>[--<route>]/`.
- `policy_yaml`: not blank, at most 256 KiB (`MAX_POLICY_YAML_BYTES`), no control characters other than `\n` and `\t`.
- `command`: at least one argument, the first not empty, at most 64 (`MAX_COMMAND_ARGS`), each at most 8 KiB, no NUL.
- `env`: at most 64 entries (`MAX_ENV_ENTRIES`), names `[A-Za-z_][A-Za-z0-9_]*`, key and value together at most 8 KiB, no NUL.
- `services` (the routes): 1 to 8 (`MAX_SERVICES_PER_SANDBOX`); rules in [D.1](#d1-routes-in-the-deploy-request).
- The canonical request is at most 768 KiB (`MAX_REQUEST_CANONICAL_BYTES`).

**`DeploySecrets::validate_for`**: canonical form at most 256 KiB (`MAX_SECRETS_CANONICAL_BYTES`); credentials only for providers of the request (`credentials for X, which is not a provider of the request`); portable credential names; values not empty and without NUL. The guest also limits a provider to 32 credentials, each value to 8192 bytes, and refuses reserved credential names: `HOME`, `PATH`, `USER`, `LOGNAME`, `SHELL`, `TMPDIR`, `TERM`, `LANG`, `LANGUAGE`, `NO_COLOR`, `PWD`, `OLDPWD`, `IFS`, `ENV`, `BASH_ENV`, `TZ`, the proxy variables, and names starting with `OPENSHELL_`, `XDG_`, `LD_`, `LC_`, `DOCKER_`, `RUST_`, `SSL_`, `CARGO_`, `GRPC_`, `MALLOC_` or `GLIBC_` (`crates/guest/src/deploy_check.rs`).

**Wire** (`crates/protocol/src/endpoint_api.rs`). `POST /v1/deploy` with:

- `x-vos-deploy`: base64 of `canonical(SignedDeployRequest {request, signature_b64})`;
- `x-vos-secrets`: base64 of `canonical(DeploySecrets)`, always present;
- a body of exactly `tar_size` bytes. Otherwise: `Content-Length must equal the image's tar_size`.

Request headers are buffered up to 2 MiB. Secrets are held in zeroizing memory, and every secret (the provider values) is added to the redactor before anything can log it.

## 4. Image sources

**Limits** (release constants):

| Limit | Value | Applies to |
|---|---|---|
| `MAX_IMAGE_BYTES` | 1 GiB (1,073,741,824 bytes) | `tar_size` |
| `HEALTHCHECK` | FAULT after the load | the image |
| A root workload user | FAULT when OpenShell's Docker driver refuses it | the image |

**Upload.** The client hashes the `docker save` tar (SHA-256 and size) and signs `{"upload": {tar_sha256, tar_size}}`. The endpoint streams exactly `tar_size` bytes to the controller, which writes them into a tmpfs file unlinked right after it is created (so no process can swap the bytes by path), hashing as it writes, and refuses `the uploaded tar does not match the request's tar_sha256` otherwise. The controller allows 120 s of silence between reads (`UPLOAD_IDLE_TIMEOUT`).

**The image before ADMIT** (the controller; `crates/guest/src/controller/deploy.rs`): receive it into an unlinked tmpfs file and hash it. It is exactly `tar_size` bytes with `tar_sha256`. The controller does not otherwise read the image.

Then ADMIT. After ADMIT, `docker load` reads the open file; the protected tags (the OpenShell runtime images) must resolve to the same IDs after the load; the tar must hold exactly one image, with no health check (Docker's own `docker image inspect`, before any container exists), else the deployment FAULTs at step `image-load` before IMAGE. IMAGE records the image ID (Docker's `Id`, which under the containerd image store is the manifest or index digest, not the config digest) and the repo digests Docker reports that fit IMAGE's bounds (each 1 to 160 printable characters, at most 4, sorted; the rest are left out, since the controller does not read the tar before ADMIT and a tar with many tags must not FAULT at `image-record`).

**What is checked on what Docker and OpenShell did**, not on the image: while the sandbox becomes Ready and at READBACK, the workload container must run the recorded image and have no health check (Docker would run it in the workload's container, outside the sandbox's confinement), and the supervisor container must run the pinned supervisor image. OpenShell's Docker driver refuses a UID or GID 0 and resolves the workload identity. Docker and the driver refuse an image they cannot unpack or a workspace or volume over a control path; each of these is a FAULT.

**The parser assumption.** `docker load` runs as root on bytes the owner chose, and nothing filters them first. v0 assumes that Docker, containerd, runc and the kernel have no exploitable bug in how they handle a malicious image. If that fails, the owner has root in the CVM before CLOSED: every guarantee is lost, and the owner can record a READBACK and a CLOSED that look normal, so a verifier may still show PASS.

**Image identity.** An uploaded image's identity is the ID Docker reports after the load, which the owner pins with `--expect-image`, and which the request digest (`--expect-deploy`) covers through `tar_sha256`.

## 5. Security policy: two layers

A deployment's security policy has two nested layers. The outer layer is vOpenShell's: what the owner signs into ADMIT, and what the release fixes. The inner layer is the OpenShell sandbox policy (`policy_yaml`), which the owner signs verbatim inside ADMIT and OpenShell enforces.

**Outer: vOpenShell policy.**

| Setting | Source | Rule | Enforced by |
|---|---|---|---|
| Access mode | instance metadata, recorded in OWNER_KEY; the request must match | `restricted` or `public`, fixed for the boot | attestd records it; the tracker refuses an ADMIT with another mode; the endpoint applies it to each call |
| Callers | ADMIT | restricted: 1 to 32, everyone who may call (the owner key only if listed); public: none. Effective once CLOSED is recorded, unchanged until reboot | `validate`, the tracker, the endpoint |
| Agent count | release | exactly one sandbox, one image and one deployment per boot | `Phase::next` in attestd, the verifier and the client |
| Image source | ADMIT | upload (SHA-256 and size) | client, endpoint, controller, verifier |
| Image size | release | section 4 | client, controller |
| Routes | ADMIT | 1 to 8; `max_request_bytes` 1 B to 1 GiB (default 4 MiB); `max_sessions` 0 to 12 (default 4 on WebSocket routes) | `validate`; the endpoint routes nothing else |
| Providers | ADMIT, credentials in the secrets | at most 1 (`MAX_PROVIDERS`), attached to the sandbox; each type needs a profile imported at boot; credentials go only to OpenShell's store; reserved names refused | `validate`; endpoint and controller (`deploy_check`); controller against the profiles |
| Command and environment | ADMIT | at most 64 arguments of 8 KiB, 256 KiB in all; at most 64 variables of 8 KiB, keys at most 256 bytes, 256 KiB in all, no `OPENSHELL_` keys, no newline or carriage return in values | `validate`; endpoint and controller (`deploy_check`, upstream's `sandbox create` limits) |
| Interactive | ADMIT | the owner's declaration that callers get a terminal; declared, not enforced, because the image decides what it serves | shown by the verifier (`routes.exposed`); `vopenshell term` requires it |
| Gateway settings | release: `gateway.toml`, its hash in GATEWAY_READY and in the manifest (`artifacts.gateway-toml`) | below | the measured controller writes it; the verifier checks `gateway.ready` |
| Policy proposals | release | `agent_policy_proposals_enabled = false`, `proposal_approval_mode = manual`, set before any sandbox exists and read back in READBACK | controller; READBACK and the close step's re-read |
| Network | release (nftables) | inbound TCP 443 only; outbound allowed | kernel |
| Endpoint runtime | release | connection, body, activity, session and time limits ([D.7](#d7-streaming-responses) to [D.9](#d9-activity-slots-and-caps)) | endpoint |

`gateway.toml` (`crates/guest/src/controller/gateway.rs`): `[openshell.gateway]` named `vopenshell`, bound to `127.0.0.1:17670` with health on `127.0.0.1:17671` (loopback only, enforced), `compute_driver = "docker"`, `policy_validation_failure_mode = "fail_closed"`, `enable_loopback_service_http = true`, TLS with the per-boot client CA, `mtls_auth.enabled = true`, `auth.allow_unauthenticated_users = false`, and the gateway's JWT keys; `[openshell.drivers.docker]` with `image_pull_policy = "never"`, `supervisor_image = "openshell/supervisor:vos1"` and `sandbox_runtime_image = "openshell/sandbox:vos1"` (immutable tags, never `:dev` or `:latest`), and the sandbox label `vopenshell`. `vopenshell-guest gateway-toml` prints it for the release manifest.

nftables (`table inet vopenshell`): input policy drop; accept established and related, drop invalid; accept loopback, TCP 443, DHCP replies (UDP 67 to 68) and the ICMP errors destination-unreachable, time-exceeded and parameter-problem; forward policy drop; output policy accept. Outbound stays open because the supervisor carries the agent's egress under the sandbox policy, and systemd-resolved queries the DNS server DHCP names (169.254.169.254 on GCE). The image build fails if `/etc/resolv.conf` stops linking to the stub or `hosts: files dns` disappears. Docker runs with iptables, ip6tables and IP forwarding off; the workload has network `none` and the supervisor the host network. `scripts/test-nftables.sh` checks the ruleset.

**Inner: OpenShell sandbox policy** (`policy_yaml`): upstream's schema at the pinned commit, at most 256 KiB, signed verbatim in ADMIT and passed byte for byte to `openshell sandbox create --policy`. OpenShell's supervisor enforces it (network proxy and L7 rules), and the kernel enforces its filesystem and process rules (Landlock, seccomp). `crates/policy-check` checks it in the client before signing, in the endpoint before reading the body, in the controller before ADMIT, and in the verifier. It refuses:

- any non-empty `network_middlewares` section, upstream's built-in `openshell/regex` included (an empty section is accepted, because upstream renders it as no section);
- MCP endpoints, `tool` and `params` matchers and the reserved `_provider_` prefix, which are outside the modeled conversion;
- `credential_binding` and `credential_signing` in an authored policy;
- what upstream's `sandbox create` and the supervisor's policy load refuse, ported from the pinned commit (`crates/policy-check/src/upstream`): unknown `tls`, `enforcement` or `access` values; a protobuf encoding over 256 KiB; `validate_sandbox_policy` (process identity, filesystem paths, endpoint hosts and ports, wildcards, L7 rules; at most 256 filesystem paths of 4096 bytes each); endpoint ambiguity; the supervisor's L7 validation;
- destinations inside the CVM: an endpoint without a host; a host other than an IP literal or plain DNS labels with an optional first label `*` or `**` (upstream reads other forms as glob syntax); the gateway aliases `host.openshell.internal`, `host.docker.internal`, `host.containers.internal`, `localhost`, `*.localhost` and patterns that match them; loopback, unspecified and link-local IP literals; `allowed_ips` that overlap `127.0.0.0/8`, `169.254.0.0/16`, `0.0.0.0/8`, `::1`, `::` or `fe80::/10`;
- `tls: skip` together with request checks (a `protocol` other than `tcp`, `access`, `rules`, `deny_rules` or `enforcement`), because OpenShell relays such a tunnel as raw bytes and checks nothing in it;
- `tls: skip` on an endpoint whose host is a host name, because the receiver-binding patch makes the supervisor refuse every uninspected relay to a host name, so the endpoint could never be reached;
- more work than vOpenShell's bounds allow: over 1024 endpoints (provider rules included), a host pattern over 512 bytes, 128 labels or 8 `**` labels, an endpoint path over 1024 bytes, or pattern overlaps that take over 16 Mi search steps;
- a rendered policy over twice the YAML's size;
- the Landlock path rules P1 to P6 and X2 ([D.11](#d11-landlock-path-rules)).

The controller also checks the policy composed with the network rules of the attached providers, from the profiles imported at boot, as upstream's gateway does at `sandbox create` (`composed_acceptance`): an endpoint a provider's credentialed endpoint covers must be inspected at L7 or set `allow_uninspected_credentials`; no endpoint may be ambiguous with a provider's; signing endpoints need a provider with AWS credentials; `validate_sandbox_policy` and the L7 validation apply to the provider rules too; and the provider endpoints must keep away from the CVM like the policy's own. A provider host may use glob syntax only when its last label is a plain, non-numeric label other than `internal` and `localhost`.

**From the signed policy to the effective policy.** READBACK records OpenShell's admission tuple and the effective policy as `openshell sandbox get` prints it. The verifier's `policy.effective` parses ADMIT's YAML with upstream's authored-schema parser (vendored unmodified in `third_party/openshell-policy-schema`), applies the conversion upstream performs at the pinned commit (an empty rule name becomes the key; a one-element `ports` is rendered as `port`; a query matcher without alternatives becomes the empty glob; an empty `process` section and a `json_rpc` section without a limit disappear), and requires the effective policy to equal the result, except for two additions upstream makes, which it lists:

- **Baseline paths.** When the sandbox is networked (its authored `network_policies` are not empty, or an attached provider adds a rule), the supervisor appends the baseline paths that exist in its container and are not listed yet: read-only `/usr`, `/lib`, `/etc`, `/app`, `/var/log`, `/proc`, `/dev/urandom`; read-write `/tmp`, `/dev/null`.
- **Provider rules.** Each attached provider whose type has a profile adds the profile's network rule under `_provider_<sanitized name>`; a profile without endpoints adds an empty rule, which still makes the sandbox networked. The rule's content comes from the release's provider profiles; the claim shows each rule in full but does not check it against the profile.

Any other difference fails. `scripts/gen-policy-vectors.sh` runs upstream's own code at the pinned commit on the example policies, synthetic cases and upstream's example policies, and the tests of `crates/policy-check` compare the model with it (`tests/fixtures/policy-vectors.json`).

READBACK proves what OpenShell reports after the sandbox is Ready, not enforcement inside the agent process: the policy hash is reported by OpenShell, not recomputed, and READBACK is taken after the agent starts. A host name whose DNS answer is a CVM-internal address cannot be detected statically; upstream's supervisor refuses loopback, unspecified and link-local resolved addresses for every policy host.

deploy.toml format 5 shows both layers:

```toml
format = 5

[agent]                       # the boot's one sandbox
name = "pi"
command = ["/usr/local/bin/node", "/app/server.mjs", "--host", "127.0.0.1", "--port", "8080"]
env = { PI_AGENT_PROVIDER = "openrouter", PI_AGENT_MODEL = "..." }

[agent.image]
tar = "../../out/images/pi-agent-vos1.tar"

[policy]                      # outer layer: vOpenShell policy
access = "restricted"
callers = ["owner"]           # everyone who may call; "owner" is the signing key
interactive = false

[[policy.routes]]
name = ""
port = 8080

[[policy.providers]]
name = "openrouter"
type = "openrouter"
credentials = { OPENROUTER_API_KEY = "env:OPENROUTER_API_KEY" }

[policy.openshell]            # inner layer: OpenShell sandbox policy
file = "policy.yaml"
```

Every field and default is in [docs/deploy-file.md](deploy-file.md) (`crates/cli/src/config.rs` is normative). `secrets.toml` (mode 0600) holds `[providers.<name>]` credentials; values may be `env:VAR`.

## 6. Endpoint and controller

### The endpoint

`vopenshell-guest endpoint` is the only network-facing process. On the appliance it runs as the user `vopenshell-endpoint` with only `CAP_NET_BIND_SERVICE`; the PKI, the controller's token, the upload directory, the Docker socket and the gateway's state are root-only and masked with `InaccessiblePaths=`. It generates a per-boot ECDSA P-256 TLS key in memory, waits for OWNER_KEY and records ENDPOINT_KEY. It holds the TLS key because it terminates TLS; it cannot forge `live`, because attestd reads it.

It serves `POST /v1/evidence`, `POST /v1/deploy`, `GET /v1/status` and `/agent/<sandbox>[--<route>]/<path>`. `/v1/status` answers `platform`, `boot_id`, `phase`, `ledger_len`, `access`, `deploy_open` (the ledger is at GATEWAY_READY and no deploy session runs) and `serving_sandbox` (the sandbox's name once CLOSED, else null, and null after a FAULT). The endpoint removes a TD's CC event log from evidence unless the request sets `include_ccel` ([E.3](#e3-evidence-the-cc-event-log)).

**Deploy.** Before it reads the body (so a client that sent `Expect: 100-continue` uploads nothing), the endpoint decodes `x-vos-deploy` and `x-vos-secrets` and runs the shared pre-ADMIT check against the ledger (`admit_check`, the credentials, upstream's limits on the environment and command, and the policy rules). A request that fails does not claim the deploy gate, so an unauthenticated client can neither hold nor close it. The first request that passes claims the gate (`Open → Busy`) and is handed to the controller (`ControllerRequest::Deploy`, with the ENDPOINT_KEY hash the controller compares with the ledger). When the controller asks for the image (`SendImage`, within 300 s), the endpoint streams the upload. The controller's `Done` carries the answer, `DeployResponse {ok, phase, ledger_len, error}`:

| Answer | When |
|---|---|
| 200 | the deployment is CLOSED |
| 409 | the controller refused before ADMIT: nothing recorded, deploy reopens (`Busy → Open`) |
| 500 | a FAULT after ADMIT |
| 409 `deploy is closed for this boot` | the gate is closed: after CLOSED, after a FAULT, or after an unknown outcome |
| 409 `another deploy session is running` | the gate is busy |
| 409 `deploy is not open (phase X)` | the ledger is not at GATEWAY_READY |
| 400 `missing or malformed x-vos-deploy` | the signed request header cannot be decoded |
| 400 `missing or malformed x-vos-secrets` | the secrets header cannot be decoded |
| 403 `<reason>` | the endpoint's pre-ADMIT check failed (signature, boot, access mode, request rules, credentials, sandbox spec, policy): nothing recorded, the gate not claimed |
| 400 `Content-Length must equal the image's tar_size` | the body length does not match the request |
| 503 `controller unavailable`, `attestd unavailable`; 502 `the controller session ended` | a service of the CVM did not answer |

The gate is not a security boundary: attestd accepts ADMIT only at GATEWAY_READY. Every answer other than success closes the connection.

**Serving.** `/agent/...` routes only the serving sandbox, which exists only in phase `closed` ([D.2](#d2-serving-starts-at-closed)). Calls and sessions follow [appendix A](#a-access-modes-and-call-signature-normative) and [appendix D](#d-calls-streaming-sessions-and-landlock-path-rules-normative).

### The controller

`vopenshell-guest controller` runs as root, not dumpable (`PR_SET_DUMPABLE` 0, unit `LimitCORE=0`), with its memory locked best-effort. Its socket, `/run/vopenshell/controller.sock`, accepts only the endpoint's uid. It runs until CLOSED or a FAULT.

**Boot, to GATEWAY_READY.**

1. Generate the per-boot PKI in tmpfs: a CA; a server certificate with EKU serverAuth only and the SANs `127.0.0.1` and `localhost`; one provisioning client certificate with EKU clientAuth only, valid 24 hours from issue (`PROVISION_CERT_LIFETIME`). The CA key exists only while signing and is never stored. Upstream's certificate generator is not used, because its server certificate has no EKU and could act as a client certificate.
2. Write `gateway.toml` and start the gateway; wait up to 180 s (`--gateway-ready-timeout-secs`).
3. Install the provisioning identity in the private CLI home and wait for the API; turn agent policy proposals off with manual approval.
4. Import the provider profiles shipped in the image (`/usr/share/vopenshell/provider-profiles`, at most 256 files of 1 MiB each).
5. Bind the socket, wait for ENDPOINT_KEY, and record GATEWAY_READY. Then shred the on-disk copies of the provisioning identity; the identity stays in the controller's memory.

A failure FAULTs with `boot failed at step <step>`, where the step is `ledger`, `pki`, `gateway-config`, `gateway-start`, `openshell-cli`, `settings`, `provider-profiles`, `socket`, `endpoint-key` or `gateway-ready`.

**The deployment** (`crates/guest/src/controller/deploy.rs`), in the first session whose request passes the checks before ADMIT:

1. **Request** (before ADMIT). Read the ledger through attestd and authorize the request with the shared check; check the provider against the imported profiles and its credentials against those the profile declares and requires; check the policy composed with the provider's rules (section 5).
2. **Receive** (before ADMIT). Ask for the image (`SendImage`), and receive it (section 4).
3. **ADMIT.** Record the request and its signature before using either.
4. **Image load.** Recreate the private CLI home from the in-memory identity; `docker load` the tar from its open file; check the protected tags and that the image has no health check. Record **IMAGE**.
5. **Providers.** Create the providers; their credentials go only to OpenShell's credential store.
6. **Sandbox.** Create the sandbox from its immutable image ID (`--from sha256:<hex>`) with every provider attached, `--expose <port>` for the default route and `openshell service expose <sandbox> <port> <name>` for each named route; wait up to 900 s (`--sandbox-ready-timeout-secs`) until it is Ready with an accepted admission. A workload container that runs any other image fails the deployment at once.
7. **READBACK.** Wait until the sandbox's state (with its routes and, when its policy includes the working directory, the workspace root its supervisor runs with) and `live` are stable (at most 120 observations, 500 ms apart) and the READBACK passes the ledger tracker locally; record **READBACK**.
8. **The closing step**, then **CLOSED**; remove the socket and exit 0.

**FAULT.** A failure FAULTs with `deploy failed at step <step>`, where the step is `request` or `receive` (both before ADMIT: a failure there records nothing and deploy reopens), `admit`, `image-load`, `image-record`, `providers`, `sandbox-create`, `sandbox-ready`, `readback` or `close`. A failure around the session itself FAULTs with `controller session failed`. The ledger is public, so a FAULT reason names only the step; the owner gets the detailed, redacted error in the deploy response. On the appliance a FAULT powers the VM off: critical units (attestd, the endpoint, the controller, the gateway, dockerd, containerd, the image loader, the storage check, nftables and the Docker storage mount) have `OnFailure=vopenshell-fault@%n.service`, which appends FAULT naming the failed unit and powers the VM off. A FAULT can be appended only while attestd serves its socket: if attestd itself failed, or the failure came before it started, nothing is appended, and the VM still powers off. There is no rollback.

What the checks before ADMIT cannot decide, and can therefore still FAULT after it:

- what only the running services decide, such as whether the agent becomes Ready (a program that exits at once puts the sandbox in phase Error);
- the state of the machine while the deployment runs: storage or memory used up, the provisioning certificate's `notAfter` passing (each CLI call opens a new connection, which the gateway then refuses), a change in OpenShell's state between READBACK and the close step's re-read, and errors of Docker, OpenShell or attestd;
- everything about the image: whether it fits Docker's storage, whether Docker can unpack it, whether its workload identity resolves, whether OpenShell accepts its workspace and volumes, and a health check it declares.

attestd, the endpoint, the controller and the gateway run with `OOMScoreAdjust=-900` (containerd keeps -999, Docker -500): when memory runs out, the kernel ends a workload process before one of these units, whose loss would be a FAULT.

### The closing step

OpenShell has no single-deployment mode. vOpenShell holds the only administrative credential around it and destroys it once the deployment is read back (`crates/guest/src/controller/close.rs`):

1. Re-read the sandbox state and the global settings; both must equal READBACK's (`the global settings changed since READBACK`).
2. Positive controls, so the probes below can only pass for the right reason: the provisioning identity can call an admin RPC through the CLI, and the gateway's TLS layer accepts it.
3. Destroy every copy of the provisioning identity: the on-disk key and certificate files (shredded after GATEWAY_READY, checked again), the contents of the private CLI home, and the identity in the controller's memory. The CA key was never stored.
4. Negative probes: the server certificate used as a client certificate is refused (the CLI with a crafted mTLS directory fails, and a direct rustls probe receives a certificate alert); an admin RPC (`sandbox list`) without a client certificate is refused by the gateway with the gRPC status `Unauthenticated`, after a TLS handshake against the CA-verified server certificate completed. A local CLI failure never counts as a refusal.

CLOSED records exactly this. Any failed step is a FAULT, never a CLOSED body. Supervisors keep working afterwards: they authenticate to the gateway with bearer JWTs over server-authenticated TLS. Agent policy proposals stay off. Nothing can be deployed until reboot: the ledger accepts only FAULT, and the endpoint's gate is closed.

What CLOSED guarantees (assumption `CLOSED`, shown with `deploy.closed`): *after CLOSED no admin credential exists, provided no root compromise of the CVM occurred before CLOSED; a credential copied before CLOSED can open new admin connections until the provisioning certificate's notAfter (by the guest clock, which the host influences); pinned OpenShell checks the client certificate's validity only when a TLS connection is established and keeps the authenticated identity for that connection, so an admin connection opened before notAfter can keep working after it (notAfter is no cutoff for admin access).* A request is refused before ADMIT once `notAfter` has passed. Each of the controller's own CLI calls ends its connection when it returns, so none of them outlives CLOSED.

The closing step rests on the TCB (assumption `CLOSE_TCB`): *the closing step is enforced by measured code (kernel, Docker, OpenShell gateway, vopenshell services) without exploitable bugs; OpenShell has no single-deployment mode.*

## 7. Verifier

`crates/verifier` is pure: no network, files or clock (the caller passes the time). `appraise()` runs in this order and fails closed:

1. The bundle's shape; the manifest's platform equals the evidence's; mock evidence is refused unless the caller allows it.
2. Ledger replay from zero: sequence numbers, event digests, phase order, typed bodies, size caps and every rule of `LedgerTracker`.
3. `rd` recomputed from the caller's own nonce and the replayed ledger, never taken from the bundle.
4. The platform: the SNP report or the TD quote with its collateral ([E](#e-gcp-tdx-rtmr-appraisal-normative) for RTMRs), then the AK certificate chain to Google's root, the quote signature, `qd` and the PCR digest, and the golden PCRs and release ID against the manifest.
5. Only if the ledger is anchored (it replays to the quoted, verified PCR 8; on gcp-tdx with RTMR references also, or in the `td` anchor only, to the head the verified REPORTDATA binds, [E.8](#e8-shapes-and-the-ledger-anchor)): the owner key, access mode and callers, the stage, ADMIT's signature and digest, IMAGE, READBACK and CLOSED, and `live`. An internally consistent but unanchored ledger proves nothing, so these become NOT CHECKED rather than PASS.

**The claim tree** (version 4; ids unqualified, because every check occurs once):

| Claim | Title | Checks |
|---|---|---|
| P1 | Genuine TEE: signed hardware evidence, debug off, TCB at the floor | `platform.snp` or `platform.tdx` (or `platform.mock`) |
| P2 | Same boot: the report, the quote and the ledger describe this VM and boot | `platform.snp.report_data` or `platform.tdx.report_data`, `platform.tpm.quote`, `ledger.replay` |
| P3 | Machine identity: Google-endorsed vTPM of a named GCE instance | `platform.tpm.ak_cert` (and `platform.tdx.mrowner` with RTMR references) |
| P4 | Firmware: launch firmware matches the reference values | `boot.firmware`, `boot.snp_measurement` or `boot.tdx_mrtd` (and `boot.tdx_rtmr0`, `boot.tdx_ccel`) |
| S1 | System image: this boot ran the release's measured image | `boot.golden_pcrs`, `boot.release_id` (and `boot.tdx_rtmr1` to `boot.tdx_rtmr3`) |
| D1 | Deployment: owner-endorsed, recorded in the ledger before use | `ledger.owner_key`, `access.mode`, `access.callers`, `deploy.admit` |
| W1 | Workload: image, container configuration and accepted policy of the sandbox | `deploy.image`, `policy.readback`, `policy.effective`, `policy.landlock`, `workload.confined`, `workload.resources`, `workload.live`, `routes.exposed` |
| W2 | Closed: the provisioning identity destroyed, nothing changed since read-back | `ledger.stage`, `gateway.ready`, `deploy.closed`, `live.matches_readback` |
| F1 | Fresh: bound to your nonce and to this TLS connection | `freshness.nonce`, `channel.endpoint_key` |

Structural checks: `evidence.shape` and `tree.unique_ids` (an id that occurs twice FAILs, so a second claim can never hide behind a first one's PASS). The client adds `client.access` (INFO when no `--access` was given), `client.channel_recheck`, `client.verifier` and, after a deploy, `client.deploy_boot`. On mock: `platform.mock.report_data`, `platform.mock.quote`, `platform.mock.identity`. `deploy.admit`'s detail lists the outer policy actually admitted: the sandbox, the image source, the routes, the providers and the number of callers. `deploy.image` requires the workload to run IMAGE's ID. `deploy.closed` re-checks the destroyed list, both probes, the sandbox re-read and the global settings hash. `routes.exposed` re-checks CLOSED's `services_sha256` ([D.12](#d12-verifier-and-client)).

**Stages.**

- `pre-deploy`: GATEWAY_READY is the last event, and evidence-time `live` lists no container and every critical unit runs (`live.predeploy` in W2, with `ledger.stage` and `gateway.ready`). W1 is INFO without checks. D1 has `deploy.admit` only when the caller expects something of the deployment, and it then FAILs.
- `deployed` (the default): CLOSED is the last event. While the deployment is in progress (ADMIT to READBACK without CLOSED) the eight W1 claims are NOT CHECKED and the verdict is NOT_READY. A ledger that stops at GATEWAY_READY fails `deploy.admit`, `deploy.closed`, `ledger.stage` and `live.matches_readback`.
- A FAULT anywhere is FAIL.

**Expectations** (the caller's local policy, R-LOC): `--access`; `--expect-policy FILE` (byte-equal to ADMIT's `policy_yaml`, and the input of `policy.effective`); `--expect-policy-hash HASH` (READBACK's `policy_hash`); `--expect-deploy SHA256` (the request digest); `--expect-image sha256:<hex>` (IMAGE's image ID); `--expect-callers` (the exact set of effective callers, everyone who may call: the owner key only if the deployment lists it); `--caller-key` (the caller's own key must be allowed). The TCB floors and the gcp-tdx anchor options are local policy too. `vopenshell verify` and `inspect-evidence` refuse deployment expectations at `--stage pre-deploy` with exit 3.

**Verdict.** FAIL if any check fails; NOT_READY if something could not be checked (missing collateral, a deployment in progress); PASS only if every check passes.

**What a PASS does not prove** (`appraise::not_proven`, listed with every result). Per platform: Google's host honesty (the vTPM), the guest-made binding of the hardware report and the vTPM quote, the firmware against Google's signed endorsement, certificate revocation, and how the golden PCR values were obtained (on gcp-tdx, the items of [E.9](#e9-not-proven)). On every platform: the agent's behavior and what it does with data, including data sent through allowed egress; that the policy is in force inside the agent process; the content of provider-added network rules; who answers for a destination written as an IP address (one named by host name is reached only through TLS that validates the server, receiver binding); credential use (credentials are not read back, and OpenShell's credential injection over plaintext HTTP to a destination written as an IP address is not fixed); the closing step against TCB bugs; that the endpoint process holds the TLS key; an AppArmor profile for the workload (Docker's default seccomp profile, `no-new-privileges`, no capabilities and network `none` still apply); physical attacks, side channels and availability; anything after evidence time. The provisioning certificate's `notAfter` and an admitted WebSocket route add items.

**Security properties and gaps.** "Proven" means checked against a hardware or Google signature; "checked" means checked by vOpenShell code (the verifier, or measured code before ADMIT); "enforced" means enforced at run time by OpenShell, Docker or the kernel; "assumed" means not checked.

| Property | How | Kind | Gap or assumption |
|---|---|---|---|
| Runtime privacy | SEV-SNP or TDX memory encryption; TLS ends in the CVM; no SSH, getty or guest agent; journald volatile; no service account | proven (TEE type, debug off); enforced | Google's host trusted for the vTPM; physical attacks |
| Image integrity | UKI and dm-verity root measured into PCR 11 and pinned by the manifest; on gcp-tdx with RTMR references also RTMR1 and RTMR2 | proven through the vTPM (R-PRB) or the TD quote | PCR 11's golden value is TOFU; PCR 7 and the UKI's PCR (4 on gcp-snp, 2 on gcp-tdx) are computed from the build |
| Deployment integrity | the owner signature, bound to the boot and the access mode, recorded in ADMIT before use; one ADMIT per boot | checked | the owner key in metadata is only as trusted as the evidence; the verifying party supplies the expected key |
| Image identity | IMAGE's ID; the workload runs it | checked | the image's behavior |
| Access | the mode fixed at boot and recorded; call signatures v2 bind the request kind, method, target, body length and hash, nonce, time and endpoint key; a replay cache | checked by the endpoint | caller keys are public in the ledger; a caller may call every route and cannot be removed before reboot; a WebSocket session is authorized once, at its upgrade |
| Policy | READBACK of the admission tuple and the effective policy, compared with the signed YAML; policies that would reach the CVM itself, and filesystem rules whose text would grant more than it shows, refused before ADMIT | checked (reported by OpenShell); enforced by OpenShell and the kernel | the hash is reported, not recomputed; enforcement in the agent process is not proven; provider rules are listed, not checked; the image is not checked, so the filesystem rules do not bind a malicious image (D.11.3); a named destination is reached only through TLS that validates the server (receiver binding, the OpenShell patch), but a destination written as an IP address is bound to no receiver, so a deployer who controls routing can redirect it |
| Closing step | the identity destroyed and administration without it probed before CLOSED | checked (`deploy.closed`) | OpenShell has no single-deployment mode; a credential copied before CLOSED; open admin connections; root-level TCB bugs |
| Credentials | sent only after the pre-deploy appraisal passed, only to the key bound in the evidence; stored in OpenShell's credential store | checked by the client | no read-back before use; injection over plaintext HTTP to a destination written as an IP address is not fixed (receiver binding refuses plaintext to a host name), so policies should name their hosts |
| End-user traffic | TLS key generated in the CVM and bound in the evidence | proven through `rd` | the network-facing endpoint holds the TLS key |
| Availability | refusals before ADMIT record nothing; the endpoint bounds what each caller holds ([D.9](#d9-activity-slots-and-caps)) | enforced | a failure after ADMIT FAULTs and powers off the VM; a public caller can hold up the sandbox briefly ([D.8](#d8-time-limits)) |

## 8. Build and run

**Build.**

- Rust binaries (`vopenshell`, `vopenshell-attestd`, `vopenshell-guest`, and OpenShell's gateway and CLI) are built in a `rust:1.95-trixie` container for glibc 2.41 (`scripts/builder/Containerfile`).
- The supervisor and sandbox images are built the upstream way, tagged `openshell/supervisor:vos1` and `openshell/sandbox:vos1`, saved as tars and baked into the appliance; `vopenshell-images` loads them at boot.
- Agent images are not baked in: `scripts/build-demo-agent.sh`, `build-pi-agent.sh`, `build-opencode-agent.sh` and `build-pi-terminal.sh` build the examples' images for upload. Each checks its tar against the 1 GiB limit, and the client refuses any upload over it (`hash_tar`).
- Upstream OpenShell is cloned at the pinned commit unless `OPENSHELL_SOURCE` names a checkout. The image build is pinned and reads no key; the builder container's Debian packages and the host's Docker Engine and BuildKit are not pinned, so the component binaries are not yet reproducible across time or hosts. `build-info.json` records their hashes, from which a third party reproduces the release ID.

**Image.** An mkosi profile (Debian trixie, Linux 6.12): an unsigned UKI that Secure Boot admits by its Authenticode hash in db, with PK and KEK whose private keys nobody has ([Secure Boot databases](../platforms/gcp-snp/appliance/secureboot/README.md)); a dm-verity root; `/var` on tmpfs; `/var/lib/docker` a 4 GiB tmpfs; static Docker 29.8.2 with the containerd image store; vOpenShell's units. `scripts/build-image.sh --platform gcp-snp|gcp-tdx --variant prod|debug` writes the image and `out/<platform>/<variant>/release.json`; for gcp-tdx it also writes the RTMR references ([E.2](#e2-how-the-references-are-produced)).

**GCP** (`platforms/gcp-snp/deploy/`, shared by both platforms). Naming and safety rules:

- everything the scripts create is named `vos-*` and, where GCP supports labels, labelled `owner=vopenshell`;
- the scripts create, select and delete only `vos-*` names, so other resources in a shared project are never deleted, even if they carry the label;
- a read that fails for another reason than "not found" stops a script; it never counts as "the resource does not exist";
- every script is a dry run unless given `--yes`, and there is no default project (`VOS_GCP_PROJECT`).

Resources: the VPC `vos-vpc` and a firewall rule for TCP 443 from one IPv4 range (`create-network.sh --allowed-source-cidr A.B.C.D/NN`). A VM (`create-vm.sh`) is created from the exact image, never a family, with Secure Boot, the vTPM and integrity monitoring on, TERMINATE on host maintenance, no service account and no scopes, project SSH keys blocked, OS Login and the serial console off, an ephemeral external IP, the network tag `vos-gw`, the labels `owner=vopenshell` and `access=<mode>`, and the metadata `vopenshell-owner-key` and `vopenshell-access`. gcp-snp uses `n2d-standard-4` (AMD Milan) and `vos-snp-*` images; gcp-tdx uses `c3-standard-4`, `vos-tdx-*` images and the label `platform=gcp-tdx`. The guest OS features are `UEFI_COMPATIBLE`, `SEV_CAPABLE`, `SEV_SNP_CAPABLE`, `GVNIC` and `VIRTIO_SCSI_MULTIQUEUE` (gcp-snp), or `UEFI_COMPATIBLE`, `TDX_CAPABLE`, `GVNIC` and `VIRTIO_SCSI_MULTIQUEUE` (gcp-tdx). `record-golden.sh` records the golden values on a fresh VM (section 0, R-PUB). `cleanup.sh` deletes only `vos-*` resources.

## 9. Test plan

1. **Unit tests and vectors.** `cargo test --workspace --locked`; the Python oracle for the formats (`tests/fixtures/protocol_vectors_oracle.py`); policy conversion vectors produced by upstream's code (`scripts/gen-policy-vectors.sh`); the verifier's mock vectors (`crates/verifier/tests/fixtures/mock/`), positive and negative; the Secure Boot and boot PCR models (`scripts/lib/test_secureboot.py`).
2. **Local end to end** (`tests/e2e-local/run.sh`): the mock attestd, the guest endpoint and controller as normal user processes, and the pinned upstream gateway on the host's Docker; one fresh boot per mode. Modes `private` (restricted, the owner key the only caller), `allowlist` (restricted, the owner key and two other callers), `unlisted` (restricted, one caller other than the owner, whose calls are refused), `public`, `fault`, `routes` and `sessions` (the mode names predate the two access modes); with a real OpenRouter key, `pi`, `pi-tasks`, `terminal` and `opencode`. Cases: each access mode, positive and negative; refusals before ADMIT that record nothing and leave deploy open; a second ADMIT refused by the client, the endpoint and attestd; verify NOT_READY during the deployment; a FAULT after ADMIT; a change after READBACK that the close step's re-read catches (FAULT at step `close`); routes, streams, WebSocket sessions and the terminal; a FAULT after CLOSED that ends open calls and sessions; relays; tampered evidence; secrets in no evidence or log.
3. **Real hardware** (`tests/gcp/run.sh --platform gcp-snp|gcp-tdx`): fresh VMs from the measured image, one per mode. Default modes `private`, `allowlist`, `public`, `fault` and `sessions` (named as in the local tests); with `--openrouter-key-file`, `pi` and `pi-tasks`; `terminal` and `unlisted` only when named. Negative cases: a wrong owner key or access mode; a deploy after CLOSED; a replayed ADMIT; nonce replay; tampered ledgers; a wrong golden PCR.
4. **Relays and cross-VM counterexamples.** A TLS-terminating relay in front of the endpoint must fail the channel binding, and a byte relay must pass (local and GCP). Genuine parts of two real VMs' evidence, spliced or presented on the other's connection or nonce, must fail (`tests/gcp/cross-vm.sh`, offline).
5. **Appliance pieces in containers** (no TEE): the firewall rules (`scripts/test-nftables.sh`), the build checks (`scripts/test-build-checks.sh`), and the image boot under QEMU (`scripts/boot-test-qemu.sh`; with `--secure-boot` and `--secure-boot-wrong-hash` the firmware must admit the UKI by its hash and refuse another one).
6. **Streamed calls, WebSocket sessions, routes and the Landlock path rules** ([D](#d-calls-streaming-sessions-and-landlock-path-rules-normative)): the endpoint's transport against fake gateways and agents (`crates/guest/src/endpoint/transport_tests.rs`), the client against a mock endpoint (`crates/client/tests/mock_endpoint.rs`), the controller's routes, READBACK and image rules against a fake `openshell` and crafted images, the verifier's vectors, and the examples' own tests (`demo_agent_test.py`, `pi_agent_test.mjs`, `pi_terminal_test.mjs`, `opencode_agent_test.mjs`).
7. **The gcp-tdx RTMR appraisal** ([E](#e-gcp-tdx-rtmr-appraisal-normative)): the CC event log parser on the logs and quotes of C3 probe VMs (`crates/protocol/tests/data/ccel/`) and on crafted refusals; the manifest rules; attestd's reading of the log and the endpoint's removal of it; the RTMR models of `scripts/lib/test_secureboot.py`; the verifier's RTMR vectors; `tests/gcp/test-record-golden.sh` and `tests/gcp/test-limits.sh` with made-up builds and evidence (`tests/gcp/tdx_fake.py`); the hardware checks of `tests/gcp/run.sh --platform gcp-tdx`.
8. **Clean up** after every run (`cleanup.sh`).

## A. Access modes and call signature (normative)

| | `restricted` | `public` |
|---|---|---|
| Who deploys | the owner: the request carries the owner's signature | same |
| Who verifies | the callers (the owner too, or an agent acting for it) | end users, people or agents, before they connect |
| Who may call `/agent/<sandbox>[--<route>]/…` | exactly the effective callers; the owner key only if listed | anyone |
| Call authentication | a caller's signature, the key named in `x-vos-key` (absent: the owner key, which must be listed) | none |
| What the agent is told | `x-vos-caller`: the key that signed | nothing |

One rule decides who may call: in restricted mode the callers the deploy request names, recorded in ADMIT and effective once CLOSED is recorded, are everyone who may call the sandbox, through calls, WebSocket sessions (the terminal included) and every route. The owner key deploys; it has no call right of its own, and an owner who wants to call lists its own key. An owner-only deployment lists exactly the owner key.

- `AccessMode` is `restricted` or `public` on the wire; the earlier names `private` and `allowlist` (deploy request version 4) are refused everywhere, in metadata, OWNER_KEY, requests and deploy files. It is fixed at boot: GCE metadata `vopenshell-access` (attestd refuses to start, before GENESIS, on a missing or other value), or `--mock-access` on mock. OWNER_KEY records `{owner_pubkey_b64, access}`; the key must be a canonical raw 32-byte Ed25519 key, not of small order. The request's `access` must equal OWNER_KEY's.
- **Callers.** `callers` holds base64 raw 32-byte Ed25519 keys: in restricted mode 1 to 32, distinct, canonical and not of small order, and the owner key may be one of them; in public mode none.
- **Effective callers** = the callers of the deployment, once CLOSED is recorded. Before CLOSED nobody may call, the owner included (`access.callers` shows the requested keys as "not effective until the deployment is closed"). The set cannot change before reboot. After a FAULT no key may call.
- **Call authorization** at the endpoint, after routing and classification ([D.5](#d5-call-signature-v2-and-request-bodies), [D.6](#d6-classification-and-header-hygiene)), for calls, WebSocket upgrades and every named route alike (`LedgerTracker::call_key_allowed`): `restricted`: the signing key must be an effective caller; `public`: no signature. A signature with the owner key in restricted mode is accepted exactly when the owner key is listed, and the owner key is then one caller key like the others, with the same quotas and no reserve ([D.9](#d9-activity-slots-and-caps)). Public mode reads no signature: every request counts for its client IP, the owner's as anyone's.
- **Call signature v2** (`crates/protocol/src/call.rs`, with vectors), the only scheme the endpoint verifies. Headers: `x-vos-ts` (Unix seconds, decimal), `x-vos-sig` (standard base64 of a 64-byte Ed25519 signature), optionally `x-vos-key` (standard base64 of the raw 32-byte key that signed; absent means the owner key, which is then authorized only if listed), `x-vos-body-len` (decimal, no sign, no leading zeros), `x-vos-body-sha256` (exactly 64 lowercase hex characters) and `x-vos-nonce` (16 random bytes as exactly 32 lowercase hex characters). Each appears at most once, as visible ASCII. A missing, repeated or malformed header is refused with 401 before the body is read, so a malformed `x-vos-key` never selects the owner key. An unknown or disallowed key is refused with 401 before the body is read.
- **Signed message:** `"vopenshell.call.v2\0" ‖ kind ‖ "\0" ‖ method ‖ "\0" ‖ path ‖ "\0" ‖ body_len (decimal ASCII) ‖ "\0" ‖ body_sha256 ‖ "\0" ‖ nonce ‖ "\0" ‖ ts (decimal ASCII) ‖ "\0" ‖ endpoint_spki_sha256`, with `body_sha256` (32 bytes) and `nonce` (16 bytes) raw. `method` is the uppercase HTTP method and `path` the request target in origin form exactly as sent (path and optional query); it includes `/agent/<sandbox>[--<route>]/`, so a signature binds one route. `kind` is `request` or `websocket`: the endpoint takes it from its own classification of the request ([D.6](#d6-classification-and-header-hygiene)), never from a header, so a signed call cannot be used as a WebSocket upgrade or the reverse; a `websocket` signature is for a `GET` with `body_len` 0 and `body_sha256 = SHA-256("")`. The signature covers what the caller declares about the body; the endpoint verifies it before it reads a byte of the body, then requires the body to have the declared length and hash before the agent sees all of it ([D.5](#d5-call-signature-v2-and-request-bodies)). The endpoint requires `|now − ts| ≤ 300` s (`CALL_MAX_SKEW_SECS`) when the headers arrive and verifies with `verify_strict` against exactly the selected key.
- **Replay.** Each (key, signature) is accepted at most once per boot. The cache holds 100,000 entries; it forgets an entry only after its timestamp left the window, and refuses any timestamp older than the window at its latest pruning time, so a forgotten signature cannot be accepted again. Each key, the owner's included, may use at most an eighth of the cache; no key has a reserve. The nonce makes two identical calls in the same second distinct signatures.
- **Connection binding.** In restricted mode a signed call that also carries a connection proof (the same key's signature over this TLS connection's own exporter value) binds that connection to its key; later calls on the same connection may omit every signature header and then count for that key ([D.5.1](#d51-connection-binding)). WebSocket upgrades are always signed.
- **Headers to the agent.** The endpoint strips every inbound `x-vos-*` header and every header whose name contains `_` ([D.6](#d6-classification-and-header-hygiene)). In restricted mode it then sets `x-vos-caller` to the verified key (base64), on WebSocket upgrades too, and on a signed call `x-vos-body-sha256` to the signed body hash (lowercase hex); a call without signature on a bound connection gets `x-vos-caller` only, and public mode sets neither.
- **Verifier.** `access.mode`: the recorded mode equals `--access` (without `--access` the client accepts the recorded mode and says so in an INFO claim, `client.access`; with no OWNER_KEY at all it fails). `access.callers` lists the effective callers and says whether the owner key is one of them: PASS in restricted mode ("restricted mode: exactly these N caller key(s) of the closed deployment may call the serving sandbox: …; the owner key K is one of them", or "… is not one of them and may not call"; "keys cannot be revoked before reboot"), INFO in public mode; with `--expect-callers` (the exact set of effective callers, the owner key only if listed) or a caller's own key, PASS or FAIL in every mode. A caller's own key is allowed if it is an effective caller in restricted mode (the owner key included only if listed), and any key in public mode.
- **Client.** `vopenshell call --caller-key FILE --owner-pub OWNER` signs as a caller and sends `x-vos-key`; owner-signed calls omit it. The client signs a call when it sends it, on the connection it sends it on, with a connection proof on TLS 1.3; once an answer on that connection carried `x-vos-conn-key` naming the signing key, later calls by that key on it go without signature headers ([D.5.1](#d51-connection-binding)). In restricted mode the client refuses, before sending, a key the deployment does not list, the owner key included. `session` and `term` take the same keys for the upgrade. In public mode the client signs nothing, calls and upgrades alike: a key given anyway, the owner key included, is not used, and the CLI says so in a note.

## D. Calls, streaming, sessions and Landlock path rules (normative)

### D.1 Routes in the deploy request

A route is a `ServiceSpec {name, port, websocket, max_request_bytes, max_sessions}` of the request's `sandbox.services`:

- 1 to 8 routes; names distinct and sorted, `""` first. The name `""` is the default route, `/agent/<sandbox>/`; any other name has the sandbox-name form (1 to 19 bytes of `[a-z0-9-]`, no leading, trailing or doubled `-`) and is reached at `/agent/<sandbox>--<name>/`. A sandbox needs no default route, and several routes may share a port.
- `port` 1 to 65535; `max_request_bytes` 1 byte to 1 GiB (`MAX_ROUTE_REQUEST_BYTES`); `max_sessions` 0 to 12 (`MAX_ROUTE_SESSIONS`), and 0 unless `websocket`.

deploy.toml format 5 declares them as `[[policy.routes]]` tables with the defaults `websocket = false`, `max_request_bytes = 4194304` and `max_sessions` 4 with `websocket`, else 0. The client refuses a file with no route (`the agent has no route: add [[policy.routes]] (name = "" for /agent/<name>/)`) or a route declared twice, and sorts the routes by name before it signs.

### D.2 Serving starts at CLOSED

The endpoint serves `/agent` only for the serving sandbox (`LedgerTracker::serving_sandbox`), which exists only in phase `closed`. Before CLOSED every target is 404 `no such sandbox`; after a FAULT every request is 503 `the deployment has faulted`, and calls and sessions in progress end. The client's `call`, `session` and `term` verify at stage `deployed` first and require the phase `closed`, the one serving sandbox, and W1 and W2 at PASS.

### D.3 Routing

`/agent/<sandbox>[--<route>]/<rest>` is parsed byte for byte, without percent-decoding, and forwarded to `http://127.0.0.1:17670` with `Host: default--<sandbox>[--<route>].openshell.localhost` and the `/agent/<sandbox>[--<route>]` prefix removed, one connection per call. Only the admitted routes of the serving sandbox are routed: an unknown path is 404 `not found`, another sandbox 404 `no such sandbox`, an undeclared route 404 `no such route`, each before authentication and before the body.

### D.4 Controller

The controller creates every route (`--expose` for the default route, `service expose` for each named one) before it waits for the sandbox, records the routes and the workspace root at READBACK, and re-reads them in the closing step, where CLOSED's `services_sha256` must equal READBACK's. Before ADMIT it checks the request and hashes the image; it does not read the image. The units of attestd, the endpoint, the controller and the gateway set `OOMScoreAdjust=-900`; the CLIs the controller runs inherit the value, containers do not.

### D.5 Call signature v2 and request bodies

The endpoint checks a request to `/agent` in this order (`crates/guest/src/endpoint/agent.rs`) and answers each refusal before it reads the body:

1. the target parses (404);
2. the ledger is not faulted (503) and the sandbox is the serving one (404);
3. the route is one of the admitted ones (404);
4. classification (D.6: 505 or 400);
5. a WebSocket upgrade needs a route with `websocket` (403 `this route does not accept WebSocket sessions`);
6. restricted mode: the signature headers (A; 401), a connection bound to another key (401, D.5.1), the framing of a call (`Transfer-Encoding`, or a `Content-Length` that is absent or differs from `x-vos-body-len`: 400; a declared length above the route's `max_request_bytes`: 413), the timestamp's skew, the key (an effective caller, the owner key only if listed), the signature (401) and the replay cache (401; 503 when the key's quota or the cache is full). A connection proof, if present, must be valid (401 otherwise, D.5.1). A call with no signature header at all instead needs a connection bound to an effective caller (401 otherwise) and is framed like a public call (D.5.1). Public mode: a `Content-Length` above the route's limit is 413;
7. activity slots (D.9; 503 at once);
8. the body and the gateway.

A signed call's body:

- `body_len` 0: the declared hash must be SHA-256 of nothing (400).
- `body_len` of at most 4 MiB (`MAX_BUFFERED_REQUEST_BYTES`): read whole into one buffer of exactly `body_len` bytes, allocated and charged to the body budget in full when the first byte arrives, and its length and SHA-256 must match the signed ones before anything is forwarded (400). The agent never sees an unverified byte.
- larger: forwarded as it arrives, with `Content-Length` equal to `body_len`, counted and hashed on the way; the frame that holds the last byte is released only once the hash matches. A mismatch, a body that ends early or a client that stops sending resets the gateway connection (`SO_LINGER` 0), so the agent sees an incomplete request, and the client gets 400 (408 for a client that stops sending) if the response has not started.

Agents MUST treat an incomplete request (a body shorter than its `Content-Length`, a chunked body without its last chunk, a reset connection) as aborted, and act on nothing in it.

A public body is forwarded as it arrives, with `Content-Length` or chunked, within the route's limit; a chunked body that passes the limit is cut the same way (413 if the response has not started).

Every body, buffered or forwarded, must bring at least min(remaining, 64 KiB) per 60 s, counted only while the endpoint waits for the client; otherwise the client gets 408 and the gateway connection is reset. The call's deadline (D.8) covers the body too.

A request in public mode is never checked for a signature: signature headers, if present, are not read (and are stripped, D.6), and the request counts for its client IP (D.9), the owner's as anyone's.

#### D.5.1 Connection binding

In restricted mode a TLS connection can be bound to a caller key, so that later calls on it need no signature of their own. Only a **connection proof** binds: the header `x-vos-conn-sig`, standard base64 of an Ed25519 signature by the key that signs the call over `"vopenshell.conn-bind.v1\0" ‖ endpoint_spki_sha256 ‖ exporter`, where `exporter` is 32 bytes of this connection's TLS exporter (RFC 5705 / RFC 8446 section 7.5) with the application label `EXPORTER-vopenshell-conn-bind` and an empty context (`vopenshell_protocol::call::conn_bind_signing_message`). This has the shape of RFC 9266's `tls-exporter` but is an application-specific exporter binding, not that binding type (whose label is `EXPORTER-Channel-Binding`). Both sides export the value from the connection's own completed handshake, on TLS 1.3 only; a TLS 1.2 connection has no exporter value and is never bound (so no question of extended master secret or renegotiation arises). Each new connection, a resumed session included, has its own value; neither side caches it beyond the connection.

The endpoint checks a proof in step 6 after the call signature and before the replay cache, so a refused proof leaves no state: a proof that is malformed or repeated, one on an unsigned request or on a WebSocket upgrade, one on a connection without an exporter value, and one that does not verify with the call's key over this connection's value are refused (401 `a valid connection proof is required` and the like). A signed call without a proof is served as before and binds nothing.

A signed call (kind `request`) with a valid proof binds the connection to its key when it is forwarded to the gateway: after every check of step 6, the activity slot, and for a body of at most 4 MiB the body check, so a refused call binds nothing. For a larger body the binding is set when forwarding starts, before the body's hash is known: it rests on the proof, not on that body. A mismatch fails that call (400 with `Connection: close`, the gateway connection reset, the agent sees an incomplete request), and the endpoint reads no further request on that connection, so the binding ends with it (`a_streamed_body_mismatch_fails_the_call_and_ends_the_connection`). The binding is set once and never changes; it ends with the connection, which takes no new request after 30 minutes (`MAX_CONNECTION_LIFETIME`).

On a bound connection:

- a call with no signature header at all (none of `x-vos-ts`, `x-vos-sig`, `x-vos-key`, `x-vos-body-len`, `x-vos-body-sha256`, `x-vos-nonce`, `x-vos-conn-sig`) is authorized for the bound key, if the ledger still allows it (`call_key_allowed`, checked on every call; the callers cannot change after CLOSED, and a FAULT ends every call first). It counts for that key in the activity slots and quotas (D.9), and its body is framed and forwarded like a public body (`Content-Length` or chunked, within the route's limit, 413 before the body for a larger `Content-Length`). The agent gets `x-vos-caller` and no `x-vos-body-sha256`;
- a call with any signature header is checked as in step 6, and refused (401 `this connection is bound to another caller key; open a new connection`) if its key is not the bound one;
- a WebSocket upgrade still needs its own signature (and takes no proof);
- the answer to every call of the bound key carries `x-vos-conn-key` with that key (base64), added after the agent's `x-vos-*` headers are dropped (D.6.3), so the agent cannot set it.

Why it holds: the proof is the caller key's signature over a value that identifies this one TLS connection (it differs on every connection, a resumed session included), under its own domain. It says "this key authorizes this TLS connection"; the argument does not rest on keeping the exporter value secret. A call signature and a proof copied to another connection gain nothing there beyond that one signed call: the proof does not verify against the other connection's value (tested, also for a resumed session). The endpoint terminates TLS in the CVM with the attested key (E), so once bound, every later request on the connection comes from that handshake's peer, in order and unmodified.

What a call without signature loses: the signature over its method, path and body, the replay cache entry and the endpoint-verified body hash. Its integrity and its attribution rest on the attested TLS channel alone, as the messages of a WebSocket session already do (D.10). Channel protection promises no application-level exactly-once effect or retry safety. The client sends a proof with each signed call on a TLS 1.3 connection and leaves the signature out only after an answer on that connection carried `x-vos-conn-key` naming its key; `vopenshell call` opens a new connection per command, so its calls are all signed.

### D.6 Classification and header hygiene

- **D.6.1 Classification.** A request is an upgrade attempt if it has an `Upgrade` header, an `upgrade` token in a `Connection` header, or the method CONNECT. CONNECT is 405 on every path. On `/agent`, HTTP/1.0 is 505, and a `Connection` header of more than 32 elements (all its lines together, empty ones counted) is 400. An upgrade attempt is accepted only as an exact WebSocket upgrade: HTTP/1.1, `GET`, exactly one `Upgrade` header with the value `websocket` (case-insensitive), `upgrade` in `Connection`, exactly one `Sec-WebSocket-Version: 13`, exactly one `Sec-WebSocket-Key` of 24 base64 characters that decode to 16 bytes, no `Content-Length` other than 0 and no `Transfer-Encoding`. Anything else is 400. Every answer to an upgrade attempt other than 101 closes the connection (`Connection: close`).
- **D.6.2 Toward the gateway** the endpoint drops hop-by-hop headers (also those named in `Connection`), every header whose name contains `_` (CGI, WSGI and Rack fold `_` and `-` into one variable, so `x_vos_caller` would reach such an agent as `x-vos-caller`), `x-vos-*`, `openshell-*`, `x-openshell-*`, `Forwarded`, `X-Forwarded-*`, `X-Real-IP`, `Origin`, `Referer` and `Sec-Fetch-*` (upstream compares them with the rewritten Host), `Expect`, `Sec-WebSocket-Extensions` (no compression, whose output sizes would reveal content), `Host` and `Content-Length`. It adds `X-Forwarded-For` (the peer's address) and `X-Forwarded-Proto: https`. A call never carries `Upgrade` or `Connection`; an upgrade carries exactly `Upgrade: websocket` and `Connection: upgrade`, and the client's `Sec-WebSocket-Key`, `Sec-WebSocket-Version` and `Sec-WebSocket-Protocol`.
- **D.6.3 Toward the client** the same hop-by-hop, underscore, private and forwarding headers are dropped, and `Content-Length`: a response body is sent chunked, so a cut one lacks its final chunk. An informational or 101 answer to a call becomes 502. The gateway's 101 to an upgrade must carry one `Upgrade: websocket` and a `Sec-WebSocket-Accept` (else 502); the client's 101 then carries only `Upgrade`, `Connection`, `Sec-WebSocket-Accept` and `Sec-WebSocket-Protocol`. The endpoint does not recompute the accept value; the client does.

### D.7 Streaming responses

- Response frames pass on as they arrive. Unless a call ends normally, its gateway connection is reset, so upstream drops its relay at once instead of half-closing toward the agent.
- **Coalescing.** The agent's bytes toward the client are held up to 64 KiB and flushed when 64 KiB are held, 50 ms after the first unflushed byte, or at the end. Writes that fall within one 50 ms window and 64 KiB leave one record, which partly hides the sizes and timing of the agent's writes. It does not hide the total size, pauses longer than 50 ms, the call's duration, or anything the client sends (keystroke timing in a terminal).
- **Flow control.** One streamed response or request body keeps at most 512 KiB that the HTTP library has not written; a WebSocket relay holds its two fixed buffers (D.10). The body budget is 256 MiB: 16 MiB for `/v1/evidence` request bodies (at most 4 KiB each) and 240 MiB for agent traffic. Of those 240 MiB, each caller (a caller key, the owner's included when listed, or a client IP of public requests) holds at most 16 MiB; no caller has a share kept for it. A buffered read waits up to 10 s for budget and then gets 503; a stream waits (backpressure) and is never cut for lack of budget.
- **Evidence responses** hold a reservation in a budget of their own until they are written: 32 MiB, at most 4 MiB per client IP. An answer that finds no room gets 503 at once.
- **Sockets.** Accepted sockets get `SO_SNDBUF` 1 MiB, TCP keepalive (60 s, then every 20 s) and `TCP_USER_TIMEOUT` 120 s; sockets to the gateway `SO_RCVBUF` 512 KiB and a 64 KiB read buffer, which bounds an agent's response head (else 502). The appliance raises `net.core.wmem_max` and `net.core.rmem_max` to these sizes (`platforms/gcp-snp/appliance/rootfs/etc/sysctl.d/10-vopenshell.conf`), and the endpoint logs a warning at start if the kernel still grants less.
- An agent failure, the silence limit, the call's deadline, a FAULT or a failed request body ends the response without its final chunk; the client reports it as cut, never as a shorter complete answer. Trailers are dropped.
- **Agents** (the examples comply): frame every response with `Content-Length` or chunked coding, never by closing the connection (upstream's relay does not pass an agent's close on while the gateway's side is open); send `Connection: close` (upstream's gateway keeps up to 8 idle connections per route for 15 s, each holding one of the relays of the sandbox's supervisor connection); treat an incomplete request as aborted (D.5); and treat the end of the caller's side of the connection as the caller leaving.

### D.8 Time limits

| Limit | Value |
|---|---|
| A call, from when the endpoint starts handling the request to the end of the response, body and wait for the head included (`MAX_CALL_SECS`) | 3600 s; no response head by then is 504 |
| No response byte, once the head arrived | 600 s |
| A write to the client that makes no progress | 20 s; the connection ends |
| Request body progress | min(remaining, 64 KiB) per 60 s; else 408 |
| A request head, also the next one on a kept-alive connection | 10 s |
| A connection | takes no new request after 30 min; requests in flight finish within their own limits |
| Connecting to the gateway | 15 s |
| A WebSocket session | 4 h from the upgrade; 900 s without a byte delivered either way |
| Both upgrades of a session completing | 15 s |
| An evidence request body | at most 4096 bytes, read within 10 s |
| The client's `--timeout` | the whole call, 1 to 3600 s, default 300 |

**Known limit of the pinned upstream.** Upstream carries every call and session of the sandbox, and its own control traffic, over one supervisor connection whose flow control they share. A relay whose receiving side stops taking data can hold that shared capacity once enough has been sent to it: the sandbox's other calls and sessions, new ones included, then wait, and a new one fails with 502 after about 10 s, until the stalled relay ends. The write-stall limit bounds this only for a client that stops reading: it is cut after 20 s, so such a caller (in public mode, anyone) can hold up the sandbox for about 20 s at a time, repeatedly. A client that keeps reading, however slowly, is not cut while each write to it makes progress within 20 s; between its reads its relay holds the shared capacity the same way, for as long as its call or session lasts, so a new call or session can fail with 502 whenever the client's reads are more than about 10 s apart. An agent that stops reading a request body or a session's input holds up its own sandbox until that call or session ends by another limit. The endpoint cannot remove this without a change upstream. The `sessions` modes of both end-to-end tests exercise it.

### D.9 Activity slots and caps

Connection slots are taken at accept: 256 in all, 32 per client network (IPv4 /24 or IPv6 /48; IPv4-mapped IPv6 addresses share their IPv4 group's limit). Loopback addresses remain separate for local tests. This limits the contribution of addresses in one network; it does not reserve a transport connection for the owner or guarantee availability against clients in many networks. Activity slots are taken after authorization (public mode: after routing) and held until the response or the session ends; a call and a session take one each, and a stream counts for its whole lifetime. A full cap refuses at once with 503 and names the cap (`crates/guest/src/endpoint/activity.rs`, `ActivityCaps::default`):

- 24 calls and sessions at once in all, because upstream relays each one over the sandbox's single supervisor connection, which carries a bounded number of relays at once and which the agent's egress and credential renewal share (`too many calls in progress; retry later`);
- each caller key at most 16, and public requests at most 8 per client IP (`too many calls in progress for this caller; retry later`). Every caller is treated alike: the owner key, when the deployment lists it, is one caller key with the same quota, and in public mode the owner's requests count for their client IP like anyone's. No caller has a reserve;
- WebSocket sessions 12 at once (`too many WebSocket sessions are open; retry later`); a route's `max_sessions` is the route's total (`this route's WebSocket sessions are all in use; retry later`);
- 24 requests sent to the gateway and waiting for its answer;
- of the body budget (D.7), at most 16 MiB for each caller;
- of the evidence response budget (D.7), at most 4 MiB per client IP;
- evidence requests (not authenticated): 2 slots, and at most 2 requests of one client IP waiting for or holding one; the IP's other requests wait in a line of their own. The whole wait is at most 10 s, then 503. Every call, session, terminal and deploy of the client fetches evidence first, so clients that keep these slots busy can make the owner's requests fail.

Every attestd call of the endpoint goes through 8 slots and waits at most 2 s for one (503 otherwise). attestd serves 32 connections and keeps 8 of them for uid 0, so the endpoint cannot take every connection whatever its load.

The FAULT watcher polls attestd's `status` every 2 s, each poll at most 5 s and never two at once; a failed poll changes nothing (attestd failing is itself a FAULT of the appliance). Once the ledger shows a FAULT, every stream, relay and request waiting for its answer ends, and later requests get 503.

### D.10 WebSocket sessions and interactive sandboxes

- After the gateway's 101 the endpoint answers 101 (D.6), waits for both upgrades, and hands the connection slot, the activity slot and the session slot to a relay, with two buffers charged to the body budget (64 KiB toward the client, 16 KiB toward the agent). The relay copies bytes both ways without parsing WebSocket frames and coalesces the bytes toward the client (D.7). Any other answer to an upgrade is passed on, and the connection closes.
- A session ends when either side closes it, after 4 h, after 900 s without a byte either way, when a write to the client stalls for 20 s, or on a FAULT. Unless the agent's side ended it, the gateway connection is reset.
- In restricted mode the upgrade must be signed by an effective caller key (the owner key only if listed); the signature covers the upgrade request only (kind `websocket`, `GET`, the route and path, an empty body, the nonce, the time and the endpoint key), and the upgrade carries `x-vos-caller`. A session is authorized once, at its start; its messages carry no signature and no replay protection of their own, and the attested TLS channel alone protects them. In public mode sessions are unauthenticated, like calls.
- The client offers no subprotocol or extension and refuses a 101 that selects one, lacks `upgrade` in `Connection` or has a `Sec-WebSocket-Accept` that does not match its key.
- `interactive` (section 3) is the owner's signed declaration that callers get a terminal: direct command execution inside the sandbox, within its policy, not mediated by a model. The VM cannot enforce it, because the image decides what it serves; the verifier shows it as a declaration (`routes.exposed`). It is neither OpenShell's `sandbox exec` nor SSH, which stay unused, nor administration of the VM. `vopenshell term` connects only to a WebSocket route of a sandbox declared interactive; `vopenshell session` connects to any WebSocket route.
- **Terminal protocol:** binary messages carry raw terminal bytes both ways; text messages from the client are JSON control messages, `{"type":"resize","cols":N,"rows":N}` with each N from 1 to 1000 (the client sends a larger window as 1000). A terminal server ends a session by closing the pty master and kills what the session left by each process's own PID, because OpenShell's seccomp refuses `kill()` of a process group. It sends a WebSocket Close before it closes the TCP connection. A terminal's policy needs `/dev/pts` read-write and should list `/dev/tty`. Shell job control does not work in OpenShell sandboxes.

### D.11 Landlock path rules

The filesystem access Landlock grants must never exceed what a reader of the policy YAML, plus the additions upstream makes and the verifier lists, concludes, whatever the image contains.

**D.11.1 Rules over the policy text** (`vopenshell_policy_check::check_landlock`, on the authored, admitted policy: the client before signing, the endpoint and the controller before ADMIT, and the verifier):

- **P1.** `landlock.compatibility` is `hard_requirement`. With `best_effort`, the default (also for `landlock: {}` or no `landlock` section), upstream drops the whole filesystem ruleset when one rule cannot be applied, and the sandbox runs without it.
- **P2.** Every authored path is absolute and equals upstream's `normalize_path` of itself: no trailing `/`, `//`, `/.` or `..`; `/.` is refused like `/`.
- **P3.** No `read_write` path is `/`.
- **P4.** No authored path is strictly beneath `/proc` or `/sys` (their magic links lead anywhere). Beneath `/dev` only `/dev/null`, `/dev/zero`, `/dev/full`, `/dev/random`, `/dev/urandom`, `/dev/tty`, `/dev/pts` and `/dev/shm`.
- **P5.** No authored path is at or beneath `/.openshell` or `/run/openshell-supervisor-ca`, which the sandbox runtime manages, or `/etc/mtab`: Docker's init layer replaces a non-directory `/etc/mtab` with a link to `/proc/mounts`, which Landlock would follow beneath `/proc`, and only the image tells whether that happens.
- **P6.** Let RW be the effective read-write set: the authored `read_write` paths, upstream's baseline read-write additions when the sandbox is networked (`/tmp` and `/dev/null`, each unless listed), and the working directory W when `include_workdir` is in effect and W is known. No authored `read_only` path is equal to or beneath a path of RW. No authored path, nor W, is strictly beneath a path of RW: the workload controls what lies beneath a read-write path. No baseline read-only addition of a networked sandbox is equal to or beneath a path of RW (`read_write: [/var]` with network rules would get a read-only `/var/log` that is writable). `/run/openshell-supervisor-ca/material`, which the runtime adds read-only, is not beneath a path of RW.

"Networked" means the authored `network_policies` are not empty or an attached provider adds a rule; the client and the endpoint count every attached provider, the controller decides from the imported profiles, and the verifier from `policy.effective`'s comparison. "Beneath" is component-wise: `/data2` is not beneath `/data`. A policy has at most 256 paths, and W at most 1 KiB.

**D.11.2 The working directory** (X2; the controller and the verifier, from READBACK's `workspace_root`): when `include_workdir` is in effect, as authored or because the policy has no filesystem section, W (the image's `WorkingDir` as upstream's driver resolves it; `/sandbox` for an empty one or `/`) equals an authored `read_write` path. P6 then runs with W. READBACK records `workspace_root` exactly when `include_workdir` is in effect.

**D.11.3 The image is not checked.** Nothing walks the image, so a symbolic link in it can make a listed path lead elsewhere, and its `/proc`, `/sys`, `/dev` or `/run` may be links. The filesystem rules are therefore no guarantee against a malicious image, which also controls every file of its container. They limit a benign image's agent when it is misled, for example by prompt injection. What holds against a malicious image is the network boundary: the workload has `network_mode=none`, the pinned supervisor in its own container authorizes each connection and DNS query against the effective policy, and the verifier checks both from the recorded and live container state. Read the policy's destinations as a union: `binaries` is no limit against a malicious image, because the identity comes from inside the workload and the image decides what is at a path.

A refusal names the stage: `the policy's filesystem paths are refused: ...` (P2), `the policy's Landlock filesystem rules are refused: ...` (P1, P3 to P6, X2), with at most three violations listed.

### D.12 Verifier and client

- `policy.landlock` (roots R-OWN, R-PUB, R-PRB, R-LOC): P1 to P6 on the admitted policy, networked as `policy.effective`'s comparison decides (NOT CHECKED when that comparison fails), and X2 with READBACK's `workspace_root` (FAIL when it is missing while `include_workdir` is in effect, or recorded while it is not). Detail: `Landlock hard_requirement; working directory W (read-write, listed)` or `Landlock hard_requirement; include_workdir false`. Assumption `IMAGE_NOT_CHECKED`: *the Landlock rules are checked on the policy text only: nothing checks the image, whose symbolic links can make a listed path lead elsewhere, so they do not bind a malicious image; the verifier cannot see image contents*.
- `routes.exposed` (roots R-OWN, R-PUB, R-PRB): READBACK's routes are exactly the admitted ones, each with its port and the authorization mode `strip`, and CLOSED's re-read has the same `services_sha256`. Its detail joins with `; `: each route, as `/agent/<s>/ -> port 8080 (HTTP, request bodies up to 4194304 bytes)` or `/agent/<s>--term/ -> port 7681 (HTTP and WebSocket sessions, request bodies up to 4194304 bytes, at most 1 session)`; `interactive: declared by the owner` or `interactive: not declared by the owner`, followed by `(the verifier cannot check what the image serves)`; who may open WebSocket sessions in the access mode, or `no route accepts WebSocket sessions`; `Authorization headers are stripped (OpenShell's authorization mode strip)`; and `as read back at READBACK and re-read at CLOSED; evidence-time live does not include service routes`.
- When an admitted route accepts WebSocket sessions, `access.mode` adds "a WebSocket session is authorized once, by the signature of a listed caller key on its upgrade request" (restricted) or "WebSocket sessions are unauthenticated, like calls" (public), and the not-proven list adds what happens inside a session after its upgrade.
- An expected policy does not pin the routes, their WebSocket setting and limits, or the interactive declaration; only an expected request digest (`--expect-deploy`) does.
- The client's `call`, `session` and `term` require the route to be declared in the verified ledger, `session` and `term` a WebSocket route, and `term` an interactive sandbox.

### D.13 CLI

- `vopenshell call` writes the response body to stdout as it arrives (`--json` reads it whole first, at most 16 MiB). `--data @FILE` streams a file, hashed first and again while it is sent (a file that changed fails the call); `--data @-` reads stdin, at most 64 MiB. `--timeout` takes 1 to 3600 s, default 300.
- `vopenshell session TARGET` opens a WebSocket session on a route with `websocket`: each stdin line becomes a text message (UTF-8, at most 16 MiB), each text message a stdout line, and binary messages are written as they are; `--binary` sends stdin's bytes as binary messages. The end of stdin sends a Close, which the agent has 10 s to answer.
- `vopenshell term TARGET` needs a terminal on stdin and an interactive sandbox. It puts the terminal in raw mode (restored on exit, SIGTERM and SIGHUP), sends keystrokes as binary messages, and sends the window size at the start and on every SIGWINCH.
- WebSocket framing is `tokio-tungstenite` in the client role, with messages and frames of at most 16 MiB. A session that is refused or fails exits 3.

### D.14 Examples

- `examples/demo-agent/server.py` (Python standard library) frames every answer and sends `Connection: close`. Routes: `/`, `/healthz`, `/headers`, `/zen`, `/blocked`, `/sse`, `/slow`, `/upload` and `/uploads`, `/download`, `/echo` and `/relay`, `/ws/echo`, and `/ws/term` (bash on a pty, at most 2 sessions), which answers 404 unless `DEMO_TERMINAL=1`, set by a deployment only with `interactive = true`. `DEMO_PORT2` adds a second listener; `/` and 404 answers name the sandbox, route and port that answered.
- `examples/pi-agent`: `POST /prompt`, `POST /stream` (an event stream of Pi's JSON events, HTTP/1.1 only; a caller that leaves stops Pi) and, with `PI_AGENT_TASKS`, `POST /task` for the fixed tasks of `examples/agent-tasks`. `deploy.toml` uploads the image, `deploy-tasks.toml` turns Pi's tools and the tasks on. `examples/opencode-agent` serves `POST /prompt` and the same tasks with opencode. Both services bound one run by `PI_AGENT_TIMEOUT_MS` / `OPENCODE_AGENT_TIMEOUT_MS` (default 240 s, at most 3500 s); the published deploy files set 240 s for Pi and 110 s for opencode.
- `examples/pi-terminal`: Pi's terminal UI behind a Node.js terminal server, one session at a time; `interactive = true`; the default route (status) and `term` (WebSocket, `max_sessions = 1`), both to port 7681; its policy adds `/dev/pts` and `/dev/tty` read-write.

### D.15 Tests

Section 9, items 2, 3 and 7.

### D.16 Out of scope

Signatures on individual session messages; passing a caller's `Authorization` header to the agent (upstream strips it on every route); HTTP/2 toward the client; verification in a browser; evicting idle connections when the connection cap is full. Per-IP caps are coarse behind NAT, keystroke timing in a terminal is visible (bytes toward the agent are not coalesced), and coalescing is a partial mitigation (D.7).

## E. gcp-tdx RTMR appraisal (normative)

A gcp-tdx release manifest can carry reference values for the TD's runtime registers (RTMR references). With them, the verifier appraises RTMR0 to RTMR3, an MRTD computed from Google's firmware and MROWNER, all in the Intel-signed TD quote, and the caller can choose an appraisal that does not rely on Google's vTPM. Everything this appendix adds depends on an input: RTMR references in the manifest, an anchor, host references or an expected instance in the local policy, or a CC event log in the evidence. A gcp-tdx manifest without RTMR references is appraised in the Legacy mode (E.6). Any change of a text this appendix introduces needs a new claim tree version.

### E.1 Manifest: the RTMR references

`TdxReference` (`crates/protocol/src/manifest.rs`) has four optional members, each omitted when absent:

```text
tdx: {
  mrtd: H,                                  // with references: never zero
  min_tcb_evaluation_data_number: N,
  firmware_sha384: H,                       // the Google TDVF binary mrtd and cfv were computed from
  rtmr1: H,
  rtmr2: H,
  rtmr0: {
    cfv: H,
    secure_boot: [H, H, H, H, H],           // SecureBoot, PK, KEK, db, dbx
    db_authority: H,
    hosts: [{label: L, td_hob: H, acpi: [[H, H, H], ...], boot_variables: [H, ...],
             td_attributes: X, xfam: X}]
  }
}
```

`H` is a SHA-384 digest as 96 lowercase hex digits. `X` is a u64 as exactly 16 lowercase hex digits, most significant first; the quote stores TD_ATTRIBUTES and XFAM little-endian, so a checker compares the integer, never the quote's bytes with the text. There is no `rtmr3` member: RTMR3 must be zero.

`validate()` refuses, with `invalid release manifest: <reason>`:

1. some but not all of `firmware_sha384`, `rtmr1`, `rtmr2` and `rtmr0`; without any of them a draft may still have a zero MRTD;
2. any of them, or `mrtd` when they are present, all zero, in the order `mrtd`, `firmware_sha384`, `rtmr1`, `rtmr2`, `rtmr0.cfv`, `rtmr0.secure_boot[i]`, `rtmr0.db_authority`;
3. per host, in order: a label that is not 1 to 64 bytes of `[A-Za-z0-9._-]` starting with a letter or digit; a zero `td_hob`; no ACPI triple; a zero ACPI digest; no boot variable; a zero boot variable; TD attributes that fail the TD attributes rule (`vopenshell_protocol::tdx::check_td_attributes`: DEBUG, bit 0, clear; the reserved bits, bit 29 among them, clear; SEPT_VE_DISABLE, bit 28, set); a label listed twice; more than 64 ACPI triples over all hosts (`MAX_RTMR0_CANDIDATES`);
4. no host.

XFAM has no rule. Any of the four members on another platform is refused, and so is any unknown member, `tdx.rtmr3` and unknown host members included. Host entries from outside a manifest (`--tdx-host-reference`) are checked together with the manifest's by the same host rules (`validate_tdx_hosts`).

### E.2 How the references are produced

`scripts/build-image.sh --platform gcp-tdx` writes every reference except `min_tcb_evaluation_data_number`, which `record-golden.sh` records; [scripts/README.md](../scripts/README.md) has the commands. The build first requires `secureboot.py roothash(uki.efi)` to equal the release ID, so RTMR1 (through the UKI's Authenticode hash) and RTMR2 (through `.cmdline`) both pin the dm-verity root.

- **MRTD and CFV, computed.** `secureboot.py firmware FD --expect-sha384 H` refuses unless SHA-384(FD) = H, parses the TDVF metadata and computes MRTD and the digest of the configuration firmware volume (CFV). `platforms/gcp-tdx/firmware.json` holds exactly one entry, the binary that `TDX_FIRMWARE_SHA384` in `platforms/gcp-tdx/pins.env` names; a manifest carries one paired `(mrtd, cfv)`, never values of two binaries.
- **RTMR1, predicted.** RTMR[i] = SHA-384(RTMR[i] ‖ digest), from 48 zero bytes, over: SHA-384("Calling EFI Application from Boot Option"); SHA-384(00000000), one separator; SHA-384 of the `UEFI_GPT_DATA` of the final `disk.raw`; the Authenticode SHA-384 of `uki.efi`; SHA-384("Exit Boot Services Invocation"); SHA-384("Exit Boot Services Returned with Success"). Strings are hashed without NUL.
- **RTMR2, predicted.** The same chain over systemd-stub 257's `EV_IPL` events in its order `.linux`, `.osrel`, `.cmdline`, `.initrd`, `.ucode`, `.splash`, `.dtb`, `.uname`, `.sbat`, `.pcrpkey`, `.profile`, `.dtbauto`, `.hwids` (`.pcrsig` is skipped): for each section present, SHA-384(name ‖ NUL), then SHA-384 of its first min(VirtualSize, SizeOfRawData) bytes. The predictor refuses a section whose VirtualSize exceeds its SizeOfRawData, and a `.profile` section. The appliance's UKI gives 12 events.
- **RTMR0's release events, predicted.** `secure_boot` and `db_authority` are SHA-384 over the variable-event bytes that PCR 7's model hashes with SHA-256: SecureBoot = 1, PK, KEK, db and dbx as GCE enrolls them, and the db entry that admitted the UKI.
- **RTMR0's host events, recorded.** `rtmr0.hosts` is `platforms/gcp-tdx/rtmr0-hosts.json` without its `observed` notes. An entry comes from a boot's CC event log and quote (`secureboot.py ccel EVIDENCE --release release.json --host-entry LABEL`, or `record-golden.sh --add-host LABEL`) and is reviewed through a pull request.

**The RTMR0 template.** RTMR0 is the chain over these MR index 1 digests, `EV_NO_ACTION` events excluded: the host's `td_hob` (`EV_EFI_HANDOFF_TABLES2` "TdxTable"); `cfv` (`EV_EFI_PLATFORM_FIRMWARE_BLOB2`); `secure_boot[0..5]` (`EV_EFI_VARIABLE_DRIVER_CONFIG`); SHA-384(00000000); the three digests of one ACPI triple (`EV_PLATFORM_CONFIG_FLAGS`, event type 0xA, "ACPI DATA"); the host's `boot_variables` in log order (`EV_EFI_VARIABLE_BOOT`); `db_authority` (`EV_EFI_VARIABLE_AUTHORITY`). With three boot variables that is 15 events. The candidates are the template for every host and every ACPI triple: the manifest's hosts first, then the local ones, each with its triples in order.

**Validity.** The predictions rest on pinned behavior: Google's TDVF writes one separator into RTMR1 and ExitBootServices succeeds on the first try; systemd-stub 257 measures into the CC registers in this order; the Linux 6.12 EFI stub measures PCR 9 only through TCG2 while a vTPM exists; the VM has one persistent boot disk created from the image, whose GPT nothing rewrites; Secure Boot is on. A change of any of them fails closed: `record-golden.sh` refuses, or the appraisal FAILs.

### E.3 Evidence: the CC event log

- **Bundle.** `TdxEvidence { quote_b64, ccel_b64? }` (`crates/protocol/src/evidence.rs`). `ccel_b64` is omitted when absent; when present it is non-empty, at most `MAX_CCEL_BYTES` = 262144, and allowed only in `tdx`. It holds the used part of the log area, from the Spec ID event to the end of the last `TCG_PCR_EVENT2`, without the `0xFF` filler. Neither `rd` nor `qd` covers the log.
- **Parser** (`vopenshell_protocol::ccel::parse`, shared by attestd, the verifier and the CLI; `secureboot.py` implements the same rules). The Spec ID event: the legacy `TCG_PCClientPCREvent` with event type `EV_NO_ACTION`, PCR index 0 or 1, a zero 20-byte digest, the signature `Spec ID Event03\0`, 1 to 8 algorithms with distinct IDs and non-zero digest sizes including SHA-384 (`0x000C`, 48 bytes), and an event size of exactly 29 + 4 × algorithms + vendorInfoSize. Each `TCG_PCR_EVENT2`: one digest per Spec ID algorithm in the Spec ID's order; an event size within the remaining bytes; `EV_NO_ACTION` with MR index 0 to 4 and every digest zero; every other event with MR index 1 to 4. At most 4096 events after the Spec ID event. The input is consumed exactly. Every refusal is `invalid CC event log: <reason>`.
- **Used length** (`used_len`): records are parsed by the rules above until fewer than 4 bytes remain or the next MR index is `0xFFFFFFFF`; every byte from there to the end must be `0xFF`.
- **Replay.** For each event other than `EV_NO_ACTION`, RTMR[MR index − 1] = SHA-384(RTMR ‖ its SHA-384 digest), from 48 zero bytes. Event data is display only.
- **attestd** (`crates/attestd/src/platform/gce/ccel.rs`) reads `/sys/firmware/acpi/tables/CCEL` and `/sys/firmware/acpi/tables/data/CCEL` once, when its `gce-tdx` backend opens. The table must be exactly 56 bytes with signature `CCEL`, length 56, a byte sum of zero, CC type 2 at offset 36 and a log area length (`LAML`, offset 40) of 1 byte to 1 MiB; the data must be exactly `LAML` bytes; then `used_len`, the size bound and `parse` apply. Any problem logs a warning and leaves the log out; attestd still starts.
- **Request** (`crates/protocol/src/endpoint_api.rs`). `EvidenceRequest { nonce_b64, include_ccel? }`: `include_ccel` is serialized only when true, and the canonical check refuses an explicit `false`. The endpoint removes `tdx.ccel_b64` before it parses the bundle's ledger and before it answers unless the request set `include_ccel`. The client sets it exactly when the manifest is gcp-tdx with RTMR references; `collect --with-ccel` sets it on request.

### E.4 Quote offsets

In a TDX quote of format version 4 (`vopenshell_protocol::ccel`): TD_ATTRIBUTES at 168 and XFAM at 176 (8 bytes each, little-endian), MRTD at 184, MROWNER at 280, RTMR`i` at 376 + 48`i` (376, 424, 472, 520; 48 bytes each), REPORTDATA at 568 (64 bytes).

### E.5 MROWNER

The expected MROWNER of a GCE instance is SHA-384 of the compact JSON `{"instanceId":I,"numericalProjectId":P,"zone":"Z"}`: these keys in this order, no whitespace, decimal integers without sign or leading zeros, and a zone of `[a-z][a-z0-9-]{0,62}` that does not end in `-` (`GceInstance::mrowner_json` and `mrowner` in `crates/protocol/src/tdx.rs`). Vector: project 472298266701, zone `us-central1-a`, instance 5112158352635638038 give `{"instanceId":5112158352635638038,"numericalProjectId":472298266701,"zone":"us-central1-a"}` and MROWNER `0d2acd33f6acb437d5622d4fc75471427fe8cb6cd1e4dae9b96f0fc9c1d886a198e96b5d4f9f7ad274ec9b2cf5938aa7`. The formula reproduces bytes 280 to 328 of the quotes in the committed gcp-tdx reports. It is observed behavior of Google's host, not a published specification.

The expectations are the local policy's `expected_gce_instance` (`--expect-gce-instance PROJECT_NUMBER/ZONE/INSTANCE_ID`) and, when `platform.tpm.ak_cert` passes, the instance the AK certificate names. MROWNER must equal every expectation that exists; with none, the claim is INFO.

### E.6 Modes

The mode comes from the manifest and the local policy, never from the shape of the evidence (`TdxMode::of`, `crates/verifier/src/input.rs`):

| Mode | When | Tree |
|---|---|---|
| Legacy | not gcp-tdx, or a gcp-tdx manifest without RTMR references | MRTD against the manifest; RTMR0 to RTMR3, XFAM and the TD attributes reported in `boot.tdx_mrtd`'s detail, not appraised |
| `td+vtpm` (`TdAndVtpm`) | RTMR references, and `tdx_anchor` unset or `td+vtpm` | the default: the Legacy tree plus the RTMR and MROWNER claims; the ledger needs both anchors (E.8) |
| `td` (`Td`) | RTMR references, and `tdx_anchor` `td` | the TD quote alone; the vTPM's claims corroborate |

The local policy (`LocalPolicy`, recorded as `PolicyRecord`) has `tdx_anchor` (`"td+vtpm"` or `"td"`; omitted when unset, which means the default, and an explicit null parses as unset), `tdx_host_references` (host entries in the manifest's form; omitted when empty) and `expected_gce_instance` (`{"project_number", "zone", "instance_id"}`; omitted when unset; validated when parsed). Any of them with a Legacy manifest or another platform FAILs `evidence.shape`, as do host references that do not form a valid set with the manifest's hosts and an invalid instance; the CLI refuses the flags before that (exit 3).

In `td`, the corroborating claims `platform.tpm.quote`, `platform.tpm.ak_cert`, `boot.firmware` and `boot.golden_pcrs` keep PASS and FAIL; NOT CHECKED becomes INFO with the detail `not required in a TD-anchored appraisal: <detail>`. A vTPM that fails therefore still fails a `td` verdict, while a missing Google root does not; withheld AK intermediates are an AK certificate FAIL, not missing collateral.

### E.7 Claims

Status rules, those of `boot.tdx_mrtd`: if the quote does not parse, the claim is NOT CHECKED (and `platform.tdx` FAILs); a value that differs from its reference, a non-zero RTMR3 or an all-zero reference FAILs whether or not the quote verified; a match PASSes only if the quote verified and is NOT CHECKED otherwise.

| ID | Group | Rule |
|---|---|---|
| `platform.tdx.mrowner` | P3 | E.5. Roots R-HW and R-PRB; assumption "MROWNER is set by Google's host: it names an instance only if the host is honest" |
| `boot.tdx_rtmr0` | P4 | The quote's RTMR0 equals a candidate (E.2), and the quote's TD attributes and XFAM equal that candidate's host. PASS names the host, its source (`manifest` or `local`) and the ACPI variant. With a CC event log that replays to RTMR0, a FAIL names the first part that differs: the CFV ("not the TDVF <firmware_sha384>"), a Secure Boot event or the db authority ("Secure Boot state or databases differ from the release"), the separator, or the host's events, printed as a canonical host entry labeled `unreviewed` |
| `boot.tdx_ccel` | P4 | Never required. Without a log: INFO. A log that does not parse or does not replay to RTMR0 to RTMR3: FAIL. A log that replays: PASS once the quote verified |
| `boot.tdx_rtmr1`, `boot.tdx_rtmr2` | S1 | Equal to the manifest's. A mismatch with a log lists that register's events (type, digest, description) |
| `boot.tdx_rtmr3` | S1 | Zero, and a log, if sent, has no MR index 4 event |

In the RTMR modes `boot.tdx_mrtd` names the firmware binary the reference MRTD was computed from, and the claims above appraise the registers, XFAM and the TD attributes. MRCONFIGID and MROWNERCONFIG are not checked in any mode.

### E.8 Shapes and the ledger anchor

`td+vtpm`: the Legacy shape, plus `platform.tdx.mrowner` in P3 (taken, not required; a FAIL counts), `boot.tdx_rtmr0` (required) and `boot.tdx_ccel` (taken) in P4, and `boot.tdx_rtmr1` to `boot.tdx_rtmr3` (required) in S1. P4 adds the assumptions `FIRMWARE_COMPUTED` and `RTMR0_HOSTS`; S1 adds `RTMR_PREDICTED`. The dependent claims keep "Google host trusted (vTPM host-managed)".

`td`:

| Group | Required | Taken (corroborating or optional) | Roots | Assumptions |
|---|---|---|---|---|
| P1 | `platform.tdx` | | R-HW, R-LOC | |
| P2 | `platform.tdx.report_data` (and `ledger.replay`) | `platform.tpm.quote` | R-HW | `TD_LEDGER` |
| P3 | nothing; INFO allowed | `platform.tdx.mrowner`, `platform.tpm.ak_cert` | R-HW, R-PRB | `MROWNER_HOST` |
| P4 | `boot.tdx_mrtd`, `boot.tdx_rtmr0` | `boot.firmware`, `boot.tdx_ccel` | R-HW, R-PUB | `FIRMWARE_COMPUTED`, `RTMR0_HOSTS` |
| S1 | `boot.tdx_rtmr1` to `boot.tdx_rtmr3`, `boot.release_id` | `boot.golden_pcrs` | R-HW, R-PUB | `TD_LEDGER`, `RTMR_PREDICTED` |

The claims that read the ledger (D1, W1, W2, F1, `boot.release_id`, `ledger.stage`, `channel.endpoint_key`) assume `TD_LEDGER` instead of the Google host, and F1's roots are R-LOC and R-HW. The assumption texts are in `crates/verifier/src/claim_ids.rs`: `TD_LEDGER` (REPORTDATA is written by the measured attestd of the image RTMR1 and RTMR2 identify; on Linux 6.12 any guest root process can request a quote with any REPORTDATA, so the binding holds only if guest root was never compromised before evidence time), `RTMR_PREDICTED` (the build computes the predictions; initrd, ucode and devicetree addons, which systemd-stub 257 measures only into the TPM, are excluded only because the appraised Secure Boot state shows db holds only the UKI's hash), `FIRMWARE_COMPUTED`, `RTMR0_HOSTS` (host-supplied inputs compared with reviewed recordings; the ACPI AML is not inspected; the UEFI variable store is host-backed) and `MROWNER_HOST`.

**The ledger anchor.** `td_report_data` is Bound when the quote verified and REPORTDATA equals `rd` recomputed from the caller's nonce and the replayed ledger (which binds its length and head, section 2); MatchesUnverified when it equals `rd` but the quote did not verify; Differs otherwise. The ledger is anchored, and the claims that read it can pass, when it replays, its GENESIS names gcp-tdx, and:

- Legacy: a verified PCR 8 equals the head.
- `td+vtpm`: that, and `td_report_data` is Bound. `ledger.replay`: "Ledger replays from zero to the quoted PCR 8 and to the head bound in the TDX quote's REPORTDATA".
- `td`: `td_report_data` is Bound, and no verified PCR 8 differs from the head; a differing one FAILs `ledger.replay` ("the vTPM contradicts the TD-bound ledger"). `ledger.replay`: "Ledger replays from zero to the head bound in the TDX quote's REPORTDATA".

MatchesUnverified leaves the ledger unanchored (NOT CHECKED), so missing Intel collateral makes the verdict NOT_READY and no claim that reads the ledger PASS. A `td` PASS needs PASS of `platform.tdx`, `platform.tdx.report_data`, `ledger.replay`, `boot.tdx_mrtd`, `boot.tdx_rtmr0` to `boot.tdx_rtmr3`, `boot.release_id` and the freshness, channel, access and deployment claims, and no FAIL anywhere, the vTPM's claims included.

### E.9 Not proven

The Legacy list is the gcp-tdx list of section 7. `td+vtpm` replaces its items on RTMRs and instance identity by: RTMR0's host-supplied TD HOB, ACPI tables and boot variables beyond equality with recorded digests (the ACPI AML is not inspected); that MROWNER's instance identity is genuine (Google's host sets it; it equals the AK certificate's); Google's signed launch endorsement (MRTD and the CFV are computed from Google's published binary); and how the RTMR reference values were obtained. `td` lists instead:

- (a) that earlier ledger events were not rewritten: the ledger is bound by REPORTDATA at evidence time, not by an extend-only register (RTMR3 needs Linux 6.16 or later), and on Linux 6.12 any guest root process can request a quote with any REPORTDATA;
- (b) that this ledger is the first of the boot: `boot_id` is attestd's random value, and the vTPM PCR 8 start check is not relied on;
- (c) that the TD runs on Google Cloud, or which instance: MROWNER is host-set, and Google's TDVF and its host inputs can be reproduced on other TDX hardware;
- (d) host-supplied inputs beyond digest equality: RTMR0's TD HOB, ACPI tables and boot variables, the TD attributes and XFAM, and the host-backed UEFI variable store;
- (e) Google's signed launch endorsement;
- (f) measurements that exist only in the vTPM: the PCR 11 boot phases (systemd-pcrphase `ready`), the PCR 12 and 13 addon events, and PCR 9;
- (g) how the RTMR reference values were obtained;
- (h) attacks that extract Intel attestation keys: a TD-anchored appraisal has no second root.

`td` is independent of the vTPM in trust, not in availability: attestd still opens the vTPM, requires PCR 8 to be zero and extends it, `rd` hashes the AK public key, and the bundle's `tpm` section stays required.

## Out of scope

v0 does not have, and does not claim:

- **A ledger in RTMR3.** On gcp-tdx the ledger stays in the vTPM's PCR 8, because the image's kernel (Linux 6.12) cannot extend RTMRs from user space; Linux 6.16 can. An extend-only, CPU-protected ledger would need that kernel.
- **Self-hosted SEV-SNP.** A machine without a cloud provider, with a launch measurement of the kernel, initrd and command line, the owner's registration as instance identity, and possibly an SVSM vTPM.
- **A signed firmware endorsement.** The verifier checks neither Google's signed launch endorsement of the SNP firmware nor its MRTD endorsement; MRTD and the CFV are computed from Google's published binary, and PCR 0 is a first-boot recording.
- **A launch gate.** The agent starts when its sandbox is created; READBACK is taken after it starts, so that the policy was in force before the agent's first instruction is not proven. This needs an upstream capability ([reference/openshell-capabilities.md](reference/openshell-capabilities.md), C1).
- Google Cloud provenance on gcp-tdx without the vTPM, and real-hardware runs in other regions and on machine types other than `n2d-standard-4`, `c3-standard-4` and `c3-standard-8`.
