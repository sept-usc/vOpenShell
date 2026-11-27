# vOpenShell architecture

This file describes vOpenShell v0 as it is built: the components and what each may do, one boot from start to CLOSED, how evidence is bound, the closing step, the policy check, how the verifier reaches its verdict, and where the code is. The formats and normative rules are in [docs/design.md](docs/design.md).

## 1. Scope

- **Platforms:** `gcp-snp`, Google Cloud N2D confidential VMs with AMD SEV-SNP, and `gcp-tdx`, Google Cloud C3 confidential VMs with Intel TDX. Both run the same appliance, each built as its own image (gcp-tdx's adds one attestd drop-in, so the release IDs and golden PCRs differ), keep the ledger in the same Google vTPM, and their evidence differs only in the hardware report: an SNP report or a TD quote (on gcp-tdx with the TD's CC event log when the client asks for it). Google's vTPM, which runs on Google's host outside the TEE, is trusted by assumption on both, and every result says so. The one exception is a gcp-tdx appraisal in the `td` anchor, which a release with RTMR references allows: it rests on the Intel-signed TD quote alone, and its result lists what that does not prove (section 4). A `mock` platform with a software signer runs the same code locally for tests and proves nothing about hardware.
- **Runtime:** upstream OpenShell at commit `8719fc9f37a93dd96435cf6753ae53c8ee8809e6`, with one patch to its supervisor ([receiver binding](third_party/openshell-patches/README.md)). Everything else vOpenShell adds runs beside it.
- **Access modes:** `restricted` (every agent call and session carries the signature of a caller key the deployment lists; the owner key may call only if it is listed) and `public` (no call signature), fixed at boot.
- **Deployment:** exactly one per boot. One owner-signed request admits one sandbox (one workload container and its OpenShell supervisor) from one image, uploaded as a `docker save` tar. The sandbox has 1 to 8 routes that callers reach through the endpoint, each of which may also accept WebSocket sessions, and at most one provider, attached to it. The deployment closes automatically: a closing step destroys the OpenShell admin identity, and the ledger records CLOSED. This release has exactly one deployment per boot and runs no middleware inside the CVM.
- **Lifetime:** state lives in memory for that boot; a restart is a new boot with a new ledger, new keys and no agent.

## 2. Components and trust boundaries

```mermaid
flowchart LR
  subgraph OFF["Verifying party's machine"]
    CLI["vopenshell CLI"]
    CL["client: TLS, nonce, collateral,<br/>deploy, call, ~/.vopenshell"]
    VER["verifier: pure appraisal"]
  end
  subgraph CVM["Confidential VM: measured, read-only image"]
    EP["endpoint :443<br/>user vopenshell-endpoint"]
    AT["attestd<br/>ledger in PCR 8, evidence"]
    CT["controller (root)<br/>runs until CLOSED"]
    GW["openshell-gateway<br/>127.0.0.1:17670"]
    DK["dockerd 29"]
    SUP["supervisor container<br/>policy, egress proxy, host network"]
    WL["workload container<br/>the agent, network none"]
  end
  TPM["Google vTPM<br/>(host-managed)"]
  SP["TEE: AMD secure processor (gcp-snp)<br/>or TDX module and Intel QE (gcp-tdx)"]
  CLI --> CL --> VER
  CL -->|"TLS"| EP
  EP -->|"attestd.sock"| AT
  EP -->|"controller.sock"| CT
  CT -->|"attestd.sock"| AT
  CT -->|"openshell CLI, mTLS"| GW
  CT -->|"docker load"| DK
  EP -->|"service route (HTTP)"| GW
  GW --> DK --> SUP
  DK --> WL
  AT -->|"extend PCR 8, quote"| TPM
  AT -->|"SNP report or TD quote"| SP
```

Outside the CVM, only the TEE hardware (AMD's on gcp-snp; on gcp-tdx Intel's CPU and TDX module, and Intel's quoting enclave (QE), which runs on the host and whose identity Intel's collateral pins) and, by assumption, Google's vTPM and the host behind it are trusted (in gcp-tdx's `td` anchor the vTPM only corroborates). The network, storage, instance metadata and the agent are not.

| Component | Runs as | Holds | Accepts | Lifetime |
|---|---|---|---|---|
| `vopenshell-attestd` | root, no network listener | the ledger and PCR 8; the TPM and the TEE's report interface (`/dev/sev-guest` on gcp-snp, configfs-tsm on gcp-tdx); on gcp-tdx the TD's CC event log, read once at start; one writer token per service | `/run/vopenshell/attestd.sock`, at most 32 connections, 8 of them kept for uid 0 (the controller and the fault unit); each token only from its service's uid (`SO_PEERCRED`); appends authorized by event kind, writer, phase and the ledger rules | whole boot |
| `vopenshell-guest endpoint` | `vopenshell-endpoint`, only `CAP_NET_BIND_SERVICE`; the PKI, the controller's token, Docker and the gateway's state are inaccessible to it | the per-boot TLS key (ECDSA P-256, in memory) | TCP 443 from anyone | whole boot |
| `vopenshell-guest controller` | root, not dumpable, no core dumps, memory locked best-effort | the gateway PKI: the CA key only while signing; the provisioning client identity (certificate valid 24 h), on disk until GATEWAY_READY and from ADMIT to the closing step, otherwise only in memory, destroyed by the closing step | `/run/vopenshell/controller.sock`, from the endpoint's uid only | until CLOSED (or a FAULT) |
| `openshell-gateway` | root (upstream, unmodified) | its server key, JWT key and database in `/var/lib/openshell` (tmpfs) | mTLS on `127.0.0.1:17670`, health on `127.0.0.1:17671` | whole boot, never restarted |
| dockerd, containerd | root | images and containers in a 4 GiB tmpfs (one image tar of at most 1 GiB; an image that does not fit the tmpfs FAULTs the boot) | the Docker socket (root only) | whole boot |
| supervisor container | upstream image `openshell/supervisor:vos1`, pinned by ID, host network | the loaded policy, the provider credentials, the egress proxy | the gateway session | from sandbox creation to the end of the boot |
| workload container | the agent image, network `none`, no capabilities | nothing of vOpenShell's | nothing from outside except its routes through the gateway | from sandbox creation to the end of the boot |
| `vopenshell-fault@` | root, oneshot | nothing | started by any critical unit's `OnFailure=` | appends FAULT while attestd runs, powers off |

The firewall (nftables) accepts inbound only TCP 443, DHCP replies, loopback, ICMP errors and replies to the CVM's own connections, and forwards nothing; outbound is open, because the supervisor carries the agent's egress under its policy, and systemd-resolved asks the DHCP-named DNS server. Docker runs without iptables or IP forwarding. There is no SSH, getty or guest agent, journald keeps logs in memory, and the VM has no service account.

The endpoint is the only network-facing process, and it holds the TLS key because it terminates TLS. It cannot read Docker, the gateway's files or the PKI, and it cannot forge the `live` record: attestd reads `live` itself. attestd, the endpoint, the controller and the gateway run with `OOMScoreAdjust=-900` (containerd keeps -999, Docker -500): when memory runs out, the kernel's OOM killer ends a workload process, which costs only the workload, before one of these units, whose loss is a FAULT.

## 3. One boot, start to CLOSED

Every step appends one ledger event before the next starts. attestd checks each append by kind, writer and phase, and against the ledger rules (`vopenshell_protocol::LedgerTracker`, the same code the verifier replays the ledger with; [design section 2](docs/design.md#2-ledger)). The ledger is linear: `GENESIS, OWNER_KEY, ENDPOINT_KEY, GATEWAY_READY, ADMIT, IMAGE, READBACK, CLOSED`, with FAULT possible after GENESIS. After CLOSED it accepts only FAULT.

1. **Firmware and UKI.** Google's firmware boots the unified kernel image (UKI) directly, with no GRUB, under Secure Boot. The UKI is unsigned: the Secure Boot db holds its Authenticode SHA-256 and nothing else, so the firmware starts this UKI and refuses any other EFI program; nobody has the private keys of the PK and KEK, so nothing in the VM can change db or dbx ([Secure Boot databases](platforms/gcp-snp/appliance/secureboot/README.md)). The firmware is measured into PCR 0; the UKI into PCR 4 on gcp-snp, and on gcp-tdx into PCR 2 with the GPT (Google's TDX firmware logs both there; its PCR 4 is a constant, as PCR 2 is on gcp-snp); the Secure Boot state, the four databases and the db entry that admitted the UKI into PCR 7. So on gcp-tdx the firmware check `boot.firmware` ("Firmware PCRs 0 and 2") covers the UKI too. systemd-stub measures the UKI's sections, including the kernel command line with the dm-verity root hash (the release ID), into PCR 11. The read-only root file system is checked block by block against that hash. On gcp-tdx the TDX module also measures the initial TD, Google's firmware, into MRTD, and the firmware extends the TD's runtime registers, which the TD quote carries too: RTMR0 its configuration volume, the Secure Boot variables, the host's TD HOB, ACPI tables and boot variables, and the db entry that admitted the UKI; RTMR1 the GPT, the UKI's Authenticode SHA-384 and ExitBootServices; RTMR2 systemd-stub's measurements of the UKI's sections, the command line among them. RTMR3 stays zero. A gcp-tdx release built by `scripts/build-image.sh` carries RTMR references: MRTD and the configuration volume's digest computed from Google's published firmware binary, RTMR1, RTMR2 and RTMR0's Secure Boot events predicted from the build, and RTMR0's host inputs as reviewed recordings per machine type ([design E](docs/design.md#e-gcp-tdx-rtmr-appraisal-normative)). The verifier compares the quote's registers with them; for a manifest without them it compares MRTD with a recorded value and shows RTMR0 to RTMR3 without appraising them. PCR 0 differs between N2D and C3, so each platform has its own golden PCRs.
2. **GENESIS.** attestd reads the pinned supervisor image ID from the image's measured image list, waits for `systemd-pcrphase` to reach `ready` (so PCR 11 is final), requires PCR 8 to be zero, and records the boot ID, the platform and the release ID.
3. **OWNER_KEY.** attestd reads the owner's Ed25519 public key and the access mode from instance metadata (`vopenshell-owner-key`, `vopenshell-access`) and records them, before any deployment exists; a missing or invalid value stops attestd, and the VM powers off. Metadata is untrusted: the verifier compares the recorded key and mode with the ones the verifying party expects.
4. **ENDPOINT_KEY.** The endpoint generates its TLS key, binds port 443 and records the SHA-256 of its public key (SPKI).
5. **GATEWAY_READY.** The controller generates the gateway PKI (section 5), writes `gateway.toml` (the file the release manifest pins), starts the gateway, waits for it, turns agent policy proposals off with manual approval, imports the provider profiles shipped in the image, and records the gateway version, the hash of `gateway.toml`, that the CA key is gone, and the provisioning certificate's hash and `notAfter`. It then shreds the on-disk copies of the provisioning identity; the identity stays in its memory.
6. **The deployment.** The owner's client verifies the machine at stage pre-deploy and, on the same TLS connection, sends one request signed with the owner key: the boot ID, the access mode, the caller keys (restricted mode: 1 to 32, everyone who may call, the owner key only if listed), the image source (a tar's hash and size), the providers and the sandbox (name, policy YAML, command, environment, routes with their port, WebSocket setting and body and session limits, and the owner's declaration whether callers get a terminal). Secrets (provider credentials) travel in a header and are never recorded.
   1. **Before ADMIT.** Before reading the body, the endpoint runs the shared pre-ADMIT check: owner signature, boot, access mode, that the ledger is at GATEWAY_READY, the provisioning certificate's lifetime, the credentials (names, number and values), the limits upstream's `sandbox create` puts on the environment and command, and the policy rules (section 6). The controller runs it again and then, in this order: checks the provider against the profiles it imported at boot; checks the policy with the providers' profile rules composed in (section 6); asks the endpoint for the image. The endpoint streams the upload ([design section 4](docs/design.md#4-image-sources)). The controller receives the tar into a file that is unlinked as soon as it is created, hashing it as it arrives, and checks it against the signed hash. It does not otherwise read the image. A refusal up to here records nothing, and deploy reopens.
   2. **ADMIT.** The controller records the request and its signature before using either.
   3. **IMAGE.** `docker load` reads the hashed file; the OpenShell runtime images must keep their tags and IDs. The controller records the image ID and repo digests.
   4. **The sandbox.** The controller creates the providers (their credentials go only to OpenShell's store), then the sandbox from its immutable `sha256:` image ID with its admitted policy, every provider attached and its routes (`--expose` for the default route, `openshell service expose` for each named one), and waits until OpenShell reports it ready with the configuration accepted.
   5. **READBACK.** What the running system reports: OpenShell's admission tuple (state, policy version and hash, revisions), the effective policy, the sandbox settings, the workload container's configuration (network mode, capabilities, privileges, namespaces, devices, mounts, image), the workload and supervisor container IDs and the supervisor image, the routes as OpenShell lists them (`openshell service list`) and, when the policy includes the working directory, the workspace root the supervisor runs with; also the global proposal settings and attestd's `live` record, whose containers must be exactly the sandbox's workload and supervisor.
   6. **CLOSED.** The closing step (section 5) runs, the controller records CLOSED, removes its socket and exits.

Any failure after ADMIT appends FAULT with a fixed reason naming the step and stops the deployment; on the appliance a FAULT powers the VM off. There is no rollback. The checks before ADMIT cover the request; the controller does not read the image. What can therefore still FAULT the boot after ADMIT:

- what only the running services decide, such as whether the agent becomes Ready (an agent program that exits at once puts the sandbox in phase Error);
- the state of the machine while the deployment runs: storage or memory used up, the provisioning certificate's `notAfter` passing (each of the controller's CLI calls opens a new connection, which the gateway then refuses), a change in OpenShell's state between READBACK and the closing step's re-read, a failed probe, and errors of Docker, OpenShell or attestd;
- everything about the image: whether it fits Docker's storage, whether Docker can unpack it, whether OpenShell accepts its identity, workspace and volumes, and a health check it declares.

A critical unit that fails at any time also appends FAULT and powers the machine off; if attestd itself failed, or the failure came before attestd started, nothing can be appended, and the machine still powers off. The ledger is public, so a FAULT carries no error text: only its writer and the failed step (`deploy failed at step <step>`, `boot failed at step <step>`, `controller session failed`) or, from the fault unit, the failed unit (`unit failed: <unit>`). The owner gets the detailed, redacted error in the deploy response.

**Serving.** Once CLOSED is recorded, the sandbox serves its declared routes: `/agent/<sandbox>/<path>` for the default route and `/agent/<sandbox>--<route>/<path>` for a named one. Nothing is served before CLOSED. The endpoint matches the route byte for byte against the admitted routes (anything else is 404 before the body is read), removes the prefix and forwards the request to OpenShell's loopback service route with `Host: default--<sandbox>[--<route>].openshell.localhost`. In restricted mode every agent request must carry the signature of an effective caller, a key the deployment lists, named in `x-vos-key` (absent: the owner key, accepted only if listed). The owner key has no call right of its own. The signature (call signature v2) covers whether the request is a call or a WebSocket upgrade, the method, the request target as sent (so the route), the declared body length and SHA-256, a nonce, a timestamp within ±300 s of the guest clock and the endpoint's TLS key. It is verified before the body is read; a body of at most 4 MiB is then read whole and must match before anything is forwarded, and a larger one is forwarded as it arrives with its last frame held back until its hash matches, so the agent sees an incomplete request otherwise. Each (key, signature) is accepted at most once per boot, and each key may use at most an eighth of the replay cache. In public mode requests are open: the endpoint reads no signature, the client sends none (the owner key is not used), and every request counts for its client IP. The endpoint strips inbound `x-vos-*` headers and every header whose name contains `_`, and in restricted mode passes the verified key to the agent in `x-vos-caller` (on a call also the signed body hash, `x-vos-body-sha256`). Responses stream back as the agent sends them, coalesced to at most 64 KiB or 50 ms, and a call ends after 3600 s. A route declared with `websocket` also takes WebSocket upgrades: after the agent's 101 the endpoint relays the session's bytes both ways for at most 4 hours (900 s idle), and the session is authorized once, by the signature of a listed caller key on its upgrade. Activity slots bound what callers hold at once (24 calls and sessions; 16 per caller key; 8 public requests per client IP; 12 WebSocket sessions), and each caller holds at most 16 MiB of the 240 MiB of body memory for agent traffic. Every caller is treated alike: the owner key, when listed, is one caller key with the same quotas, and the owner has no reserve. A watcher polls attestd every 2 s; after a FAULT nothing is served (503), and calls and sessions in progress end. [Design appendix D](docs/design.md#d-calls-streaming-sessions-and-landlock-path-rules-normative) has every rule and limit.

## 4. Evidence and how it is bound

**The ledger.** Each event's digest is `SHA-256("vopenshell.ev.v1\0" ‖ u64be(seq) ‖ lp(kind) ‖ lp(canonical JSON body))`, extended into PCR 8. PCR 8 can only be extended, never written, so a compromise later in the boot can add events but not change earlier ones. A ledger holds at most 9 events and 3 MiB of bodies (FAULT exempt), and every kind has a size cap that a valid request always fits, so an admitted deployment never runs out of ledger space.

**`live`.** For every evidence request and for READBACK, attestd reads the containers (on the appliance, every container on the host: ID, name, image, running state, start time, restart count) and the systemd InvocationIDs of dockerd, the gateway and the endpoint. It classifies each container from the ledger, default-deny: a workload or supervisor by OpenShell's labels naming the admitted sandbox, and a supervisor only if it runs the pinned supervisor image. The workload shows its image ID only if it is IMAGE's. Any other container is `unknown` and shows no image ID; the verifier fails it and READBACK refuses it. `live` is not in the ledger; its hash is bound into each evidence instance. After CLOSED, evidence-time `live` must equal READBACK's exactly.

**One request, two signed objects.** For a nonce from the client, attestd computes

```text
rd = SHA-512("vopenshell.rd.v1\0" ‖ lp(nonce) ‖ boot_id ‖ SHA-256(AK public) ‖ SHA-256(endpoint SPKI)
             ‖ SHA-256(live) ‖ u64be(ledger length) ‖ ledger head)
qd = SHA-256("vopenshell.qd.v1\0" ‖ rd ‖ SHA-256(hardware report))
```

On gcp-snp it requests the SNP report with `REPORT_DATA = rd` at VMPL 0; on gcp-tdx a TD quote with `REPORTDATA = rd` through the kernel's configfs-tsm interface (`/sys/kernel/config/tsm/report`). The hardware report in `qd` is the SNP report, or the exact TD quote attestd returns (the configfs `outblob` without its zero padding, signature data and PCK chain included). Then it requests a vTPM quote over PCRs 0, 2, 4, 7, 8, 11, 12 and 13 with qualifying data `qd`. The bundle carries both, the AK certificate, the PCR values, the ledger, `live` and `rd`; it has an `snp` section on gcp-snp and a `tdx` section on gcp-tdx, never both. On gcp-tdx, attestd also reads the TD's CC event log (the firmware's log of every RTMR extension) once at start and adds it to the `tdx` section (`ccel_b64`, at most 256 KiB); the endpoint removes it unless the client's evidence request sets `include_ccel`, which the client does exactly for a manifest with RTMR references. Neither `rd` nor `qd` covers the log: the verifier accepts it only if it replays to the quote's RTMRs, and no claim needs it to pass.

**What links the hardware report to the vTPM quote.** Measured guest code does: attestd puts the AK and the report into `rd` and `qd`. The hardware does not bind Google's vTPM to the SNP report or the TD quote, and a malicious host could run other guest code. On `gcp-snp` and `gcp-tdx` this link therefore rests on the same assumption as the PCRs, an honest Google host. Within that assumption, genuine parts of two different real VMs must not combine into a passing result: `tests/gcp/cross-vm.sh` splices, offline, the reports, quotes and AKs of two VMs, and presents one VM's evidence on the other's TLS connection and for the other's nonce; every combination must fail.

**gcp-tdx: the two anchors.** With a release that carries RTMR references, the verifier has a second way to anchor the ledger. REPORTDATA already holds `rd`, which binds the ledger's length and head; once the TD quote verifies, that binding is Intel-signed. In the default anchor, `td+vtpm`, the ledger must replay both to the verified PCR 8 and to the head REPORTDATA binds, and the vTPM claims stay required next to the RTMR claims, so image identity holds if either Intel's quote or Google's vTPM is sound. In the `td` anchor (`--tdx-anchor td`), REPORTDATA alone anchors the ledger and the RTMRs and MRTD alone identify the image; the vTPM's claims only corroborate (a FAIL stays a FAIL, a NOT CHECKED becomes INFO), and a verified PCR 8 that differs from the head FAILs. The binding then holds at evidence time only: on Linux 6.12 any guest root process can request a quote with any REPORTDATA, so `td` does not show that earlier events were not rewritten, nor that the VM runs on Google Cloud (MROWNER is host-set, and Google's firmware and host inputs can be reproduced on other TDX hardware). The appraisal's not-proven list states these limits. `td` still needs a working vTPM: attestd requires it, `rd` hashes the AK, and the bundle's `tpm` section stays required.

**The channel.** The client records the TLS key of the connection it actually has and requires it to equal ENDPOINT_KEY. A relay that terminates TLS and forwards a genuine endpoint's evidence therefore fails; a relay that only forwards bytes passes, because the session still ends inside the CVM (both are tested in `tests/e2e-local/run.sh` and `tests/gcp/run.sh`). The client then sends the deploy request or agent calls on that same verified connection, or reconnects pinned to that key.

## 5. The closing step

OpenShell has no single-deployment mode, so vOpenShell holds the only administrative credential around it, uses it only for the deployment the ledger has admitted, and destroys it once the deployment is read back. The verifier checks the result in `deploy.closed`.

- **Own PKI.** The controller generates a per-boot CA, a server certificate with EKU serverAuth only (SANs `127.0.0.1` and `localhost`) and one provisioning client certificate with EKU clientAuth only, valid for 24 hours from issue. The CA key exists only while signing. Upstream's certificate generator is not used, because its server certificate has no EKU and could act as a client certificate. GATEWAY_READY records the provisioning certificate's hash and `notAfter`; a request is refused before ADMIT once `notAfter` has passed, and a deployment still running then FAULTs, because each of the controller's admin calls opens a new connection. At the pinned commit the gateway refuses the certificate after `notAfter` when a TLS connection is established; both checks rely on the guest clock, which the host influences. The gateway checks the certificate only then: it keeps the authenticated identity for the connection and authorizes every later RPC on it without an expiry check, so an admin connection opened before `notAfter` can keep working after it. The guest's ignored test `real_gateway_admin_connection_across_not_after` shows this against the pinned gateway: on one HTTP/2 connection authenticated before `notAfter`, `ListSandboxes` and a write of a global setting still succeed after `notAfter`, while a new connection with the same certificate is refused (TLS alert `CertificateExpired`). `notAfter` therefore bounds new admin connections, not admin access as such.
- **Where the identity lives.** From GATEWAY_READY on, the provisioning identity exists only in the controller's memory: the process is not dumpable (`PR_SET_DUMPABLE` 0, unit `LimitCORE=0`) and locks its memory best-effort. After ADMIT the controller writes a private CLI home holding the identity to a root-only directory, and uses it only for the admitted deployment.
- **The closing step**, after READBACK:
  1. Re-read the sandbox (admission tuple, effective-policy hash, settings hash, service-route hash) and the global settings; both must equal READBACK's.
  2. Positive controls: the identity can call an administrative RPC through the CLI, and the gateway's TLS layer accepts it. Without them the probes below could pass for the wrong reason.
  3. Destroy every copy of the identity: the on-disk key and certificate files (shredded after GATEWAY_READY, checked again), the contents of the CLI home, and the identity in memory.
  4. Probe the gateway: an administrative RPC over a CA-verified TLS connection without a client certificate must return the gRPC status `Unauthenticated`, and the server certificate must be refused as a client certificate (by the CLI and by a direct TLS probe). A local CLI failure never counts as a refusal.

  Only then does the controller record CLOSED, which lists exactly what was destroyed and both probe results, the re-read sandbox state and the hash of the global settings. It then closes its socket and exits. `/v1/deploy` stays closed for the rest of the boot. The closing step destroys the controller's copy of the identity but does not close admin connections that are already open. Each of the controller's own CLI calls ends its connection when it returns, so none of them outlives CLOSED. A connection opened with a copy made before CLOSED, which needs a root compromise of the CVM, would stay usable; the guarantee below states this.
- **What remains.** Supervisors keep working: they authenticate to the gateway with bearer JWTs over server-authenticated TLS. Agent policy proposals stay off.

What CLOSED guarantees (assumption `CLOSED`; the verifier shows the text with `deploy.closed`):

> After CLOSED no admin credential exists, provided no root compromise of the CVM occurred before CLOSED; a credential copied before CLOSED can open new admin connections until the provisioning certificate's notAfter (by the guest clock, which the host influences); pinned OpenShell checks the client certificate's validity only when a TLS connection is established and keeps the authenticated identity for that connection, so an admin connection opened before notAfter can keep working after it (notAfter is no cutoff for admin access).

The closing step rests on the kernel, Docker, OpenShell and vOpenShell having no exploitable bugs (assumption `CLOSE_TCB`); the verifier lists this with every result.

## 6. From the signed policy to the effective policy

The owner signs the sandbox's OpenShell policy YAML into ADMIT. The controller passes exactly those bytes to `openshell sandbox create --policy`; upstream's CLI parses them, the gateway canonicalizes the result, and the supervisor loads it. READBACK records OpenShell's admission tuple and the effective policy as `openshell sandbox get` reports it.

The verifier closes this loop (claim `policy.effective`), with the model and rules in `crates/policy-check`. It parses the ADMIT YAML with upstream's own authored-schema parser (vendored unmodified in [`third_party/openshell-policy-schema`](third_party/openshell-policy-schema/README.md)), applies the conversion upstream performs at the pinned commit, and requires the effective policy to equal the result, except for two additions upstream makes, which it lists:

- **Baseline paths.** When the sandbox is networked (network rules, or an attached provider that adds a rule), the supervisor appends the baseline paths that exist in its own container and are not listed yet (read-only `/usr`, `/lib`, `/etc`, `/app`, `/var/log`, `/proc`, `/dev/urandom`; read-write `/tmp`, `/dev/null`).
- **Provider rules.** Each attached provider whose type has a profile adds the profile's network rule under the key `_provider_<sanitized name>`; a profile without endpoints (the stock `aws`, `aws-bedrock` and `google-cloud`) adds an empty rule, which still makes the sandbox networked. The deploy rules refuse providers whose keys would collide, so upstream adds no suffix, and each such rule must belong to exactly one provider. The rule's content comes from the provider profiles in the release image; the claim shows each rule in full but does not check it against the profile.

Any other difference fails. The comparison covers the policy as OpenShell renders it in its authored schema; runtime fields upstream derives itself and does not render (for example, which endpoints carry provider credentials) are outside it. The conversion model is checked against upstream's own output: `scripts/gen-policy-vectors.sh` runs upstream's code at the pinned commit on the example policies, synthetic cases and upstream's own example policies, and the tests of `crates/policy-check` compare. Policies that use MCP endpoints or `tool` or `params` matchers are outside the modeled conversion; the client refuses to deploy them and the verifier fails them.

The same crate holds the rules for the sandbox inside the CVM, which the client checks before signing, the endpoint and the controller check before ADMIT, and the verifier checks again:

- `network_middlewares` must be absent or empty, because vOpenShell runs no network middleware, neither a registered one nor upstream's built-in `openshell/regex`;
- no endpoint host may reach the CVM itself: OpenShell's gateway aliases (`host.openshell.internal`, `host.docker.internal`, `host.containers.internal`, which upstream maps to the gateway's loopback address, where the sandbox's service routes listen), `localhost` and `*.localhost`, host patterns that match them, and loopback, unspecified or link-local IP literals;
- every endpoint names a host (upstream matches a hostless endpoint against every host name, and dials the gateway for an alias before it applies `allowed_ips`), written as an IP literal or plain DNS labels with an optional first label `*` or `**`: upstream reads `?`, `[...]`, `{a,b}`, `\` escapes and other `*` placements as glob syntax, so such hosts are refused;
- no `allowed_ips` entry may overlap 127.0.0.0/8, 169.254.0.0/16, 0.0.0.0/8, `::1`, `::` or fe80::/10;
- `tls: skip` may not be combined with request checks, because OpenShell relays such a tunnel as raw bytes and checks nothing in it;
- the policy must pass the refusals of upstream's `sandbox create` and of the supervisor's policy load that depend only on the policy, ported from the pinned commit (`crates/policy-check/src/upstream`): the CLI's conversion, the gateway's size limits, `validate_sandbox_policy` (process identity, filesystem paths, endpoints, L7 rules), endpoint ambiguity and the supervisor's L7 validation; `credential_binding` and `credential_signing` are refused, because upstream validates them against provider records;
- the Landlock path rules, so that the filesystem access Landlock grants never exceeds what the policy text and the listed additions show: `landlock.compatibility: hard_requirement` (with `best_effort` a sandbox can start without its filesystem rules); absolute, normalized paths; nothing beneath `/proc` or `/sys`, and beneath `/dev` only `/dev/null`, `/dev/zero`, `/dev/full`, `/dev/random`, `/dev/urandom`, `/dev/tty`, `/dev/pts` and `/dev/shm`; nothing at or beneath `/.openshell`, the supervisor CA directory or `/etc/mtab` (Docker replaces it with a link to `/proc/mounts` when it creates the container); no read-write `/`; and no read-only path at or beneath a read-write path and no path strictly beneath one, upstream's baseline additions of a networked sandbox and the working directory included ([design D.11](docs/design.md#d11-landlock-path-rules));
- the checks' own work is bounded, because the controller runs them before ADMIT: a policy with more than 1024 endpoints (provider rules included), an endpoint host of more than 512 bytes, 128 labels or 8 `**` labels, an endpoint path of more than 1024 bytes, or pattern overlaps that take more than 16 Mi search steps is refused. These limits are vOpenShell's, not upstream's, and far above real policies.

Nothing checks the image before ADMIT: a symbolic link in it can make a listed path lead elsewhere, so against a malicious image the filesystem rules are no guarantee, and `policy.landlock` states this as an assumption. The verifier checks the working directory from READBACK. A further check needs the providers, so only the controller makes it, still before ADMIT (section 3). The controller composes the policy with the network rules of the attached providers, from the profiles imported at boot, as upstream's gateway does at `sandbox create`, then runs upstream's checks of the composed policy: an endpoint that a provider's credentialed endpoint covers must be inspected at L7 or set `allow_uninspected_credentials`, no endpoint may be ambiguous with a provider's (for example a rule for `api.github.com:443` whose `enforcement` differs from the `github` profile's), signing endpoints need a provider with AWS credentials, and `validate_sandbox_policy` and the supervisor's L7 validation apply to the provider rules too. The endpoints the provider rules add must keep away from the CVM like the policy's own; a provider host may use glob syntax only when its last label is a plain, non-numeric label other than `internal` and `localhost`, so that no name it matches can be one of the CVM's.

A host name whose DNS answer is such an address cannot be detected statically; upstream's supervisor refuses loopback, unspecified and link-local resolved addresses for every policy host.

`--expect-policy FILE` compares the verifying party's YAML with the bytes in ADMIT. Together with `policy.effective`, a PASS therefore means: the policy OpenShell reports for the sandbox is the policy you expect, plus the listed additions. That OpenShell enforces it inside the agent process is not proven: the verifier sees what OpenShell reports, not the supervisor's enforcement, and the policy hash is reported by OpenShell, not recomputed.

## 7. The verifier and the client

**Verifier** (`crates/verifier`, pure: no network, files or clock). `appraise()` runs in this order and fails closed:

1. Bundle shape; the manifest's platform equals the evidence's; mock evidence is refused unless the caller allows it.
2. Ledger replay from zero: sequence numbers, event digests, phase order, typed bodies, size caps, and every rule of `LedgerTracker` (ADMIT bound to the boot, the access mode and the owner key; IMAGE and READBACK bound to ADMIT; CLOSED's re-read equal to READBACK; the `live` record of READBACK).
3. `rd` recomputed from the caller's own nonce and the replayed ledger, never from the bundle's echo.
4. Platform: on gcp-snp the SNP report (VCEK → ASK → ARK, debug off, VMPL 0, TCB floor, `REPORT_DATA = rd`); on gcp-tdx the TD quote (format version 4 parsed strictly; the PCK certificate in the quote → PCK Platform or Processor CA → the pinned Intel SGX Root CA, never a root carried in the quote; Intel's root CA and PCK revocation lists; the PCK key's signature over the quoting enclave's report and that report's binding of the attestation key; the attestation key's signature over the quote; Intel's QE identity and TCB info, each signed over its exact JSON bytes, with the platform, the TDX module and the QE `UpToDate` and a `tcbEvaluationDataNumber` at least the manifest's and the caller's minimum; TD attributes with debug off; `REPORTDATA = rd`; MRTD equal to the manifest's; with RTMR references also RTMR0 a candidate of the template with that host's TD attributes and XFAM, RTMR1 and RTMR2 equal to the manifest's, RTMR3 zero, MROWNER naming every expected instance, and the CC event log, if sent, replaying to RTMR0 to RTMR3). Then, on both, the AK certificate chain to Google's root; quote signature, `qd` and PCR digest; golden PCRs and release ID equal the manifest's (in gcp-tdx's `td` anchor, the vTPM's results only corroborate).
5. Only if the ledger is anchored (it replays to the quoted, verified PCR 8; on gcp-tdx with RTMR references, also, or in the `td` anchor only, to the head the verified REPORTDATA binds): owner key, access mode and callers, stage, ADMIT's signature and digest, IMAGE, READBACK (admission, settings, supervisor image, effective policy, workload confinement, routes), CLOSED, and `live` equal to READBACK's with every container accounted for. An internally consistent but unanchored ledger proves nothing, so these become NOT CHECKED rather than PASS.
6. The claim tree (version 4): P1 genuine TEE, P2 same boot, P3 machine identity, P4 firmware, S1 system image, D1 deployment, W1 workload, W2 closed, F1 fresh, each with its checks, roots and assumptions, then the list of what a PASS does not prove. D1 holds `ledger.owner_key`, `access.mode`, `access.callers` and `deploy.admit`; W1 the eight workload checks `deploy.image`, `policy.readback`, `policy.effective`, `policy.landlock`, `workload.confined`, `workload.resources`, `workload.live` and `routes.exposed`; W2 `ledger.stage`, `gateway.ready`, `deploy.closed` and `live.matches_readback`. On gcp-tdx with RTMR references, P3 adds `platform.tdx.mrowner`, P4 `boot.tdx_rtmr0` and `boot.tdx_ccel`, and S1 `boot.tdx_rtmr1` to `boot.tdx_rtmr3`. Every check occurs once, so ids are unqualified. Claims are placed by position, never dropped by id; an id that occurs twice is a FAIL (`tree.unique_ids`), so a second claim cannot hide behind the first one's PASS. When an admitted route accepts WebSocket sessions, `access.mode` also says how a session is authorized, and the not-proven list adds what happens inside one.

Stage `pre-deploy` requires GATEWAY_READY last, and evidence-time `live` with no container at all and every critical unit running (`live.predeploy`), so an unknown container started before the deployment fails it. Expectations about the deployment are evaluated there too, never ignored: any expected policy, policy hash, request digest or image adds `deploy.admit`, which then fails; `vopenshell verify` and `inspect-evidence` refuse them at stage pre-deploy with a usage error (exit 3). Stage `deployed` requires CLOSED last; a deployment in progress (ADMIT to READBACK) leaves the eight W1 claims NOT CHECKED. Any FAULT fails.

The verdict is FAIL if any check fails, NOT_READY if something could not be checked (for example missing collateral, or a deployment in progress), and PASS only if every check passes.

**Client** (`crates/client`). It opens TLS without trusting any certificate, records the peer key, sends a fresh 32-byte nonce, fetches collateral (the VCEK from AMD's key distribution service on gcp-snp; on gcp-tdx Intel's TCB info for the quote's FMSPC, the QE identity, the PCK CRL and the Intel root CA CRL from Intel's Provisioning Certification Service, over https only and from fixed URL templates, never from a URL in a certificate or quote; AK intermediates through the certificate's AIA URLs; all are authenticated by the verifier, so the download is untrusted; a cached Intel item is reused only while its own `nextUpdate` is ahead), appraises, and keeps a local record of boots and keys seen per endpoint.

- Every live appraisal asks for the CC event log (`include_ccel`) exactly when the manifest is gcp-tdx with RTMR references. `--tdx-anchor td+vtpm|td`, `--tdx-host-reference FILE` and `--expect-gce-instance PROJECT_NUMBER/ZONE/INSTANCE_ID` go into the local policy that `appraise()` reads; the CLI refuses them (exit 3) with any other manifest, and the verifier FAILs `evidence.shape` if they reach it anyway.
- `deploy` runs the boot's one deployment. It checks the plan locally (names and limits, the policy rules and the expectations the plan alone decides) and hashes the image tar; appraises at stage pre-deploy with the owner's own public key as the expected OWNER_KEY and checks on the verified ledger that deploy is open and nothing is admitted; signs the request for the appraised boot; compares an `--expect-deploy` pin with the signed request's digest (a different digest refuses with nothing uploaded); runs the shared pre-ADMIT check against the verified ledger; saves a local record (`~/.vopenshell/deployments/<boot>-<created>-<16 hex>.json`, mode 0600); sends the request, the secrets and the body (the tar) on the verified connection; waits for CLOSED; and verifies again at stage deployed with the request's digest and policy. Secrets travel only after the pre-deploy appraisal passed, only to the key bound in the evidence.
- `call` verifies at stage deployed on every call, requires the sandbox to be serving, the route to be declared, and W1 and W2 to pass, and checks that the signing key may call (claim `access.callers`), then sends the request on the verified connection with call signature v2 and streams the response; a response cut before its end is an error, never a short answer.
- `session` and `term` do the same for a WebSocket upgrade on a route declared with `websocket`; `term` also requires the owner's interactive declaration.

**CLI** (`crates/cli`). `verify` prints the whole claim tree. `call` prints a short result on stderr before the response, which it writes as it arrives: platform, access mode, boot, TLS key, every assumption the PASS rests on, the effective-policy check with its additions, and how many limits apply. In either access mode it notes when neither `--expect-policy` nor `--expect-policy-hash` is given, because each call then accepts any policy the owner key signed. Expectations, all local inputs: `--access`, `--expect-policy FILE`, `--expect-policy-hash HASH`, `--expect-deploy SHA256`, `--expect-image sha256:HEX` and `--expect-callers` (everyone who may call; the owner key only if listed). `session` and `term` open WebSocket sessions (a terminal for `term`). `deploy` reads `deploy.toml` format 5 ([`crates/cli/src/config.rs`](crates/cli/src/config.rs)): an `[agent]` table with the sandbox's name, command, environment and `[agent.image]` (`tar`), and a `[policy]` table with `access`, `callers` (where `"owner"` stands for the signing key), `interactive`, `[[policy.routes]]`, `[[policy.providers]]` and `[policy.openshell]` (the policy file); credentials come from a separate `secrets.toml`, and the boot from the verified evidence, never from the file.

**Saved evidence.** `verify --save-evidence FILE` writes the evidence bundle it appraised. `inspect-evidence` appraises a saved bundle again offline, given the nonce, the TLS peer key hash and the time it was fetched; because `appraise()` is pure and takes the time as an input, it repeats the live appraisal. It cannot check offline that the nonce was fresh or that the TLS key was the connection's: those rest on whoever saved the bundle.

## 8. What vOpenShell does without OpenShell changes

Some guarantees would be stronger with capabilities upstream OpenShell does not have ([C1 to C12](docs/reference/openshell-capabilities.md)). v0 has none of them; this table shows what it does instead and what therefore stays unproven.

| Capability | v0 instead | Not proven |
|---|---|---|
| C1 launch gate | None: the agent starts when the sandbox is created, after its providers and their credentials exist | that restrictions were in force before the agent's first instruction; READBACK is taken after start |
| C2 single-deployment mode; C3 RPC roles; C4 relay gate | One provisioning identity, on disk only until GATEWAY_READY and from ADMIT to the closing step, otherwise in the controller's memory, destroyed by the closing step; the CA key never outlives signing; the closing step probes that administration without it is refused | that no other administrative path exists in the gateway (rests on measured code); before CLOSED, that the controller holding the identity is not compromised |
| C5 credential injection only over verified TLS | Not addressed; policies should name TLS endpoints | credential use |
| C6 locally recomputed policy hash | The verifier compares the reported effective policy with the signed YAML (section 6) | that the supervisor enforces it |
| C7 Docker driver hardening | The controller refuses an image with a health check after the load, before any container exists, and the upstream driver refuses a root identity and workspaces over runtime paths; READBACK projects the workload's confinement and the verifier checks it: network none, capabilities dropped, no privileges, no host namespaces, devices or host binds | AppArmor (the workload runs AppArmor-unconfined) |
| C8 proposal freeze | Proposals off and approval manual before the sandbox exists, checked in READBACK and re-read in the closing step; only the provisioning identity could change them before CLOSED | (rests on the closing step) |
| C9 no certificate hot reload; C10 provider refresh off | Certificates are written once in tmpfs; providers are created once, in the deployment; the closing step destroys the provisioning identity (the key in memory and the CLI home), the only admin credential the controller holds | (rests on measured code); that no admin connection authenticated before CLOSED is still open: the closing step does not close one, and the gateway keeps authorizing it after `notAfter` too (section 5) |
| C11 gateway ledger events | The controller records GATEWAY_READY, ADMIT, IMAGE, READBACK and CLOSED itself | events inside the gateway |
| C12 hardened egress | Egress is what the owner's signed policy allows plus the provider rules, which `policy.effective` lists in full; `tls: skip` with request checks is refused | whether those rules are tight enough is the reader's judgment; audit-mode rules forward what they log; names resolved for raw or `tls: skip` tunnels are not checked |

## 9. Code map

```text
crates/protocol      shared formats and pure rules (no I/O): canonical JSON, ledger digests, phases,
                     size caps and replay (ledger.rs), typed event bodies (events.rs), the ledger
                     tracker (tracker.rs) and the pre-ADMIT check (admit.rs), rd and qd, live and its
                     classification, the deploy request v5 and its image source
                     (deploy.rs), call signatures, release manifest, evidence bundle, claim tree,
                     attestd and endpoint APIs, the strict CC event log parser (ccel.rs) and the TD
                     attributes rule and MROWNER formula (tdx.rs)
crates/policy-check  the policy model (upstream's conversion) and the policy rules for the sandbox
                     inside the CVM, the Landlock path rules among them (landlock.rs), used by the
                     client, the guest and the verifier; ledger_tracker() gives the ledger tracker
                     its include_workdir rule (also in attestd)
crates/verifier      appraise(): evidence/ (SNP, TDX, TPM, GCE AK, ledger), profiles/ (gcp-snp,
                     gcp-tdx, its RTMR and MROWNER claims in gcp_tdx_rtmr.rs, their shared vTPM half,
                     mock), runtimes/openshell.rs (the deployment, read-back, Landlock, route and
                     closing claims), runtimes/policy.rs (policy.effective, through policy-check),
                     record.rs (appraisal inputs as JSON)
crates/attestd       in the CVM: ledger and PCR 8, writer authorization, ledger rules at append, live,
                     evidence; platform/gce (TPM via tss-esapi, SNP via sev, TDX via configfs-tsm,
                     the TD's CC event log in ccel.rs) and platform/mock
crates/guest         in the CVM: endpoint/ (TLS, evidence, deploy hand-off and gate, call
                     authorization, agent proxy, streamed bodies,
                     WebSocket relay, activity slots, FAULT watcher) and controller/ (PKI, gateway,
                     the deployment in deploy.rs, service routes, image rules, read-back, the
                     closing step in close.rs)
crates/client        the user's side: TLS with key recording, collateral, verify, deploy, call,
                     WebSocket sessions, state
crates/cli           the `vopenshell` command (session and term among them) and deploy.toml
third_party/         upstream OpenShell's authored policy schema, vendored unmodified, and copies
                     of the provider profiles the release ships (test input)
platforms/gcp-snp    appliance/ (mkosi image: UKI, dm-verity root, units, firewall, Secure Boot
                     databases) and deploy/ (gcloud scripts), shared with gcp-tdx
platforms/gcp-tdx    the overlay over that appliance (attestd's drop-in), how to run the shared
                     deploy scripts for gcp-tdx, and the inputs of the RTMR references: the pinned
                     firmware (pins.env, firmware.json) and RTMR0's host entries (rtmr0-hosts.json)
platforms/mock       the settings a local run passes on the command line
scripts/             builds (builder container, OpenShell, vopenshell, the demo, Pi, opencode and
                     Pi terminal images, the appliance image), the Secure Boot db, the boot PCR and
                     gcp-tdx RTMR models, the TDVF firmware and CC event log readers
                     (lib/secureboot.py), the policy vector generator, firewall and build-check tests
examples/            the demo agent and the deployments private-agent, public-service,
                     allowlist-team, pi-agent (upload and tasks), pi-terminal and
                     opencode-agent; agent-tasks (the coding agents' fixed tasks)
tests/               fixtures and vectors (reports/: real-hardware platform evidence), e2e-local/
                     (mock platform), gcp/ (real hardware, cross-VM checks),
                     tools/ (the relay and image tar tools)
docs/                design.md (normative design), reference/ (platforms, OpenShell
                     capabilities)
```

Dependency rules: the verifier depends only on `protocol`, `policy-check`, the vendored policy schema and pure verification libraries; nothing in the CVM depends on the verifier (the guest and attestd use `policy-check` directly); the ledger rules exist once, in `protocol`, and the policy rules once, in `policy-check` (the ledger tracker asks `policy-check`, through the rule its readers install, whether the sandbox's policy includes the working directory); the client and CLI call the verifier rather than reimplement it.

## 10. Terms

| Term | Meaning here |
|---|---|
| Owner, caller, end user | The owner deploys the agent and holds the owner key. A caller holds a key the owner listed (restricted mode); the owner is a caller only if it lists its own key. An end user uses a service and verifies it with the owner's public key and its own expectations. |
| Owner key | An Ed25519 key from `vopenshell keygen`. Its public half goes into instance metadata and OWNER_KEY; the verifying party supplies the expected value. |
| Access mode | `restricted` (calls signed by an effective caller, the owner only if listed) or `public` (open calls), fixed in metadata `vopenshell-access` and recorded in OWNER_KEY. |
| Effective callers | The callers of the deployment, once CLOSED is recorded: in restricted mode everyone who may call, the owner key only if listed; valid until reboot. Before CLOSED nobody may call. |
| Deployment | The boot's one owner-signed deploy request and its events, `ADMIT, IMAGE, READBACK, CLOSED`. |
| Image source | `upload` (a `docker save` tar, identified by its SHA-256 and size). |
| Outer and inner policy | The outer layer is vOpenShell's policy: what the owner signs into ADMIT besides the OpenShell policy, and what the release fixes. The inner layer is the OpenShell sandbox policy YAML, signed verbatim and enforced by OpenShell. |
| Serving sandbox | The admitted sandbox once CLOSED is recorded; none before, and none after a FAULT. Only its declared routes are routed. |
| Route | A path the owner declares for callers: the default route `/agent/<sandbox>/` or a named one `/agent/<sandbox>--<name>/`, each to a port of the sandbox, with its body and session limits. |
| WebSocket session | A connection upgraded on a route declared with `websocket`, relayed byte for byte; authorized once, by the signature on its upgrade (none in public mode). |
| Interactive | The owner's signed declaration that the sandbox's callers get a terminal (commands run inside the sandbox, within its policy, not through a model). Shown by the verifier, not enforceable by the VM. |
| Ledger, event | The per-boot append-only record (GENESIS, OWNER_KEY, ENDPOINT_KEY, GATEWAY_READY, ADMIT, IMAGE, READBACK, CLOSED, FAULT) whose digests are extended into PCR 8. |
| Stage | `pre-deploy` (the ledger ends at GATEWAY_READY) or `deployed` (it ends at CLOSED). |
| Closing step, CLOSED | The end of the deployment: the sandbox re-read, the provisioning identity destroyed and administration without it probed (section 5); CLOSED records it. |
| `live` | Container and service state read by attestd at evidence time, with each container's role, bound into `rd`. |
| `rd`, `qd` | The binding values in the hardware report (SNP report or TD quote) and the vTPM quote (section 4). |
| TD quote, MRTD, RTMR, MROWNER | gcp-tdx: Intel's signed quote of the TD's report, with `REPORTDATA = rd`; MRTD, its measurement of the initial TD (Google's firmware); RTMR0 to RTMR3, its runtime registers, appraised against a release's RTMR references and shown only for a release without them; MROWNER, which Google's host sets to a hash of the instance's identity. |
| TDX anchor | gcp-tdx with RTMR references: `td+vtpm` (default; the TD quote and the vTPM) or `td` (the TD quote alone; the vTPM corroborates), chosen with `--tdx-anchor` (section 4). |
| CC event log | gcp-tdx: the TD firmware's log of every RTMR extension; unauthenticated except by replay to the quote's RTMRs, sent when the client asks, never needed for a PASS. |
| Intel collateral | gcp-tdx: Intel's TCB info for the platform's FMSPC, the quoting enclave's identity, the PCK CRL and the Intel SGX Root CA's CRL, from Intel's Provisioning Certification Service; signed by Intel, fetched by the client, checked by the verifier. |
| Release, release ID, manifest | The appliance image; its ID is the dm-verity root hash; `release.json` pins the golden PCRs, the platform's hardware reference (gcp-snp: the SNP TCB floor; gcp-tdx: MRTD, the minimum Intel TCB evaluation data number and, optionally, the RTMR references), the OpenShell commit, the `gateway.toml` hash and the supervisor image. |
| Golden PCRs, TOFU | The expected PCR values, recorded on a fresh boot of the release image. `record-golden.sh` refuses to record unless PCR 7, PCR 4 (gcp-snp), PCR 2 (gcp-tdx) and PCRs 12 and 13 (zero) equal the values computed from the build (`scripts/lib/secureboot.py predict`); PCR 0, PCR 11, PCR 2 on gcp-snp and PCR 4 on gcp-tdx are trust on first use (TOFU), and so are the TDX MRTD of a release without RTMR references and the host entries of RTMR0. |
| Effective policy | The policy OpenShell reports for the sandbox in READBACK; compared with its signed policy in `policy.effective`. |
| Claim tree, verdict | The verifier's output: claims with their checks, roots and assumptions; PASS, FAIL or NOT_READY. |
| Roots | R-HW (AMD on gcp-snp; Intel's SGX Root CA and its collateral on gcp-tdx, which with RTMR references also covers the TD's registers), R-PRA (Google-signed AK certificate), R-PRB (Google's host, assumed honest), R-PUB (the release), R-OWN (the owner key), R-LOC (the verifying party's own inputs). |
