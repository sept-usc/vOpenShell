# Trust Model

A passing vOpenShell check supports a decision about a remote deployment only when the caller accepts its trust assumptions. The check can establish that reported software matches a release manifest, but the caller must trust the publisher to choose an acceptable system image. The software in that image must then enforce the agent's security policy correctly.

These dependencies matter even when the caller does not own or administer the remote infrastructure. Each cloud or trusted execution environment (TEE) integration must explain how it protects the runtime and connects hardware evidence to software and deployment measurements. This page follows that chain for the implemented Google Cloud integrations, AMD SEV-SNP and Intel TDX. Overview introduces the deployment and calling workflow.

## What a PASS Means

`PASS` means the evidence satisfies every required check against your supplied inputs, under the result's listed assumptions. It supports a decision about the observed deployment. The agent's answers still need separate assessment. Software vulnerabilities remain possible, and the result gives no guarantee about future behavior.

The requirements you supply determine what PASS permits. If your task needs a particular policy, an owner's authorization alone is insufficient: unless you require that policy or a particular signed deployment, the client accepts any supported policy the trusted owner authorized. Choose the requirements with The Verifier and supply them on every call.

## What You Still Trust

| You trust | Why it matters |
|---|---|
| Your own computer and verifier | They decide what evidence to accept before sending your data. |
| The source of the owner's public key and release manifest | These inputs define whose deployment and which system image you accept. |
| The TEE hardware and its trusted signing authorities | They support checks on the protected environment and its security settings. The relevant keys and report format depend on the platform. |
| The platform's measurement and identity services | They connect the hardware evidence to the software that started and the recorded deployment. A host-operated service may add a dependency on the host's honest behavior. |
| The software inside the VM | The kernel, Docker, OpenShell and vOpenShell must enforce the restrictions and report state correctly. Identifying software does not establish that it is bug-free. |
| The agent's allowed destinations | They can receive the data the policy allows the agent to send. Their behavior is outside the configuration check. |

Review this full chain when selecting a service. A valid hardware signature authenticates the platform report; identifying the operating system and agent also needs the platform's measurements and trusted services. The verifier checks certificate chains against roots built into the client. In the implemented Google Cloud examples, it does not check revocation lists for AMD's or Google's certificates; on `gcp-tdx` it checks Intel's.

## How Each Part Is Established

This page and the rest of the documentation use four words for how a statement holds:

- **Proven:** a signature that the verifier checks with keys it trusts (the TEE vendor's, Google's, the owner's), or a hash the verifier recomputes itself.
- **Checked:** vOpenShell code checks it. Either measured code in the VM checks it (attestd, the endpoint or the controller, before ADMIT or on every call), or your own client and verifier check it on the evidence. A check made only in the VM holds if that measured code has no exploitable bug, and the verifier cannot repeat it. Where the evidence carries a record, the verifier checks the record too.
- **Enforced:** OpenShell's supervisor, Docker or the Linux kernel applies it while the agent runs. The verifier sees the configuration they report, not each decision they make.
- **Assumed:** nothing in the evidence shows it. A PASS depends on it, and the result lists it.

| Statement in a PASS | How it holds |
|---|---|
| The hardware report is genuine, debugging is off and firmware versions meet the floor. | **Proven** by AMD's or Intel's signature. |
| The boot measurements and the ledger hash are the VM's. | **Proven** by the vTPM's signature, certified by Google. That the vTPM reports honestly is **assumed**: Google's host runs it. On `gcp-tdx` with the `td` anchor, the TD's registers and REPORTDATA take this role instead. |
| The hardware report and the vTPM quote belong to the same VM. | **Checked**: measured guest code puts the same binding value into both. |
| The owner authorized this deployment for this boot. | **Proven** by the owner's Ed25519 signature over a request that names the boot ID. |
| The boot has exactly one deployment. | **Checked** by attestd, which refuses a second `ADMIT`, and again by the verifier when it replays the ledger. |
| The sandbox runs the recorded image. | **Checked**: the controller records Docker's image ID, and the read-back workload must run it. |
| OpenShell accepted the signed policy. | **Checked**: `READBACK` records what OpenShell reports, and the verifier compares it with the signed policy. The policy hash is OpenShell's, not recomputed. |
| The policy is in force. | **Enforced** by OpenShell's supervisor (network proxy and request rules) and the kernel (Landlock, seccomp, the workload's empty network namespace). Not observed by the verifier. |
| Only allowed callers reach the agent. | **Checked** by the vOpenShell endpoint, which verifies the call signature of every request. No record of this reaches the verifier; it sees only the access mode and callers the endpoint applies. |
| The VM accepts inbound traffic only on TCP port 443. | **Enforced** by the kernel's nftables rules in the measured image. |
| No administrative credential remains after `CLOSED`. | **Checked** by the closing step. That no root compromise happened before `CLOSED`, and that the code involved has no exploitable bug, is **assumed**. |
| Traffic to a destination named by host name reaches only a holder of a valid certificate for that name. | **Enforced** by OpenShell's supervisor with the receiver-binding patch, which validates the server's certificate through the web PKI. The certificate's validity period is checked against the guest clock, which comes from the hypervisor (kvm-clock; the image runs no network time synchronization, so the deployer's network cannot set it). That the web PKI is sound and that Google's host keeps the clock correct is **assumed**, as for the vTPM. |
| The evidence is fresh and belongs to your connection. | **Proven** for your nonce, which the binding value in the signed hardware report covers. That the bound TLS key is the endpoint's is **checked** by measured code, which recorded it in `ENDPOINT_KEY`. |

## Example: Google Cloud SEV-SNP

The `gcp-snp` integration requires an honest Google host to establish the software and deployment identity. It combines an AMD hardware report with measurements from Google's virtual TPM. Those two sources establish different parts of the evidence chain:

**Hardware report:** AMD SEV-SNP signs evidence about the confidential VM, supporting checks such as disabled debugging and minimum security-firmware versions. Its startup measurement covers Google's firmware rather than the complete vOpenShell system image. The verifier displays that measurement without comparing it against Google's signed firmware endorsement; firmware PCR checks use the recorded baseline instead.

**Software and deployment measurements:** Google's host runs the virtual TPM, or vTPM, outside the VM's protected memory. It records and signs measurements for the system image and deployment history. vOpenShell connects those measurements to the AMD report and the connection key.

A dishonest host could therefore run different software while its vTPM reports the expected values, even with a genuine AMD report. This affects the software and deployment checks, including the checks that connect the evidence to the current challenge and encrypted connection.

AMD's signature establishes the genuine hardware report. Google's certificate chain establishes the certified vTPM key and relies on Google's certificate authority. Neither check independently establishes the complete deployment. Another cloud or TEE needs its own runtime and attestation integration, with a trust analysis of the resulting chain; see Cloud Platforms and TEEs.

## Example: Google Cloud TDX

The `gcp-tdx` implementation runs the same appliance on Google Cloud C3 machines with Intel TDX, using an Intel TDX **quote** in place of the AMD report. Google's virtual TPM still records the deployment history, because the appliance's kernel cannot extend TDX's runtime registers. How much of the result rests on Google's host depends on the release manifest and on the anchor you choose, as described below.

**Hardware report:** Intel TDX protects the VM's memory. An attestation key signs the quote of the VM's report. The verifier authenticates that key through a report from Intel's quoting enclave, a small Intel-signed program on the host, and a certificate chain to the Intel SGX Root CA built into the client. A root supplied with the evidence cannot introduce a new trust authority.

To assess the platform's security versions, the verifier also checks material downloaded from Intel's Provisioning Certification Service. This includes Intel's security ratings, the expected quoting-enclave identity and revocation lists. The platform, TDX module and quoting enclave must each be rated `UpToDate`. Any other rating fails; missing Intel material leaves the check `NOT CHECKED` and the verdict `NOT_READY`.

Intel can change its rating of the same platform when it publishes new security data. In the data fetched on 2026-10-09, the rating and the quoting-enclave identity were valid for 30 days from issue. The client refreshes cached copies as they approach expiry. The verifier accepts an unexpired, Intel-signed copy only if its evaluation number meets the release's minimum and any number you require with `--min-tdx-tcb-eval`.

The cache determines when a changed rating reaches the caller. If Intel lowers a platform's rating, for example in a TCB recovery, verification fails when a refresh obtains the new rating. Requiring the new evaluation number rejects the old copy immediately. A previously accepted deployment can then fail until the platform meets the requirement again, for example after a Google update.

Before a `--no-fetch` verification, refresh the cache with the manifest that verification will use and the same `--min-tdx-tcb-eval`. That manifest is the `gcp-tdx` one, so select the platform in your shell first:

```shell
export VOS_PLATFORM=gcp-tdx
```

Set `HOST` to the service's address and `MANIFEST` to the release file, replacing the example values:

```shell
HOST=203.0.113.10
MANIFEST="out/${VOS_PLATFORM:-gcp-snp}/prod/release.json"
```

Then refresh the cache, replacing `N` with the evaluation number you require:

```shell
vopenshell collect --endpoint "$HOST:443" --manifest "$MANIFEST" --min-tdx-tcb-eval N
```

**Manifests without RTMR references:** The verifier also accepts a `gcp-tdx` release manifest that has no reference values for the TD's runtime registers. Its software and deployment checks then require an honest Google host, as on `gcp-snp`. The verifier compares the quote's **MRTD**, a hardware measurement of the starting firmware, with a value the publisher recorded from the release's first boot. A match establishes consistency with that boot, not that the firmware is Google's genuine firmware. The runtime registers RTMR0 to RTMR3 are displayed without comparison, and VM identity comes from Google's vTPM certificate.

**Manifests with RTMR references:** `scripts/build-image.sh --platform gcp-tdx` writes reference values for the TD's own registers, which Intel's signature covers (Release Manifest). The verifier then also requires:

- MRTD and the firmware's configuration volume, measured into RTMR0, equal values computed from Google's published TDX firmware binary.
- RTMR1 (the boot disk's partition table, the kernel image and the firmware's hand-over) and RTMR2 (the kernel image's sections, including the command line that names the root file system's hash) equal values predicted from the build.
- RTMR0 matches a template: the release's Secure Boot state and databases, plus the host's configuration tables and boot variables as reviewed recordings for the machine type. The TD attributes and XFAM, which the host also chooses, must be that recording's.
- RTMR3 is zero.
- MROWNER names the expected instance: the one you name with `--expect-gce-instance`, and the one the vTPM's AK certificate names when that certificate verifies. Google's host sets MROWNER to a hash of the instance's identity; this is observed behavior, not a format Google documents. In `td`, with neither expectation, MROWNER is shown as INFO and not compared.

With these references, you choose what anchors the result:

| Anchor | What the verifier requires | What still rests on Google's vTPM |
|---|---|---|
| `td+vtpm`, the default | Every check of a manifest without references, plus the TD register checks above. The deployment history must match both the vTPM's PCR 8 and the quote's REPORTDATA, and MROWNER must name the instance in the vTPM's certificate. | The history's extend-only property and the VM's Google Cloud identity. Image identity holds if either Intel's quote or Google's vTPM is sound. |
| `td`, with `--tdx-anchor td` | The TD quote alone: MRTD and the RTMRs identify the image, and REPORTDATA binds the deployment history and the connection key. The vTPM's checks only corroborate: one that fails still fails the result, and one that cannot be made is shown as INFO. | No required check. The VM still needs a working vTPM to start its evidence service and to answer. |

`td+vtpm` is the default because `td` gives up two protections. PCR 8 can only be extended, so the vTPM shows the whole history of the boot, while REPORTDATA shows it only at evidence time. The vTPM and its Google certificate are also a second, independent root: Google's host vouches that the VM runs on Google Cloud. An attack that extracts Intel's attestation keys, for example with physical access to a machine, would defeat a `td` result alone, while a `td+vtpm` result needs both roots broken for image identity. Choose `td` when you do not want to trust Google's vTPM; The Verifier shows how.

**What a `td` PASS does not establish:**

- That earlier events of the deployment history were not rewritten. On the appliance's Linux 6.12 kernel, any process with root access in the VM can request a quote with any REPORTDATA. The history is therefore as reliable as the VM's root account has been since boot. A history in RTMR3, which only extends, needs Linux 6.16 or later.
- That the history is the first one of this boot. A restarted evidence service starts a new history, and the vTPM's check that PCR 8 started at zero is not relied on.
- That the VM runs on Google Cloud, or which instance it is. Google's host sets MROWNER, Google's firmware is public, and the host's other inputs can be reproduced on other TDX hardware.
- Anything about the host's inputs beyond equality with the recorded digests. Nobody inspects the ACPI code in the configuration tables. The UEFI variable store is host-backed: a variable written in the guest survived a stop and start on 2026-10-14. That the firmware enforces the Secure Boot databases that RTMR0 measured therefore also rests on the host.
- Google's signed endorsement of the firmware, which the verifier does not check.
- Measurements that exist only in the vTPM: the boot phases in PCR 11, the add-on events in PCRs 12 and 13, and PCR 9.
- How the reference values were produced. The verifier compares the manifest's predictions and recordings without seeing how they were made.
- Resistance to attacks that extract Intel's attestation keys: a `td` result has no second root.

Secure Boot carries more weight in `td`. The kernel image's boot stub, systemd-stub 257, measures initrd, microcode and devicetree add-ons into the vTPM only. A `td` result excludes them only because RTMR0 shows Secure Boot on with a db that admits only the release's kernel image.

## Get Reference Inputs Independently

Choose the expected deployment before accepting the server's evidence.

Obtain the owner public key and `release.json` through a channel you trust. You may produce them yourself or receive them from a trusted image publisher and deployment owner; those roles can be separate from the caller. Review and supply an expected policy, image or request digest when particular permissions or code are a condition for using the agent.

The release manifest format has no built-in signature. In the Google Cloud examples, part of its startup baseline is computed from the build and the rest comes from an initial boot. Before recording the references, the recording script computes PCR 7, the Secure Boot state, on both platforms. It also computes the PCR that measures the kernel image: PCR 4 on `gcp-snp`, and PCR 2 on `gcp-tdx`, which also covers the partition table. PCRs 12 and 13 must be zero. The script refuses to record a boot whose values for these PCRs differ, for example a boot with Secure Boot off.

PCRs 0 and 11, PCR 2 on `gcp-snp` and PCR 4 on `gcp-tdx` come from that boot alone, and so does the TDX MRTD of a manifest without RTMR references. This **trust on first use** establishes a baseline whose correctness must be trusted. A later match shows consistency with it. Rebuilding from the same component binaries, not yet from source, reproduces the release ID and the computed values. It cannot validate the first-use measurements or the identity behind the owner key. See Release Manifest.

A `gcp-tdx` manifest with RTMR references takes less from the first boot. The build predicts RTMR1, RTMR2 and RTMR0's Secure Boot events, and computes MRTD and the firmware's part of RTMR0 from Google's published firmware binary. The host's part of RTMR0 is still a recording: the publisher reviews a boot's values for each machine type and commits them to the repository. The verifier compares all of these values but cannot see how they were made.

Secure Boot lets the firmware start only the appliance's own kernel image. It is defense in depth rather than the check that identifies the boot, except under `gcp-tdx`'s `td` anchor: there it is what keeps add-ons measured only into the vTPM out of the boot ([Example: Google Cloud TDX](#example-google-cloud-tdx)). Whoever creates the VM chooses its image and can turn Secure Boot off. Doing so changes PCR 7, and on a `gcp-tdx` manifest with RTMR references also RTMR0, so verification fails. The attestation check against the release manifest identifies the boot: the kernel image, the Secure Boot state and the root file system, and on `gcp-tdx` also the partition table.

On `gcp-snp`, the boot disk can carry other partitions without changing the measurements. The image never uses them: the measured kernel command line turns off partition discovery and swap, and the VM stops before attestation if swap or another block device is in use.

## The Closing Step

Every deployment ends with a closing step, which the VM runs automatically after `READBACK`. When it succeeds, the controller records `CLOSED`. Only then does the endpoint serve the agent, and from then on it refuses every further deployment with `deploy is closed for this boot` until the VM restarts. The ledger enforces the same rule: nothing but a `FAULT` can follow `CLOSED`.

OpenShell has no mode that accepts exactly one deployment, so vOpenShell builds it from what OpenShell offers. Before `GATEWAY_READY`, the controller creates a per-boot certificate authority, a server certificate for the gateway and one client certificate, the **provisioning identity**, with which the controller administers the gateway. The CA key is never stored and is dropped before `GATEWAY_READY`. The closing step then:

1. Re-reads the sandbox's state and the gateway's global settings. Both must equal what `READBACK` recorded.
2. Confirms that the provisioning identity can still make an administrative call. This shows that a refusal in step 4 can only mean the credential is gone, not that the gateway or the probe itself is broken.
3. Destroys every copy of that identity: the files on disk (already shredded after `GATEWAY_READY`, and checked again), the private CLI configuration that held it during the deployment, and the copy in the controller's memory.
4. Probes the gateway: an administrative call without a client certificate must be refused with `Unauthenticated`, and the gateway's own server certificate presented as a client certificate must be refused.

`CLOSED` records exactly this, and the verifier checks the record in `deploy.closed`. Any failed step is a `FAULT`, and the VM powers off. Supervisors keep working after `CLOSED`: they reach the gateway with their own tokens over server-authenticated TLS, and agent policy proposals stay off.

What `CLOSED` establishes is **checked**, with these limits, which the result lists as assumptions:

- After `CLOSED` no administrative credential exists, provided no root compromise of the VM occurred before `CLOSED`. Someone who copied the credential earlier can open new administrative connections until the provisioning certificate's `notAfter`, 24 hours after boot by the guest clock. Google's host can influence that clock.
- `notAfter` does not end administrative access. The pinned gateway checks a client certificate only when a TLS connection is established, so an administrative connection opened before `notAfter` can keep working after it.
- The closing step is enforced by measured code (the kernel, Docker, the OpenShell gateway and the vOpenShell services) without exploitable bugs. A root-level bug in any of them can break it.

The same certificate bounds when a deployment can start: after its `notAfter`, the VM refuses a deployment before `ADMIT`, and only a restart provides a new one. Deployment Lifecycle describes the steps around the closing step, and [ARCHITECTURE.md](../ARCHITECTURE.md#5-the-closing-step) the implementation.

## Configuration Checks and Runtime Behavior

Configuration evidence supports a decision about the deployment, but it does not observe how the agent handles each request. Fresh evidence updates the container and service observation, while policy comparisons still use the deployment-time record. By default each call therefore checks fresh evidence, without rereading every policy setting or independently testing enforcement. With `--reuse-verification SECS`, a call within SECS seconds of a saved verification fetches no new evidence: it appraises the saved evidence again over a connection pinned to the same boot's key, so it does not see a FAULT or a container change since then (the endpoint answers 503 after a FAULT), and F1 (fresh) still passes there, for the nonce of the saved evidence, not one of this call (CLI Reference).

| Passing evidence can show | It does not establish |
|---|---|
| OpenShell reports the expected policy. | The supervisor enforces every rule correctly. The verifier compares the reported policy but does not independently recompute the supervisor's reported policy hash. |
| An attached provider accounts for an added network rule. | That rule exactly matches the provider profile, or that every allowed destination is suitable for your data. |
| The signed deployment declares each provider's name and type; every provider is attached to the sandbox. | Which credential OpenShell stored or how it was used. Secret values travel separately and are not read back by the verifier. |
| The agent's reported container settings match. | The restrictions were checked before its first instruction. The agent starts before the configuration is read back. |
| The connection key matches the evidence. | The endpoint process has not been compromised. That process holds the TLS key and can read requests, alter responses and read or alter the messages of WebSocket sessions. |
| The policy has request rules for an endpoint. | They block anything. An endpoint without `enforcement: enforce` only logs requests that break its rules and forwards them; one without `protocol` checks no request at all. OpenShell relays the HTTPS connections of a `tls: skip` endpoint without checking their requests, so vOpenShell refuses request rules on such an endpoint. |
| A network rule lists a program's path. | Which program runs there, or what it starts. The image decides what is at that path, also through a symbolic link; every process the program starts shares the rule; and OpenShell trusts the file it finds on first use. |
| A rule allows only certain HTTP methods. | The destination performs only those. OpenShell judges the request line's method and does not interpret method-override headers such as `X-HTTP-Method-Override`, which some services honor. |
| A WebSocket session was authorized when it opened. | What its later messages carry. They have no signature of their own, and nothing is verified again while the session lasts. |
| The owner declared the sandbox interactive, or did not. | What the image serves. The declaration is the owner's statement; an image can offer a terminal on any WebSocket route. |

Review destinations added by provider profiles as well as those in the authored policy. Require TLS in requests carrying credentials: OpenShell can substitute a credential into plain HTTP traffic too. Providers and Credentials explains this behavior. OpenShell Policy shows how to read network rules for the points in the table above, and Streaming and Sessions what a session or terminal leaves open.

## What the VM Checks in an Image

Callers rarely review the owner's image, and the VM does not read it either. Their protection comes from the network rules they can read, which hold whatever the image contains. The image is uploaded (Image Upload): the owner's client sends a `docker save` archive whose SHA-256 and size the owner signed. The controller hashes the archive as it arrives and refuses one that does not match.

After loading, the protected OpenShell images must be unchanged, the workload container must run the recorded image without a health check, and the supervisor must run the pinned image; otherwise the boot faults. An image Docker cannot unpack, or that OpenShell refuses (a user or group ID 0, a workspace over a control path), also faults the boot, and the owner reboots to try again.

**Against a malicious image, the filesystem rules are no guarantee.** Such an image controls its container's files, and a symbolic link in it can make a listed path lead elsewhere. `docker load` runs as root on the archive the owner sent, and nothing filters it first. **vOpenShell assumes that Docker, containerd, runc and the kernel have no exploitable bug in how they handle a malicious image.** If that fails, the owner has root in the VM before CLOSED: every guarantee is lost, and a verifier may still show PASS. The network boundary still holds under the assumption that the kernel, Docker and OpenShell have no exploitable bug: the workload has no network of its own, and the pinned supervisor authorizes each connection against the policy. Read a policy's destinations as a union: `binaries` does not limit a malicious image.

## Evidence Visibility and Availability

Treat the deployment configuration as public to anyone who can reach the endpoint, including in restricted mode. Evidence exposes the deployment history: the owner key, the access mode and the caller public keys, and the whole signed request. That request contains the sandbox's policy, command, ordinary environment values, routes, provider names and types, and the image source, the archive's hash and size. Keep secrets out of those fields. Service keys belong in the dedicated provider credential fields; their values travel separately and never enter the evidence.

In the supplied appliance, the agent shares the VM with the system services. The workload has no CPU or memory limits unless the owner signs `cpu` or `memory` in `[agent]` (Limits), and Docker's storage is a 4 GiB memory-backed file system that limits do not cover. A failure after `ADMIT` stops the whole boot with a `FAULT` and powers the VM off; there is no rollback.

The workload container has restrictions on privileges, system calls and network access, but no AppArmor profile. Confidential memory protection does not cover every physical attack or side channel. The cloud host can stop the VM, and verification does not promise availability or recovery. Runtime state is lost on restart.

## Saved Evidence

Use saved evidence (`verify --save-evidence`) to review a recorded check with `inspect-evidence`. An offline appraisal can repeat those checks, but the result describes the recorded observation rather than the service's current deployment. The reader must rely on whoever saved the evidence for when it was collected and how the challenge was generated. The original connection cannot be observed offline. Before sending new work, run live verification with your own inputs.

## Next Steps

- The Verifier explains the checks and the requirements you can supply.
- Attestation and Evidence explains the evidence formats.
- Security Policy describes the two policy layers and what enforces each limit.
- Cloud Platforms and TEEs explains the common design and the integrations used by the implemented examples.
