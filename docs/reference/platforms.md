# Platform reference

This page holds the per-platform facts of the three platforms vOpenShell v0 implements: `mock`, `gcp-snp` and `gcp-tdx`. For each it says what the hardware and the cloud provide, which claim rests on which root, and what was measured on real machines. Claims (P1 to P4, S1, D1, W1, W2, F1) and roots (R-HW, R-PRA, R-PRB, R-PUB, R-OWN, R-LOC) are defined in [docs/design.md](../design.md#roots-of-trust); the reader's view of the same assumptions is in the [trust model](../trust-model.md). Facts from public documentation name their source; measured facts name the date, machine type and zone of the measurement. A statement marked **To verify** has not been measured.

## How platforms differ

Platforms differ in four places only. The ledger, the deployment, OpenShell's read-back, the closing step, the policy rules and the access modes are platform-independent.

| Difference | Question | Claims affected |
|---|---|---|
| Hardware evidence | SNP report or TD quote? Can the guest set the report data freely? | P1, and F1 through `rd` |
| Measurement register | Where is the ledger: a CPU register, or a host-managed vTPM? | P2, and through P2 every claim that reads the ledger: D1, W1, W2, F1, and S1's release ID |
| Instance identity | Who signs "which machine this is"? Is it bound to the hardware evidence? | P3 |
| Firmware reference values | Does anyone publish signed firmware measurements, or can they be computed? | P4, and how much of the boot chain S1 covers |

## Summary

| Platform | Hardware evidence | Ledger register | Ledger protected by | Instance identity | Firmware reference |
|---|---|---|---|---|---|
| `mock` | software report, signed by a per-run Ed25519 key | software PCR 8 | nothing (simulation) | none | synthetic PCR values |
| `gcp-snp` (N2D) | SNP report | vTPM PCR 8 | Google's host (assumed) | Google AK certificate | PCR 0 and 2 recorded by trust on first use (TOFU); the SNP MEASUREMENT shown, not compared |
| `gcp-tdx` (C3) | TD quote | vTPM PCR 8; with RTMR references also bound by the quote's REPORTDATA | Google's host (assumed); in the `td` anchor, measured guest code at evidence time | Google AK certificate; with RTMR references also MROWNER, set by the host | with RTMR references, MRTD and RTMR0's CFV computed from Google's published firmware binary; without them, MRTD recorded by TOFU; PCR 0 by TOFU |

## Trust per claim

What each claim rests on, by platform. "Proven" means checked against a hardware vendor's or Google's signature; "checked" means checked by vOpenShell code (the verifier, or measured code in the CVM); "assumed" means not checked.

| Claim | `gcp-snp` | `gcp-tdx`, `td+vtpm` (the default with RTMR references) | `gcp-tdx`, `td` | `mock` |
|---|---|---|---|---|
| P1 Genuine TEE | proven: the AMD-signed SNP report (VCEK, ASK, ARK), debug off, VMPL 0, TCB at the floor (R-HW) | proven: the Intel-signed TD quote (PCK, Intel SGX Root CA), Intel's collateral `UpToDate`, debug off (R-HW) | same | nothing; accepted only with `--allow-mock` |
| P2 Same boot | checked: `rd` in REPORT_DATA and `qd` in the vTPM quote, a link made by measured guest code; the ledger in PCR 8 assumed honest (R-PRB) | the same, and the ledger head bound in the Intel-signed REPORTDATA; both anchors required | proven at evidence time: REPORTDATA binds the ledger; assumed: guest root was never compromised before evidence time (`TD_LEDGER`) | software |
| P3 Machine identity | proven: Google's AK certificate names the instance (R-PRA); the AK is bound to the report by guest code | the AK certificate; MROWNER must name the same instance (host-set, R-PRB) | MROWNER only, host-set (assumed) | none (`platform.mock.identity` INFO) |
| P4 Firmware | checked against the manifest: PCRs 0 and 2, recorded by TOFU; the SNP MEASUREMENT shown | checked: MRTD and RTMR0's CFV equal values computed from Google's TDVF binary; RTMR0's host inputs equal reviewed recordings; PCRs 0 and 2 against the manifest | MRTD and RTMR0 required; the PCRs corroborate | synthetic |
| S1 System image | checked through the vTPM: golden PCRs 4, 7, 11, 12, 13 and the release ID (R-PRB, R-PUB) | the golden PCRs, and RTMR1 and RTMR2 equal to predictions from the build, RTMR3 zero (R-HW) | RTMR1 to RTMR3 and the release ID required; the PCRs corroborate | synthetic |
| D1, W1, W2 | checked on a ledger anchored by PCR 8 (R-PRB) | anchored by PCR 8 and REPORTDATA | anchored by REPORTDATA (`TD_LEDGER`) | software |
| F1 Fresh | checked: the caller's nonce in `rd`, the TLS key equal to ENDPOINT_KEY | same | same | same |

A gcp-tdx manifest without RTMR references is appraised like gcp-snp, with the TD quote in place of the SNP report: MRTD against a TOFU value, RTMR0 to RTMR3 reported, not appraised. The rules are in [design appendix E](../design.md#e-gcp-tdx-rtmr-appraisal-normative).

## `mock`

A software stand-in for the hardware report and the vTPM, for unit tests and local runs ([platforms/mock](../../platforms/mock/README.md)). It proves nothing about a real machine.

| Aspect | Fact |
|---|---|
| Evidence | `MockEvidence`: a report and a quote over a software PCR bank, signed by an Ed25519 key that `vopenshell-attestd --platform mock --allow-mock` generates per run or loads from its state directory (`crates/attestd/src/platform/mock.rs`) |
| PCRs | PCR 8 holds the ledger; every other PCR i is `SHA-256("vopenshell.mock.pcr" ‖ [i])`, so golden PCR checks can be exercised |
| Ledger protected by | nothing |
| Instance identity | none |
| Rules | the verifier refuses mock evidence unless the caller passes `--allow-mock`; `--mock-signer B64` pins the signer; the claim tree then carries "mock platform: nothing is proven about hardware" |
| Mock-only settings | the owner key, access mode, `live` scope, supervisor image pin and unit IDs come from attestd's command line; the controller can spawn the gateway itself |
| Tooling | `tests/e2e-local/run.sh` runs attestd, the guest endpoint and controller, and the pinned upstream gateway on the host's Docker |

## `gcp-snp`: Google Cloud N2D with AMD SEV-SNP

The ledger rests on Google's host, so P2 and every claim that depends on it carry the assumption that the host is honest.

| Aspect | Fact |
|---|---|
| Machine | `n2d-standard-4` (4 vCPUs, 16 GiB), `--min-cpu-platform "AMD Milan"`, `us-central1-a` by default |
| Evidence | an SNP attestation report with `REPORT_DATA = rd`, requested by attestd from `/dev/sev-guest` at VMPL 0; attestd never requests the extended report. The verifier fetches the VCEK through the client from AMD's key distribution service |
| Boot chain | the SNP launch measurement covers the firmware only. The UKI, its command line (with the release ID) and the Secure Boot state are measured into the vTPM, not into the SNP report. vOpenShell boots a UKI without GRUB |
| Ledger register | vTPM PCR 8 (SHA-256 bank) |
| Ledger protected by | Google's host: Google manages the vTPM outside the TEE |
| Binding | the SNP report first, with `rd` as report data; then a vTPM quote whose qualifying data `qd` covers `rd` and the report's hash. Measured guest code makes this link, not hardware |
| Instance identity | a Google-issued AK certificate (NV `0x01c10000`) with an instance-identity extension (project, zone, instance). The AK is not cryptographically bound to the SNP report |
| Firmware reference values | Google publishes signed launch endorsements for its firmware; the verifier does not check them. It compares PCR 0 and PCR 2 with TOFU recordings and shows the SNP MEASUREMENT without comparing it |
| Roots beyond R-HW | R-PRB (Google's host) for P2 and everything that depends on it, S1 included; R-PRA (Google's AK certificate) for P3 |
| What the SNP report adds | the AMD-signed TCB version, debug off, and a firmware measurement. This catches misconfiguration; it does not stop a malicious host |

**Measured** (N2D, AMD Milan, `us-central1-a`; on 2026-10-06, Secure Boot without keys on 2026-10-10):

- The SNP report is version 5, signed by a VCEK (not a VLEK) that chains to the Milan ARK and ASK; the guest runs at VMPL 0 without an SVSM.
- PCR 8 is zero at boot in a GRUB-free UKI boot, and nothing but attestd extends it, so it can carry the ledger.
- PCR 7 is stable across boots of one image; PCRs 12 and 13 are zero.
- With the appliance's Secure Boot databases (an unsigned UKI admitted by its Authenticode hash in db, a PK and KEK whose private keys nobody has; [Secure Boot databases](../../platforms/gcp-snp/appliance/secureboot/README.md)), a `prod` image booted with Secure Boot on, and its quoted PCR 4 and PCR 7 equaled the values computed offline from the build. An image whose db held another UKI's hash failed with `Security Violation`.
- The AK certificate chains in 3 certificates to Google's EK/AK root and names `project/zone/instance`.

**Open questions.**

- Google's tools include an SVSM vTPM path. Whether production N2D machines use it is undocumented (**To verify**). If they did, P2 could rest on the CPU and Google-signed artifacts instead of the host.
- Whether ACPI and other platform measurements are stable across zones (**To verify**).
- How host maintenance events behave on SNP machines. The VM is created with `TERMINATE` on maintenance: maintenance means a reboot, and a new boot starts a new ledger.

**Sources.**

- Google, Confidential VM attestation: <https://docs.cloud.google.com/confidential-computing/confidential-vm/docs/attestation>
- Google, measurement register contents: <https://docs.cloud.google.com/confidential-computing/confidential-vm/docs/measurement-register-contents>
- Google, verifying firmware: <https://docs.cloud.google.com/confidential-computing/confidential-vm/docs/verify-firmware>
- `go-tpm-tools`: <https://github.com/google/go-tpm-tools>; `go-sev-guest`: <https://github.com/google/go-sev-guest>; `gce-tcb-verifier`: <https://github.com/google/gce-tcb-verifier>
- AMD SEV developer resources: <https://www.amd.com/en/developer/sev.html>

## `gcp-tdx`: Google Cloud C3 with Intel TDX

The same appliance as gcp-snp, with the same Google vTPM; the hardware half of the evidence is an Intel TD quote ([platforms/gcp-tdx](../../platforms/gcp-tdx/README.md)). By default the ledger rests on Google's host as on gcp-snp. A release that carries RTMR references lets the verifier appraise the TD's own registers and, in the `td` anchor, rest a result on the TD quote alone.

| Aspect | Fact |
|---|---|
| Machine | `c3-standard-4` (4 vCPUs, 16 GiB, Sapphire Rapids), `us-central1-a` by default; GCE refused to create a TDX VM of `c3-highmem-4` |
| Evidence | a TD quote (format version 4) with `REPORTDATA = rd`, requested through configfs-tsm (`/sys/kernel/config/tsm/report`, provider `tdx_guest`), signed by the quoting enclave on the host with a PCK certificate that chains to the Intel SGX Root CA. The client fetches Intel's collateral (TCB info, QE identity, PCK CRL, root CA CRL) from Intel PCS |
| Boot chain | MRTD measures the TDVF firmware. RTMR0 holds the firmware configuration (the host-supplied TD HOB, ACPI tables and boot variables) and the Secure Boot variables; RTMR1 the boot path (the GPT and the UKI); RTMR2 systemd-stub's measurements of the UKI's sections, the command line among them; RTMR3 stays zero |
| Ledger register | vTPM PCR 8, as on gcp-snp. RTMR3 would be inside the quote, but the image's kernel (Debian trixie's Linux 6.12) offers no RTMR extension to user space; Linux 6.16 extends RTMRs through sysfs under `/sys/devices/virtual/misc/tdx_guest/measurements/` |
| Ledger protected by | Google's host. With RTMR references, the `td+vtpm` anchor also requires the ledger head bound in REPORTDATA; the `td` anchor relies on REPORTDATA alone, which holds at evidence time only, because on Linux 6.12 any guest root process can request a quote with any REPORTDATA |
| Instance identity | Google's AK certificate, as on gcp-snp, bound to the quote by measured guest code (`qd` hashes the whole quote). The quote's MROWNER is set by Google's host to the SHA-384 of the instance's ID, project number and zone ([design E.5](../design.md#e5-mrowner)); with RTMR references the verifier requires it to name the AK certificate's instance |
| Firmware reference values | Google publishes the TDVF binary and signed MRTD endorsements. With RTMR references, MRTD and RTMR0's configuration-volume digest (CFV) are computed from the published binary, pinned by its SHA-384 (`platforms/gcp-tdx/pins.env`, `firmware.json`); without them, MRTD is recorded by TOFU. Google's endorsement is not checked |
| Roots beyond R-HW | R-PRB for P2 and its dependents (except in the `td` anchor) and for MROWNER; R-PRA for the AK certificate. RTMR0's host inputs have no published reference values: they are compared with reviewed recordings per machine type, and the ACPI code is not inspected. The quoting enclave runs on the host; the verifier checks its report against Intel's QE identity |

**Measured, probe VM and appliance** (`c3-standard-4`, `us-central1-a`, 2026-10-09; [test data](../../crates/verifier/tests/data/gcp-tdx-2026-10-09/README.md)):

- configfs-tsm returns quotes with provider `tdx_guest` and a 64-byte `inblob`. The quote is format version 4, attestation key type 2 (ECDSA P-256), TEE type 0x81, with Intel's QE vendor ID; on the probe the `outblob` was 8000 bytes, a 4935-byte quote and zero padding. Its certification data is type 6 (the QE report) with the PCK chain as PEM (type 5) inside: the PCK certificate, "Intel SGX PCK Platform CA" and "Intel SGX Root CA". FMSPC `00806f050000`.
- TD attributes `0x10000000` (only SEPT_VE_DISABLE; DEBUG clear), XFAM `0x602e7`, TEE_TCB_SVN `0f 01 0a ...` (TDX module `TDX_01`), MRTD `c1ee9c16...70a5`.
- Intel PCS collateral for that FMSPC had `tcbEvaluationDataNumber` 20, with the platform, the TDX module and the QE `UpToDate`.
- The vTPM is there, with the same AK NV indices as on N2D, and its AK certificate chains to Google's EK/AK root. PCR 0 (`0cca9ec1...f802`) differs from N2D. The firmware measures the GPT and the UKI into PCR 2, and PCR 4 holds only constant events, so `boot.firmware` ("Firmware PCRs 0 and 2") covers the UKI on gcp-tdx. PCRs 12 and 13 are zero. PCR 8 was zero when attestd started, so the vTPM's PCR 8 can carry the ledger on C3 as on N2D.
- attestd reached `gateway_ready` about 40 s after the VM was created.

**Measured, CC event log and RTMRs** (probe VMs on Google's stock Ubuntu 24.04 and Debian 13 images, 2026-10-14, [test data](../../crates/protocol/tests/data/ccel/README.md); and the appliance with RTMR references, 2026-10-15, [platforms/gcp-tdx](../../platforms/gcp-tdx/README.md)):

- Linux exposes the CC event log as `/sys/firmware/acpi/tables/CCEL` (56 bytes, CC type 2) and `/sys/firmware/acpi/tables/data/CCEL` (mode 0400, root), on 6.12 too. The log area is 262,144 bytes, SHA-384 only, with a Spec ID event of PCR index 1; the rest after the used part is `0xFF`.
- Each log replays exactly to RTMR0 to RTMR3 of a quote taken on the same VM; RTMR3 is zero. In the CC event log, event type 0xA in RTMR0 is `EV_PLATFORM_CONFIG_FLAGS` ("ACPI DATA").
- On the appliance in the supported configuration, the log held 35 events (RTMR0 15, RTMR1 6, RTMR2 12); MRTD, RTMR1 and RTMR2 equaled the values computed from Google's TDVF binary and the build, RTMR3 was zero, and RTMR0 was the template of a listed host.
- MRTD, the TD attributes and XFAM were the same on `c3-standard-4` and `c3-standard-8` (16 and 32 GiB). `c3-standard-8` differed from `c3-standard-4` only in RTMR0's TD HOB and three ACPI tables; its boot variables were the same. The vTPM event logs of two of about 67 `c3-standard-4` VMs showed a second ACPI variant; `platforms/gcp-tdx/rtmr0-hosts.json` records both.
- After a stop and start, MRTD and RTMR0 to RTMR3 were unchanged on the appliance (2 GB boot disk); a 50 GB boot disk gave the same values on its first boot.
- With Secure Boot off, RTMR0 (the SecureBoot variable, and no db authority event) and RTMR1 (one more boot services application event) changed, and RTMR2 did not. A debug image's RTMR0, RTMR1 and RTMR2 differ from the prod image's.
- A non-volatile UEFI variable written in the guest survived a stop and start, so the UEFI variable store is host-backed. `/sys/firmware/qemu_fw_cfg` is absent, so the guest cannot recompute the ACPI tables from their source.
- MROWNER was the SHA-384 of the instance's ID, project number and zone on every VM checked; the formula reproduces the MROWNER of the committed gcp-tdx reports in `tests/fixtures/reports/`.

**Open questions.**

- How the TD HOB, ACPI tables, boot variables, TD attributes, XFAM and MRTD vary on other machine types and memory sizes, per region, host generation and maintenance restart, and how often new ACPI variants appear (**To verify** on hardware). An unrecorded variant FAILs `boot.tdx_rtmr0`.
- Whether GCE's TDX UEFI variable store could present one db when RTMR0 measures it and another when the firmware loads an image; the guest can observe only persistence (**To verify** with Google's documentation).
- Whether Google's firmware updates change MRTD and the CFV together, as the paired reference assumes (**To verify**).
- How host maintenance behaves on C3, and C4 machines (**To verify**).
- MRCONFIGID and MROWNERCONFIG are not checked.

**Sources.**

- The Google pages listed under `gcp-snp`, which cover TDX as well.
- Intel SGX Root CA: <https://certificates.trustedservices.intel.com/Intel_SGX_Provisioning_Certification_RootCA.cer>, fetched 2026-10-09 (pinned in [crates/verifier/anchors](../../crates/verifier/anchors/README.md)).
- Intel PCS API v4, as the client uses it: TCB info `https://api.trustedservices.intel.com/tdx/certification/v4/tcb?fmspc=<FMSPC>`, QE identity `https://api.trustedservices.intel.com/tdx/certification/v4/qe/identity`, PCK CRL `https://api.trustedservices.intel.com/sgx/certification/v4/pckcrl?ca=platform|processor&encoding=der`, root CA CRL <https://certificates.trustedservices.intel.com/IntelSGXRootCA.der>.
- Linux TDX guest sysfs ABI: <https://kernel.org/doc/Documentation/ABI/testing/sysfs-devices-virtual-misc-tdx_guest>
- EDK2 TDX measurement code: <https://github.com/tianocore/edk2/blob/master/OvmfPkg/IntelTdx/TdxMeasurementLib/TdxMeasurementCommon.c>
- `go-tdx-guest`: <https://github.com/google/go-tdx-guest>; `dcap-qvl`: <https://crates.io/crates/dcap-qvl>

## Physical attacks

Every platform above assumes that nobody attacks the machine physically, and both AMD and Intel exclude physical attacks from their threat models. DIMM-interposer attacks published in 2025 and 2026 ([Battering RAM](https://batteringram.eu/), [TEE.fail](https://tee.fail/), [DDRop](https://ddropattack.eu/)) report replay against SEV-SNP and forged or extracted TDX attestation material (the authors' claims; **To verify** against the papers). On Google Cloud this means trusting Google's data centers. Every result lists "physical attacks, side channels and availability" as not proven.

## Adding a platform

Platforms that are not implemented, such as self-hosted SEV-SNP, are listed in the [Out of scope](../design.md#out-of-scope) section of the design. A new platform touches these places, and the platform-independent core (the ledger, the deployment, the policy rules, the closing step) stays as it is:

- `Platform` and the evidence and manifest formats in `crates/protocol`, with vectors and the Python oracle;
- a verifier profile (`crates/verifier/src/profiles/`) and evidence module with its trust anchors (`crates/verifier/anchors/`), and its claim-tree shape (`appraise::shape`, whose match on `Platform` is exhaustive, so a new platform cannot inherit another's shape) and `not_proven` items;
- an attestd backend (`crates/attestd/src/platform/`);
- the client's collateral (`crates/client/src/collect.rs`);
- an image overlay and the `--platform` option of the shared build and deploy scripts;
- the real-hardware test (`tests/gcp/run.sh` or its counterpart) and the platform's facts on this page, with sources and **To verify** markers.

`gcp-tdx` shows the extent: it added the `tdx` evidence section, the manifest's `tdx` reference, a verifier profile with the Intel root, an attestd backend, the client's Intel collateral and a one-file overlay over the gcp-snp appliance.
