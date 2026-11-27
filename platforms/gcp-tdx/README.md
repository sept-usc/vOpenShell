# Platform: gcp-tdx

Google Cloud C3 confidential VMs with Intel TDX, plus the same Google host-managed vTPM as [gcp-snp](../gcp-snp/README.md). The appliance image, the guest services, the ledger and the vTPM half of the evidence are those of gcp-snp; the hardware half is an Intel TD quote instead of an AMD SEV-SNP report.

Status: implemented in the build, deploy and test scripts and in the crates, and tested on real hardware. On 2026-10-27 the real-hardware test, `tests/gcp/run.sh --platform gcp-tdx`, ran all ten modes on the prod image `vos-tdx-prod-940dea1f754a` and passed 583 of 583 checks, the RTMR, MRTD and MROWNER checks included. A release carries RTMR references, with which the verifier appraises the TD's runtime registers and can anchor a result on the TD quote alone ([below](#rtmr-references)); the VM configurations they predict are [below](#supported-vm-configuration). The platform's first measurements on GCP, of 2026-10-09, are under [Measured on GCP](#measured-on-gcp).

- [`appliance/`](appliance/): an overlay over the shared appliance in [`platforms/gcp-snp/appliance`](../gcp-snp/appliance/README.md). It holds a single file, the drop-in `vopenshell-attestd.service.d/10-gcp-tdx.conf`, which runs `vopenshell-attestd --platform gce-tdx` after `sys-kernel-config.mount` and `modprobe@tdx_guest.service`.
- [`deploy/`](deploy/README.md): how to run the shared deploy scripts for gcp-tdx (`--platform gcp-tdx` or `VOS_PLATFORM=gcp-tdx`).

## What differs from gcp-snp

| | gcp-snp | gcp-tdx |
|---|---|---|
| Machine | `n2d-standard-4`, `--min-cpu-platform "AMD Milan"` | `c3-standard-4` (Sapphire Rapids; no minimum CPU platform) |
| `--confidential-compute-type` | `SEV_SNP` | `TDX` |
| Image | `vos-snp-<variant>-<12 hex>`, family `vos-snp`, guest OS features `UEFI_COMPATIBLE,SEV_CAPABLE,SEV_SNP_CAPABLE,GVNIC,VIRTIO_SCSI_MULTIQUEUE` | `vos-tdx-<variant>-<12 hex>`, family `vos-tdx`, `UEFI_COMPATIBLE,TDX_CAPABLE,GVNIC,VIRTIO_SCSI_MULTIQUEUE`, label `platform=gcp-tdx`. Each image has only its own platform's features, so GCE refuses an SNP VM from a TDX image and the reverse |
| In the image | `/etc/vopenshell/platform` = `gcp-snp` | `gcp-tdx`, and attestd's drop-in. The build checks `CONFIG_INTEL_TDX_GUEST`, `CONFIG_TDX_GUEST_DRIVER`, `CONFIG_TSM_REPORTS` and `CONFIG_CONFIGFS_FS` instead of `CONFIG_SEV_GUEST` |
| attestd | `--platform gce`: SNP report from `/dev/sev-guest` | `--platform gce-tdx`: TD quote from configfs-tsm |
| Hardware evidence | SNP report, `REPORT_DATA` = rd | TD quote v4, `REPORTDATA` = rd |
| Its chain | VCEK, ASK, AMD ARK | PCK certificate (in the quote), PCK Platform or Processor CA, pinned Intel SGX Root CA; plus Intel PCS collateral (TCB info, QE identity, CRLs) |
| vTPM quote | `qualifyingData` = qd = H(rd, H(SNP report)) | qd = H(rd, H(the whole quote)) |
| Ledger | Google vTPM PCR 8 | Google vTPM PCR 8 (below) |
| Manifest hardware reference | `tcb_floor` (SNP TCB) | `tdx.mrtd`, `tdx.min_tcb_evaluation_data_number` and, from `scripts/build-image.sh`, the RTMR references (`tdx.firmware_sha384`, `rtmr1`, `rtmr2`, `rtmr0`); no `tcb_floor` |
| Claims | `platform.snp`, `platform.snp.report_data` | `platform.tdx`, `platform.tdx.report_data`, `boot.tdx_mrtd`; with RTMR references also `boot.tdx_rtmr0` to `boot.tdx_rtmr3`, `boot.tdx_ccel` and `platform.tdx.mrowner` |
| Golden PCRs | recorded on N2D; the UKI in PCR 4 | recorded separately: PCR 0 differs on C3, the GPT and the UKI are in PCR 2, PCR 4 is constant |
| Quota | `N2D_CPUS` | `C3_CPUS` |

Everything else is the same: the image contents apart from the drop-in and `/etc/vopenshell/platform`, how the release ID is derived (the dm-verity root hash), the units, the network, the access modes, the deployment, the vTPM AK certificate chain to Google's root, and the clients and their reports. Because those two files differ, the two images have different release IDs and UKIs, so their golden PCRs differ too, and each platform's `release.json` is recorded separately.

## Why the ledger stays in the vTPM

TDX has run-time measurement registers (RTMR0 to RTMR3) that the TD quote covers, and RTMR3 is the natural place for an application ledger. The image's kernel cannot use it: Debian trixie ships Linux 6.12, whose TDX guest driver offers no RTMR extension to user space (extension through sysfs came with Linux 6.16), and whose `/dev/tdx_guest` returns only a TDREPORT, not a quote. So, as on gcp-snp, the ledger is extended into the Google vTPM's PCR 8 and quoted by the vTPM. The consequences are the same as on gcp-snp:

- the ledger and the PCRs are only as honest as Google's host and vTPM;
- the TD quote and the vTPM quote are bound by measured guest code (rd in REPORTDATA, qd in the vTPM quote's extraData), not by hardware.

Moving the ledger to RTMR3 needs a kernel of 6.16 or later in the image. With RTMR references, the `td` anchor anchors the ledger through the TD quote's REPORTDATA instead of PCR 8; that binding is Intel-signed but holds at evidence time only, because any root process in the guest can request a quote with any REPORTDATA ([below](#the-two-anchors)).

## How the quote is obtained

attestd creates a directory under `/sys/kernel/config/tsm/report`, checks that its `provider` is `tdx_guest`, writes the 64 bytes of rd to `inblob`, reads the quote from `outblob` and checks `generation` before and after (another writer would change it). The kernel gets the quote from the host's quoting enclave with a TDVMCALL; nothing else in the guest is involved (no vsock, no quote service).

The unit sandbox allows this: `ProtectSystem=strict` leaves `/sys` and its submounts (configfs) writable, and attestd cannot load modules itself (`ProtectKernelModules=yes`), so `modprobe@tdx_guest.service` loads `tdx_guest` (with `tsm` and `configfs`) before attestd starts. udev also loads it from the CPU's modalias. Without a `tdx_guest` provider attestd fails closed: FAULT and power-off.

## Intel collateral

Verifying a TD quote needs Intel's collateral besides the quote: the TCB info for the platform's FMSPC, the QE identity, the PCK CRL and the Intel root CA's CRL. The `vopenshell` client downloads them from Intel's Provisioning Certification Service (`api.trustedservices.intel.com` and `certificates.trustedservices.intel.com`, https only) and caches them in its state directory. Missing collateral makes the verdict NOT_READY, never PASS. The platform's TCB status, the TDX module's and the quoting enclave's must all be `UpToDate`.

## MRTD and the TCB evaluation number: trust on first use

`platforms/gcp-snp/deploy/record-golden.sh --platform gcp-tdx` records, from the first boot of the exact image:

- the golden PCRs, as on gcp-snp. PCR 7 and PCR 2 (on gcp-tdx the GPT and the UKI) must equal the values computed from the build; PCR 0, PCR 4 (constant on gcp-tdx) and PCR 11 are recorded on first use alone;
- `tdx.mrtd`, the TD quote's MRTD (the measurement of the initial TD contents, Google's virtual firmware), read at offset 184 of the appraised quote;
- `tdx.min_tcb_evaluation_data_number`, the smaller `tcbEvaluationDataNumber` of the TCB info and the QE identity that the appraisal used (from its collateral cache), unless `--tdx-min-tcb-eval N` sets it. The verifier then refuses collateral older than that.

This is how `record-golden.sh` records a `release.json` without RTMR references, which the verifier appraises in the Legacy mode ([design E.6](../../docs/design.md#e6-modes)). For such a release, a PASS of `boot.tdx_mrtd` means "the same virtual firmware as the recorded boot". It does not prove that the firmware is Google's: the MRTD is not checked against Google's signed launch endorsement. RTMR0 to RTMR3 are shown but not appraised (RTMR0 holds host-supplied ACPI tables). A release with RTMR references takes its MRTD from Google's firmware binary instead ([below](#rtmr-references)).

## RTMR references

`scripts/build-image.sh --platform gcp-tdx` writes reference values for the TD's own registers into `release.json` (`tdx.firmware_sha384`, `tdx.rtmr1`, `tdx.rtmr2`, `tdx.rtmr0`, and an `mrtd` computed rather than a zero placeholder). The verifier then appraises RTMR0 to RTMR3 and MROWNER in the Intel-signed quote. The normative rules are in [design appendix E](../../docs/design.md#e-gcp-tdx-rtmr-appraisal-normative); the reader's explanation is in the [trust model](../../docs/trust-model.md).

| Reference | Produced by | Rests on |
|---|---|---|
| `mrtd`, `rtmr0.cfv`, `firmware_sha384` | `secureboot.py firmware` on Google's TDVF binary, which `pins.env` pins and `firmware.json` lists | Google's published binary being the one GCE loads; Google's signed endorsement is not checked |
| `rtmr1` | `secureboot.py rtmr` from `disk.raw` (its GPT) and `uki.efi` (its Authenticode SHA-384), with the firmware's EFI actions and separator | The reproducible build; GCE's TDVF writing one separator and ExitBootServices succeeding at once; a GPT nothing rewrites |
| `rtmr2` | `secureboot.py rtmr` from `uki.efi`: the 12 section events systemd-stub 257 measures | The reproducible build; a vTPM attached (without one, the kernel's EFI stub adds events) |
| `rtmr0.secure_boot`, `rtmr0.db_authority` | `secureboot.py rtmr` from the committed PK, KEK and dbx and the build's db | The Secure Boot databases GCE enrolls from the image |
| `rtmr0.hosts` | `rtmr0-hosts.json`: the TD HOB, ACPI variants, boot variables, TD attributes and XFAM of each machine type, recorded from a boot and reviewed | Trust on first use of the host's inputs; the ACPI code is not inspected |
| RTMR3 | none: it must be zero | Linux 6.12 extends no RTMR |

The quote's MROWNER must name the AK certificate's instance and any `--expect-gce-instance`: on GCE it is SHA-384 of `{"instanceId":ID,"numericalProjectId":N,"zone":"Z"}`, observed on every committed quote and probe, not documented by Google.

### The two anchors

With RTMR references, the client verifies in `td+vtpm` mode by default: the vTPM claims of a release without references stay required, the RTMR claims and MROWNER are added, and the ledger must replay to both PCR 8 and the head REPORTDATA binds. Image identity then holds if either Intel's quote or Google's vTPM is sound; the ledger's extend-only history and the machine identity still rest on Google's host.

`--tdx-anchor td` rests the result on the TD quote alone: MRTD and the RTMRs identify the image, REPORTDATA binds the ledger, and the vTPM claims only corroborate (a FAIL stays a FAIL). Such a PASS does not prove that earlier ledger events were not rewritten (any guest root process can request any REPORTDATA on Linux 6.12), that the VM runs on Google Cloud or which instance it is (MROWNER is host-set, and Google's firmware and host inputs can be reproduced on other TDX hardware), anything about the host's inputs beyond digest equality (the UEFI variable store is host-backed), measurements only the vTPM holds (PCRs 9, 11, 12 and 13), or anything against extracted Intel attestation keys. Secure Boot is what keeps initrd, microcode and devicetree add-ons out in `td`: systemd-stub 257 measures them only into the TPM. The result's not-proven list says all of this.

### The CC event log

attestd reads the TD firmware's CC event log once at start (`/sys/firmware/acpi/tables/data/CCEL`, mode 0400; the image checks `CONFIG_ACPI`) and the endpoint sends it in `tdx.ccel_b64` to clients that ask with `include_ccel`. The client asks whenever the manifest has RTMR references; `vopenshell collect --with-ccel` saves evidence with it. The log is unauthenticated: the verifier uses it only when it replays to the quote's RTMRs, to say which RTMR0 slot differs or to print a host entry, and no claim needs it to pass. A missing or unusable log makes `boot.tdx_ccel` INFO; attestd starts without it. `scripts/lib/secureboot.py ccel` lists a saved log, replays it against the quote and names the firmware binary the SP800-155 event points to.

### Supported VM configuration

The references predict the VM that `create-vm.sh --platform gcp-tdx` creates: one persistent boot disk created from the image, Secure Boot, the vTPM and integrity monitoring on, and a machine type that `rtmr0-hosts.json` lists: `c3-standard-4` (two ACPI variants) or `c3-standard-8` (one). Other configurations are not supported: each one tried or modeled below fails a register check, cannot be created or leaves attestd unable to start. On 2026-10-15 these ran on GCP with the prod image of release `2ac4b8e9…` and its debug image:

| Configuration | Observed |
|---|---|
| `c3-standard-4` as `create-vm.sh` creates it | PASS in `td+vtpm` on each of the 13 prod-image VMs appraised (three by hand, ten by `run.sh`), and in `td` on the three by hand and `run.sh`'s `private` and `public` VMs, with RTMR0 `eb9a0e78…`, RTMR1 `8e76e7b2…` and RTMR2 `fb42cb39…` as predicted and RTMR3 zero. The debug image's `private` VMs had its release's values and PASSed in both anchors |
| A 50 GB boot disk (the image is 2 GB) | PASS: the GPT and RTMR1 are unchanged |
| A stop and start | PASS: RTMR0 to RTMR3 unchanged |
| `c3-standard-8` | RTMR0 `9d6d3a2d…`: other TD HOB and ACPI tables. Against a release listing only `c3-standard-4`, `boot.tdx_rtmr0` FAILs alone, and PASSes with the printed host entry as `--tdx-host-reference`; a release with that entry PASSes |
| `c3-highmem-4` | GCE refuses to create a TDX VM of this type |
| Secure Boot off | `boot.tdx_rtmr0` (SecureBoot is `00` and the db authority event is missing) and `boot.tdx_rtmr1` (one more boot services application event) FAIL, and the vTPM's `boot.firmware` and `boot.golden_pcrs` |
| The debug image appraised against the prod manifest | `boot.tdx_rtmr0` (db holds the other UKI's hash; the prediction before these runs had not named it), `boot.tdx_rtmr1`, `boot.tdx_rtmr2` and `boot.release_id` FAIL, and `boot.firmware` and `boot.golden_pcrs` |

By the event model and the verifier's vectors, these also fail. Of them, only the ACPI case has been checked against hardware evidence: `tests/gcp/run.sh` appraises a `c3-standard-4` VM's evidence in `td` against a manifest copy whose hosts lack its ACPI tables, and like the `c3-standard-8` case above it FAILs `boot.tdx_rtmr0` alone. None of the others has been tried on hardware:

| Change | Fails |
|---|---|
| A second disk, or a machine type with local SSDs (`-lssd`) | `boot.tdx_rtmr0` (other boot variables); possibly `boot.tdx_rtmr1` |
| A boot disk recreated from a snapshot | `boot.tdx_rtmr0` (GCE's default Secure Boot databases) |
| An ACPI variant not in `tdx.rtmr0.hosts` | `boot.tdx_rtmr0` |
| Google firmware other than the pinned one | `boot.tdx_mrtd` and `boot.tdx_rtmr0` |
| No vTPM, if GCE allows it on C3 | attestd needs the vTPM and does not start; the kernel's EFI stub would also change RTMR2 |

### Maintaining the reference files

The three files are reviewed through pull requests. None is part of the image, so changing them changes `release.json` but not the image or its release ID. `scripts/test-build-checks.sh` and `python3 scripts/lib/test_secureboot.py` check them.

**New Google firmware.** A VM started after Google rolls out new firmware boots that firmware. MRTD and the CFV both come from the binary, so both are expected to change (To verify on a real rollout), and `boot.tdx_mrtd`, `boot.tdx_rtmr0` or both FAIL until a release names the new binary. Save that VM's evidence with its CC event log, with `HOST` set to the VM's address:

```shell
vopenshell collect --endpoint "$HOST:443" --with-ccel --save-evidence evidence.json
```

List the log's events. The line `firmware named by an SP800-155 event` gives the binary's URL, whose file name is the binary's SHA-384:

```shell
python3 scripts/lib/secureboot.py ccel evidence.json
```

Set `FW` to that SHA-384, replacing the example value, which is the current pin:

```shell
FW=53c558fe06714203d7428484c46ee7c0b9df748a9789e173421c28d097115b30efb8476304617532488ab40c3122db88
```

Then fetch the binary and compute its MRTD and CFV; the command refuses a file whose SHA-384 is not `FW`:

```shell
curl -fsSLo "$FW.fd" "https://storage.googleapis.com/gce_tcb_integrity/ovmf_x64_csm/$FW.fd"
python3 scripts/lib/secureboot.py firmware "$FW.fd" --expect-sha384 "$FW"
```

Replace the one entry of `firmware.json` with the new `sha384`, `mrtd` and `cfv` (with its `source_url`, `endorsement_url` and what you checked), set `TDX_FIRMWARE_SHA384` in `pins.env` to the same value in the same change, rebuild and record again. `firmware.json` holds exactly one entry, the pinned firmware, so a release never mixes the MRTD of one binary with the CFV of another.

**A new host.** When a VM's RTMR0 matches no listed host and only the host's events differ, `record-golden.sh` prints its host entry and stops; `--add-host LABEL` adds it to that `release.json` ([deploy/README.md](deploy/README.md#a-release-with-rtmr-references)). Add the same entry to `rtmr0-hosts.json` with an `observed` note naming the run or VM, so later builds carry it; `build-image.sh` drops `observed` when it copies the hosts. A manifest holds at most 64 ACPI variants over all hosts. A caller who cannot wait for a new manifest can accept a reviewed entry with `vopenshell verify --tdx-host-reference FILE`; an entry from `rtmr0-hosts.json` needs its `observed` member removed for that.

**Status.** On 2026-10-15 a release with RTMR references (prod image `vos-tdx-prod-2ac4b8e99f66`) was recorded, verified, deployed and called on GCP, by hand and by `tests/gcp/run.sh --platform gcp-tdx` ([tests/gcp](../../tests/gcp/README.md#a-release-with-rtmr-references)). On every VM appraised in the supported configuration the CC event log replayed to the quote, MRTD, RTMR1 and RTMR2 were the computed values, RTMR3 was zero and RTMR0 was a listed host's. The models also reproduce RTMR0, RTMR1 and RTMR2 of the TD quotes in the six committed gcp-tdx reports (2026-10-09 and 2026-10-10), and the CC event logs of the probe VMs of 2026-10-14 replay to their quotes ([test data](../../crates/protocol/tests/data/ccel/README.md)). Not yet observed: a firmware rollout, other zones, C4 and host maintenance.

## Measured on GCP

All on 2026-10-09, `c3-standard-4` in `us-central1-a`.

**Probe VM (Ubuntu 24.04), before the image existed:**

- configfs-tsm works on c3-standard-4: provider `tdx_guest`, 64-byte `inblob`. The `outblob` was 8000 bytes: a 4935-byte quote and zero padding.
- Quote version 4, attestation key type 2 (ECDSA P-256), TEE type 0x81, Intel's QE vendor ID; certification data type 6 (QE report) with the PEM PCK chain (type 5) inside; FMSPC `00806f050000`.
- TD attributes `0x10000000` (only SEPT_VE_DISABLE; DEBUG off), XFAM `0x602e7`, TDX module `TDX_01`.
- TCB status `UpToDate` against Intel's TCB info for that FMSPC (`tcbEvaluationDataNumber` 20).
- The vTPM is there, with the same AK NV indices as on N2D; PCR 0 differs from SNP.

The probe's quote and the Intel collateral of that day are test data of the verifier ([`crates/verifier/tests/data/gcp-tdx-2026-10-09/`](../../crates/verifier/tests/data/gcp-tdx-2026-10-09/README.md)).

**This appliance by hand (image `vos-tdx-prod-420486ddbe49`, with attestd and the guest built from commit 3e8e008, and the CLI of commit 73cb8e6):**

- attestd reached `gateway_ready` about 40 s after the VM was created.
- attestd returned a 4935-byte quote (format version 4). It removes zero padding after the quote's declared length, but does not log the size of the `outblob` it read, so the appliance's `outblob` size is not on record (the probe's was 8000 bytes, above). TD attributes `0x10000000` (SEPT_VE_DISABLE only), XFAM `0x602e7`, MRTD `c1ee9c16...70a5`, TEE_TCB_SVN `0f 01 0a ...` (TDX module `TDX_01`), FMSPC `00806f050000`. The PCK certificate is issued by the Intel SGX PCK Platform CA.
- Intel's collateral (`tcbEvaluationDataNumber` 20): platform, TDX module and QE `UpToDate`.
- The vTPM AK certificate chains to Google's EK/AK root, as on gcp-snp.
- PCR 0 `0cca9ec1...f802` (Google's TDX firmware), PCR 2 `f6e74fad...`; PCR 7 equaled the gcp-snp image's, because both then used the same Secure Boot keys, and the custom PK, KEK and db were accepted on a TDX image; PCRs 12 and 13 are zero.
- Note of 2026-10-10: images built since are unsigned and their db holds the UKI's own hash ([Secure Boot databases](../gcp-snp/appliance/secureboot/README.md)), so PCR 7 differs per platform, variant and release. On gcp-tdx the firmware measures the GPT and the UKI into PCR 2, and PCR 4 holds only constant events; the verifier's claim `boot.firmware` ("Firmware PCRs 0 and 2") therefore covers the GPT and the UKI too.
- `record-golden.sh --platform gcp-tdx` recorded the golden PCRs, the MRTD and a minimum `tcbEvaluationDataNumber` of 20; the verification with the completed manifest passed.
- `vopenshell verify --stage pre-deploy` passed, with `platform.tdx`, `platform.tdx.report_data` and `boot.tdx_mrtd` PASS.
- The [private-agent example](../../examples/private-agent/README.md) deployed as the boot's only deployment, and the provisioning identity was destroyed. A verified call passed; the agent's `/zen` reached the host its policy allows, and `/blocked` was refused by policy (`policy_denied`). A report saved in that session checked as ATTESTATION COMPLETE with `vopenshell report check`.

None of this is a run of `tests/gcp/run.sh`.

**The real-hardware test (`tests/gcp/run.sh --platform gcp-tdx`), on the same image** (runs of the code they name, with that release's deployment modes):

- Run `20261009-160154`, the CLI of commit 7e195de: all eight modes of that release on eight VMs, 854 of 854 checks. This covers what the session by hand did not: allowlist access, the FAULT and power-off, tampered evidence (one byte of the quote's MRTD: `platform.tdx` FAIL), relays, the cross-VM splices of TD quotes, and the Pi agent with real model calls. Every report it wrote with full expectations was complete for both checkers (the fault mode's report, made without an expected policy, is PASS-INCOMPLETE by design), and the gcp-tdx `openssl` recipe passed on the 14 reports of the agent modes it was run on.
- Run `20261009-175727`, the CLI of commit 8316ef4: `private`, `allowlist` and `pi`, 212 of 212 checks, after recording the golden values again with `record-golden.sh --instance` (the AK certificate named the VM, instance 4613829261674190306; the same golden PCRs and MRTD, minimum `tcbEvaluationDataNumber` 20).
- On each of the eleven VMs: a quote of version 4 (4935 bytes, except 4939 bytes on one VM of the first run, whose PCK certificate is 4 bytes longer), TEE_TCB_SVN `0f 01 0a ...` (`TDX_01`), TD attributes `0x10000000`, XFAM `0x602e7`, MRTD `c1ee9c16...70a5`, FMSPC `00806f050000`, the PCK Platform CA, `UpToDate` at `tcbEvaluationDataNumber` 20, and an AK certificate naming the VM.

Not yet measured: other zones, C4, and how host maintenance behaves on C3.

## Bring-up order

1. `scripts/build-vopenshell.sh` (attestd with `tpm,snp,tdx`), then `scripts/build-image.sh --platform gcp-tdx --variant debug`.
2. Upload it and create a VM ([deploy/README.md](deploy/README.md)); read `gcloud compute instances get-serial-port-output`.
3. Build `prod`, upload it, create a VM, run `record-golden.sh --platform gcp-tdx`.
4. `tests/gcp/run.sh --platform gcp-tdx --modes private --yes`, then all modes.
5. Rebuild gcp-snp and record its golden PCRs again: the attestd binary changed for both images.

All five steps were done on 2026-10-09: step 3 by hand (above), step 4 in runs `20261009-160154` and `20261009-175727`, and step 5 in the gcp-snp runs `20261009-162100` (image `vos-snp-prod-fc94080f70b1`, golden PCRs recorded again, 314 of 314 checks) and `20261009-180313`.
