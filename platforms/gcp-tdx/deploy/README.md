# gcp-tdx deployment

gcp-tdx uses the deploy scripts in [`platforms/gcp-snp/deploy/`](../../gcp-snp/deploy/README.md); there is no second copy here. Each script takes the platform from `--platform gcp-snp|gcp-tdx`, or from `VOS_PLATFORM` when the option is absent, and defaults to gcp-snp, whose commands are unchanged. One copy keeps the two platforms from drifting apart, and an explicit option leaves no doubt about which platform a command acts for; a wrapper script here would have been a second way to set the platform that could disagree with the first.

So either pass the option to every call:

```shell
platforms/gcp-snp/deploy/upload-image.sh --platform gcp-tdx --variant prod --yes
```

or set the platform once for the shell, which every build, deploy and test script reads (`scripts/build-image.sh`, `scripts/boot-test-qemu.sh`, `tests/gcp/run.sh` too):

```shell
export VOS_PLATFORM=gcp-tdx
```

Like for gcp-snp, every script is a dry run unless given `--yes`, and everything it creates is named `vos-*` and labelled `owner=vopenshell`.

## What the scripts do for gcp-tdx

| Script | gcp-tdx |
|---|---|
| `create-network.sh` | The same network for both platforms: VPC `vos-vpc`, subnet `vos-us-central1`, firewall `vos-allow-443` (or `VOS_NETWORK`, `VOS_SUBNET`, `VOS_FIREWALL`). Run it once; it is idempotent, and it stops without changing anything if a subnet of that name is on another network or a firewall rule of that name differs from the one it makes ([gcp-snp README](../../gcp-snp/deploy/README.md)). |
| `upload-image.sh --platform gcp-tdx` | Uploads `out/gcp-tdx/<variant>/disk.raw` and creates the image named in its `release.json` (`vos-tdx-<variant>-<12 hex>`) in family `vos-tdx`, with guest OS features `UEFI_COMPATIBLE,TDX_CAPABLE,GVNIC,VIRTIO_SCSI_MULTIQUEUE` (no SEV features), labels `owner=vopenshell,variant,release,platform=gcp-tdx`, `"platform":"gcp-tdx"` in the description, the same committed PK, KEK and dbx as gcp-snp, and its own build's `secure-boot-db.bin` as db. It refuses a `release.json` of another platform. |
| `create-vm.sh --platform gcp-tdx --owner-pub KEY --access MODE` | `c3-standard-4`, `--confidential-compute-type TDX`, no minimum CPU platform, otherwise the gcp-snp settings (`us-central1-a`, Secure Boot, vTPM, integrity monitoring, `TERMINATE`, no service account, metadata `vopenshell-owner-key` and `vopenshell-access`) plus the label `platform=gcp-tdx`. The default name is `vos-<access>-tdx-gw-<UTC time>`. It refuses an image named for the other platform (`vos-snp-*`). |
| `record-golden.sh --platform gcp-tdx --owner-pub KEY --access MODE --instance NAME` | Trust on first use, as for gcp-snp, with the TD quote in place of the SNP report: below. |
| `cleanup.sh` | Without `--platform` (and without `VOS_PLATFORM`), it deletes the resources of both platforms, as before. `--platform gcp-tdx` limits it to TDX instances (by their confidential computing type), unattached disks made from `vos-tdx-*` images, those images and their staging objects; the network, firewall rule and bucket, which both platforms share, are kept. `--platform all` overrides `VOS_PLATFORM`. As on gcp-snp, an instance's attached persistent disks other than its auto-delete `vos-*` boot disk are detached, and only `vos-*` ones that no other VM uses are then deleted; the dry run prints exactly what `--yes` deletes. |

The zone stays `us-central1-a`, where c3-standard-4 with TDX was available on 2026-10-09; another zone needs `VOS_ZONE` (and for another region `VOS_REGION`, `VOS_SUBNET` and `VOS_SUBNET_RANGE`). `VOS_MACHINE_TYPE` and `VOS_IMAGE_FAMILY` override the platform's defaults; [the gcp-snp README](../../gcp-snp/deploy/README.md) lists every setting.

## Recording golden values

`record-golden.sh --platform gcp-tdx` appraises a fresh boot against a copy of `release.json` whose golden PCRs and MRTD are placeholders. Only `boot.golden_pcrs`, `boot.firmware`, `boot.tdx_mrtd` and their parents `S1` and `P4` may fail; every other claim must pass or be informational, and `platform.tdx`, `platform.tdx.report_data`, `platform.tpm.ak_cert`, `platform.tpm.quote`, `freshness.nonce`, `ledger.replay`, `ledger.owner_key`, `access.mode`, `channel.endpoint_key` and `boot.release_id` must be present and pass. So the TD quote must already verify to Intel's root with `UpToDate` collateral before anything is recorded. As on gcp-snp, with `--instance NAME` the AK certificate's GCE instance identity must name that VM (project, zone, name and instance ID), and an all-zero MRTD in the quote is refused. PCR 7 and PCR 2 (on gcp-tdx the firmware measures the GPT and the UKI into PCR 2; PCR 4 holds only constant events) and PCRs 12 and 13 (zero) must equal the values computed from the build, or nothing is recorded; PCR 0, PCR 4, PCR 11 and the MRTD are first-use recordings. The appraisal's evidence is kept next to `release.json` as `tofu-evidence.json`.

It then writes into `out/gcp-tdx/<variant>/release.json`:

- `golden_pcrs`: PCRs 0, 2, 4, 7, 11, 12 and 13 of the appraised vTPM quote;
- `tdx.mrtd`: the 48 bytes at offset 184 of the TD quote (a quote of version 4 and TEE type 0x81, at least 632 bytes, or it stops);
- `tdx.min_tcb_evaluation_data_number`: the smaller `tcbEvaluationDataNumber` of the TCB info and the QE identity in the appraisal's collateral cache (the raw Intel bodies the appraisal used; the appraisal runs with a state directory of its own), or `--tdx-min-tcb-eval N`.

Finally it verifies again with the completed manifest, which must PASS (exit 0). `--tcb-floor` is refused for gcp-tdx, and `--tdx-min-tcb-eval` for gcp-snp. The recording is trust on first use: record on a VM nobody has deployed to, and see [the platform's README](../README.md#mrtd-and-the-tcb-evaluation-number-trust-on-first-use) for what it does not prove.

### A release with RTMR references

When `scripts/build-image.sh` wrote `tdx.firmware_sha384`, `tdx.rtmr1`, `tdx.rtmr2` and `tdx.rtmr0` into `release.json`, `record-golden.sh` checks those references instead of recording them. Its appraisal runs in `td+vtpm` mode (`--tdx-anchor td+vtpm`) with only the golden PCRs as placeholders, and `boot.tdx_mrtd`, `boot.tdx_rtmr1`, `boot.tdx_rtmr2`, `boot.tdx_rtmr3`, `boot.tdx_ccel` and `platform.tdx.mrowner` must pass besides the claims above. It also refuses to record unless:

- `tdx.mrtd` and `tdx.rtmr0.cfv` are those of the firmware `platforms/gcp-tdx/firmware.json` lists under `tdx.firmware_sha384`, and the quote's MRTD is that MRTD;
- RTMR1 and RTMR2 of the quote and of `release.json` equal what `scripts/lib/secureboot.py rtmr` computes from the build, as do RTMR0's Secure Boot and db authority events;
- the CC event log's RTMR0 events are the release's (`secureboot.py ccel --release`);
- with `--instance NAME`, MROWNER is SHA-384 of `{"instanceId":ID,"numericalProjectId":N,"zone":"Z"}` for NAME's instance ID, the project's number and `VOS_ZONE`. Each appraisal then also gets `--expect-gce-instance N/Z/ID`.

It writes only `golden_pcrs` and `tdx.min_tcb_evaluation_data_number`. It first writes the completed manifest to its work directory and verifies it in both `td+vtpm` and `td` modes. Only if both PASS does it replace `release.json` (keeping the previous one as `release.json.bak`); otherwise `release.json` is unchanged.

If RTMR0 matches no host in `tdx.rtmr0.hosts`, the script reads this VM's host entry from its CC event log and quote (`secureboot.py ccel --host-entry`): the TD HOB, the ACPI tables, the boot variables, the TD attributes and XFAM. It prints that entry and stops without recording. Review it, then run the script again with `--add-host LABEL`. The script then adds the entry to `release.json` after a warning. If a host named LABEL has the same TD HOB, boot variables, TD attributes and XFAM, only the entry's ACPI tables are added to that host. Add the entry with an `observed` note to `platforms/gcp-tdx/rtmr0-hosts.json` too, so later builds carry it. A difference in the CFV or in a Secure Boot event is not a new host, and the script refuses it with or without `--add-host`.

A manifest holds at most 64 ACPI triples over all hosts, and `--add-host` refuses an entry that would exceed that. On a `release.json` that already has golden PCRs, `--add-host` needs no `--force`. It keeps the golden PCRs and the minimum tcbEvaluationDataNumber, which the hosts already listed rely on, and refuses a VM whose PCRs differ from them: one `release.json` holds one set of golden PCRs. `--force` without `--add-host` re-records them as before.

A `release.json` without RTMR references is recorded as described above.

## A full run

With `OWNER_PUB` set to the base64 public key that `vopenshell keygen` prints:

```shell
export VOS_GCP_PROJECT=my-project      # your project (required)
export VOS_PLATFORM=gcp-tdx
scripts/build-openshell.sh && scripts/build-vopenshell.sh && scripts/build-demo-agent.sh
scripts/build-image.sh --variant prod                       # out/gcp-tdx/prod/
platforms/gcp-snp/deploy/create-network.sh --allowed-source-cidr "$(curl -4 -s https://ifconfig.me)/32" --yes
platforms/gcp-snp/deploy/upload-image.sh --variant prod --yes
platforms/gcp-snp/deploy/create-vm.sh --owner-pub "$OWNER_PUB" --access restricted --yes
platforms/gcp-snp/deploy/record-golden.sh --owner-pub "$OWNER_PUB" --access restricted --instance vos-restricted-tdx-gw-...
platforms/gcp-snp/deploy/cleanup.sh            # gcp-tdx only (VOS_PLATFORM); review, then: cleanup.sh --yes
```

`tests/gcp/run.sh --platform gcp-tdx` runs the access modes on fresh C3 TDX VMs ([README](../../../tests/gcp/README.md)); it records the golden values on its first VM if `release.json` has none.
