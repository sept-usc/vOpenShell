<!-- SPDX-License-Identifier: Apache-2.0 -->

# CC event logs and TDX quotes from Google Cloud C3 (real hardware)

This directory holds the TD firmware's CC event log (CCEL) and a TDX quote
from each of three Google Cloud C3 Confidential VMs with Intel TDX.
`ccel::tests` in `crates/protocol/src/ccel.rs` parse the logs, replay them
and compare the result with the RTMRs of the quote taken on the same VM.
`platform::gce::ccel::tests` in `crates/attestd` load one log as attestd
reads it at start.

## Provenance

The files were captured on 2026-10-14 in zone `us-central1-a` by a probe
script that ran as root on each VM:

- the ACPI CCEL table from `/sys/firmware/acpi/tables/CCEL`;
- the log area from `/sys/firmware/acpi/tables/data/CCEL` (mode 0400 root);
- a quote from configfs-tsm (`/sys/kernel/config/tsm/report`, provider
  `tdx_guest`), with `inblob` set to 64 zero bytes, so REPORTDATA is zero.

| Directory | Machine type | Image | Kernel | Secure Boot |
|---|---|---|---|---|
| `gce-c3-ubuntu-20261014` | `c3-standard-4` and `c3-standard-8` | Google's stock Ubuntu 24.04 image | 7.0.0-1014-gcp | off |
| `gce-c3-debian13-20261014` | `c3-standard-4` | a copy of Google's stock Debian 13 image with the `TDX_CAPABLE` guest OS feature added | 6.12.111+deb13-cloud-amd64 | on |

The VMs were deleted after the probe. No vopenshell code ran on them, and
the quotes carry no vopenshell rd.

The files are trimmed:

- `*.ccel` is the used part of the 262,144-byte log area (`LAML` 0x40000):
  the Spec ID event and every `TCG_PCR_EVENT2` record. Every byte after it
  was the `0xFF` filler. `ccel::used_len` finds the same length.
- `*.quote` is the quote cut to its declared length (0x27C + signature data
  length = 4935 bytes). The configfs `outblob` had only zero padding after
  it.
- `acpi-ccel-table.bin` is the 56-byte table. It was identical on all
  three VMs: CC type 2 (TDX), `LAML` 0x40000.

| File | Bytes | SHA-256 |
|---|---|---|
| `acpi-ccel-table.bin` | 56 | `c716398993cc26ddb97450072db1970cb6c7e102f0e3666a0b8f873204324829` |
| `gce-c3-ubuntu-20261014/c3-standard-4.ccel` | 43,347 | `c5616d70f45faf9cdd2088ac95643b1eff6108abcb5318b7689e0f086a260389` |
| `gce-c3-ubuntu-20261014/c3-standard-4.quote` | 4,935 | `c91393638d30dec33dde5c29675cb8bf676338fa2ab82dcfec18a1c5142751ca` |
| `gce-c3-ubuntu-20261014/c3-standard-8.ccel` | 43,347 | `c8b6aac2318cc450ccfd38889e0da24b1e8f5098257da1f8979622c8596afad9` |
| `gce-c3-ubuntu-20261014/c3-standard-8.quote` | 4,935 | `da69e23fd1f9d002cba14d5a26dcda126dddec97ff39a4dd3272efbfbe092ab5` |
| `gce-c3-debian13-20261014/c3-standard-4.ccel` | 38,760 | `82a6458b0560887c63de9e4c23862524f30e71e2b56facc270b0ea6e7cec434a` |
| `gce-c3-debian13-20261014/c3-standard-4.quote` | 4,935 | `ad155a1c6c0d96803b2a27e2b98c8d760223ef4d32007e62082b3a6323173b16` |

## Measured facts

- Each log is SHA-384 only (one algorithm in the Spec ID event, whose PCR
  index is 1). Two `EV_NO_ACTION` SP800-155 Event3 records with MR index 0
  come first.
- Events after the Spec ID event: 111 on each Ubuntu VM (RTMR0 16, RTMR1 7,
  RTMR2 86, RTMR3 0) and 96 on the Debian VM (17, 8, 69, 0).
- Each log replays exactly to RTMR0..3 of its quote (offsets 376, 424, 472
  and 520). RTMR3 is zero.
- MRTD is `c1ee9c16...968270a5` on all three VMs; TD attributes
  `0x0000000010000000` and XFAM `0x00000000000602e7`.
- The `c3-standard-4` and `c3-standard-8` Ubuntu logs have the same event
  types and digests except the TD HOB (`EV_EFI_HANDOFF_TABLES2`
  "TdxTable") and the three ACPI tables (`EV_PLATFORM_CONFIG_FLAGS`, event
  type 0xA, data "ACPI DATA"), all in RTMR0. Two
  `EV_EFI_BOOT_SERVICES_APPLICATION` events differ in their data only (load
  addresses), which no digest covers.

MROWNER in each quote is Google's hash of the deleted probe instance's ID,
project number and zone. These tests do not appraise it.
