# vopenshell-attestd

The in-CVM attestation daemon. It owns the boot ledger, which it extends into the vTPM's PCR 8 (read back after every extend), serves the JSON-lines API of `vopenshell_protocol::attestd_api` on `/run/vopenshell/attestd.sock` to the two writer services (`vopenshell-guest endpoint` and `controller`, each with its own token bound to its uid), reads the `live` record itself, and assembles evidence bundles. It runs as root under systemd (`vopenshell-attestd.service` in `platforms/gcp-snp/appliance`) and exits non-zero on any start-up failure or fatal ledger error, so the unit's `OnFailure=` powers the VM off. No FAULT is recorded for attestd's own failure: its socket is gone (or was never bound), and a ledger poisoned by a fatal error accepts no append.

## Platforms and build features

| `--platform` | Evidence platform | Build features | TEE evidence |
|---|---|---|---|
| `gce` | `gcp-snp` | `tpm`, `snp` | SEV-SNP report from `/dev/sev-guest` (plain `SNP_GET_REPORT`, VMPL 0) |
| `gce-tdx` | `gcp-tdx` | `tpm`, `tdx` | Intel TDX quote from configfs-tsm (`/sys/kernel/config/tsm/report`), and the TD firmware's CC event log when a client asks for it |
| `mock` (with `--allow-mock`) | `mock` | none | Ed25519 software signer; proves nothing |

- `tpm` (tss-esapi, needs `libtss2-dev`) is Google's vTPM: the certified AK recreated from NV `0x01c10001` and matched against the certificate at NV `0x01c10000` (no fallback key), PCR 8 extend and read, and the quote over `QUOTED_PCRS`. `gce` and `gce-tdx` share it, so the ledger is in vTPM PCR 8 on both.
- `snp` adds the `sev` crate. `tdx` adds no dependency: configfs-tsm is plain file I/O (no `unsafe`, no ioctl).
- The appliance binary is built with `--features tpm,snp,tdx` (`scripts/build-vopenshell.sh`), so one binary serves both images; the image's unit selects the platform (`--platform gce`, or `--platform gce-tdx` from the gcp-tdx drop-in `10-gcp-tdx.conf`).
- A build without a platform's features fails at start with a rebuild hint (for example `rebuild with --features tpm,tdx for --platform gce-tdx`), before anything is recorded.

`gce` and `gce-tdx` differ only in the TEE. Everything else is the same Google Cloud backend: the owner key and access mode from instance metadata, the release ID from the kernel command line (`roothash=`), the endpoint user `vopenshell-endpoint`, the supervisor image pinned from the measured image list, the `pcrphase` boot wait, and refusal of every `--allow-mock` / `--mock-*` option.

## Start-up

1. Open the platform. The TEE is checked first (gce: `/dev/sev-guest` exists; gce-tdx: a transient configfs-tsm entry reports provider `tdx_guest`, then the CC event log is read once, see below), then the vTPM and the certified AK are opened. A wrong or missing TEE therefore fails before PCR 8 is touched.
2. Wait for the boot measurements (`systemd-pcrphase` `ready`).
3. Require PCR 8 to be zero.
4. Resolve the release ID, the owner settings and the supervisor pin.
5. Record GENESIS (with the platform, `gcp-snp` or `gcp-tdx`) and OWNER_KEY, then serve.

The socket serves at most 32 connections; the peer's uid is read at accept (`SO_PEERCRED`), and 8 of the 32 are kept for uid 0 (the controller and the fault unit), so the network-facing endpoint, whatever load it is under, cannot take every connection (`src/server.rs`, `ConnectionSlots`). A connection that finds no slot is dropped unanswered.

## Evidence

Under the ledger lock, so the ledger length and head cannot change in between:

1. `rd = compute_rd(nonce, boot ID, SHA-256(vTPM AK TPMT_PUBLIC), endpoint SPKI hash, live hash, ledger length, ledger head)`.
2. The TEE evidence with report data = rd: the SNP report (`REPORT_DATA`), or the TDX quote (`REPORTDATA`, 64 bytes).
3. The vTPM quote over `QUOTED_PCRS` with `qualifyingData = compute_qd(rd, <exact report or quote bytes>)`.
4. Checks before anything is returned: the TEE report or quote carries rd, the quote's extraData is qd and its PCR digest matches the reported values, the quoted PCR 8 equals the ledger head (otherwise the ledger is poisoned), the quoted AK is the one bound into rd, and the bundle has exactly the platform's sections (`tpm` + `snp`, or `tpm` + `tdx`).

The TDX quote and the vTPM quote are bound by this measured code, not by hardware (as on gcp-snp).

On gce-tdx the bundle's `tdx.ccel_b64` carries the CC event log read at start, if it was usable. The endpoint removes it unless the client's request set `include_ccel`. Neither rd nor qd covers it: the verifier authenticates it by replaying it to the quote's RTMRs.

## gcp-tdx: the CC event log

`src/platform/gce/ccel.rs`, with the shared parser in `vopenshell_protocol::ccel`. The TD firmware logs every RTMR extension in the log area that the ACPI CCEL table names. attestd reads both files once, when the platform opens, as root (both are mode 0400; the image's kernel needs `CONFIG_ACPI`, which `mkosi.postinst.chroot` checks):

1. `/sys/firmware/acpi/tables/CCEL` (`--ccel-table`) must be exactly 56 bytes with signature `CCEL`, header length 56, a byte sum of zero, CC type 2 (TDX) and a log area length (`LAML`) of 1 byte to 1 MiB.
2. `/sys/firmware/acpi/tables/data/CCEL` (`--ccel-data`) must be exactly `LAML` bytes (at most `LAML` + 1 are read).
3. The used log ends at the first record header whose MR index is `0xFFFFFFFF`; every byte after it must be the `0xFF` filler. The used log must be at most 256 KiB (`MAX_CCEL_BYTES`) and pass the strict parse (Spec ID event with SHA-384, MR indexes 1 to 4, at most 4096 events, exact length).

Any problem logs a warning and leaves the log out of evidence; attestd still starts. No claim needs the log to pass, and its absence never makes a claim pass. A usable log is logged with its SHA-256, size and event count. On Linux 6.12 the log does not change after ExitBootServices, so evidence requests read nothing more. On GCE C3 (probed 2026-10-14) the log area is 256 KiB, of which Google's firmware uses about 43 KiB.

## gcp-tdx: the configfs-tsm request

`src/platform/gce/tdx.rs`. One quote request, serialized in the process (evidence is also assembled under the ledger lock, and the kernel has a single quote lock):

1. `mkdir <tsm_dir>/vopenshell-<16 random hex>`. A guard removes the entry (`rmdir`) on every path, success or failure.
2. `provider` must be exactly `tdx_guest` (one trailing newline removed).
3. Read `generation` (decimal) as g0.
4. Open `inblob` for writing without create or truncate, write exactly the 64 bytes of rd, and close it. configfs applies a binary attribute when the last reference to the open file is released and ignores the result, so a write the kernel rejects is not reported to userspace; step 5 detects it.
5. `generation` must become g0 + 1: the kernel took this write and no other writer used the entry. attestd reads it for up to 200 ms until it changes, because a child it forks meanwhile (`docker` or `systemctl` for `live`) shares the open file until it execs, which delays the release.
6. Read `outblob`, at most 16 KiB + 1 bytes (`MAX_TDX_QUOTE_LEN`); it must be non-empty and within the bound. This read runs the GetQuote request through the host's quote service and can take seconds. A failed GetQuote is a read error (EIO, EBUSY, ETIMEDOUT, EINTR from the driver).
7. `generation` must be unchanged, so the quote is for this inblob.
8. Remove zero padding: the host may return the quote in a larger zero-filled buffer (a probe on a GCE C3 VM read a 4935-byte quote followed by zero bytes). Everything after the quote's declared end (0x27C + signature data length) must be zero and is removed; a non-zero byte there, or an outblob shorter than the declared quote, is an error. The evidence and qd carry exactly the quote.
9. Check the quote: at most 16 KiB, version 4, attestation key type 2 (ECDSA P-256), TEE type 0x81, non-empty signature data and length exactly 0x27C + signature data length, REPORTDATA equal to rd (constant time), TD_ATTRIBUTES DEBUG bit clear.

Every failure is an error: at start-up attestd exits before GENESIS; during an evidence request the request fails (retryable; nothing is recorded). `privlevel` and `auxblob` (SEV only) are not used.

These checks are a sanity check of attestd's own output. The verifier appraises the quote: its signature, the QE report and the PCK chain to the pinned Intel SGX Root CA, Intel's TCB info, QE identity and CRLs, MRTD and the TD attributes policy.

The unit needs configfs mounted and `/sys/kernel/config` writable (`After=sys-kernel-config.mount`, no `ProtectKernelTunables=`), and the `tdx_guest` module loaded before attestd starts (`ProtectKernelModules=yes`); see the gcp-tdx drop-in.

## Options

`vopenshell-attestd --help` lists them. The ones specific to the platforms:

- `--platform gce|gce-tdx|mock` (required); `--allow-mock` and `--mock-*` only with `mock`.
- gce and gce-tdx: `--tpm-tcti` (default `device:/dev/tpmrm0`), `--metadata-addr`, `--metadata-timeout-secs`, `--event-log`, `--endpoint-user`.
- gce-tdx only: `--tsm-report-dir` (default `/sys/kernel/config/tsm/report`), `--ccel-table` (default `/sys/firmware/acpi/tables/CCEL`) and `--ccel-data` (default `/sys/firmware/acpi/tables/data/CCEL`), for tests. Given with another platform they are refused.

## Tests

- `cargo test -p vopenshell-attestd --locked`: ledger (one deployment per boot, append authorization by writer and phase, the ledger rules), server, evidence assembly (mock and a gcp-tdx stand-in with a synthetic CC event log), configuration, the TDX and SNP report checks, and the CC event log reader (temporary files: a good table and log area, a real C3 log, and each table, size, filler and parse problem, which must omit the log). The TDX checks include a real quote from a GCE c3-standard-4 VM (`src/platform/gce/testdata/gcp-c3-tdx-quote.bin`, REPORTDATA = 64 x `A`).
- `cargo test -p vopenshell-attestd --features tdx --locked` also runs the configfs-tsm request against a fake report directory (a temporary directory whose `generation` the fake advances as the kernel would; scripted cases: wrong provider, lost, extra or late-applied writes, generation changed during the read, empty, failed, oversized, padded and mismatched outblobs, entry removal on every path).
- `cargo clippy -p vopenshell-attestd --features tpm,snp,tdx --all-targets --locked -- -D warnings` builds the real backends (needs `libtss2-dev`).

Only real hardware exercises the device paths: the vTPM, `/dev/sev-guest`, and configfs-tsm with the TDX guest driver and Google's quote service. `tests/gcp` runs them on a Confidential VM.
