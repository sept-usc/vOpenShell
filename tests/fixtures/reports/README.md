# Attestation reports from real hardware

Two sets of reports from Google Cloud confidential VMs:

- [`v2/`](v2): single-deployment reports (format `vopenshell.attestation-report/v2`) from the runs of 2026-10-27, kept as a record of those runs. No test reads them.
- The 18 files in this directory: reports of an earlier release (format v1), kept only as platform-measurement evidence.

The CLI no longer writes or checks attestation reports, so no tool reads these files as reports. The commands below (`--report`, `--report-sign-key`) are those of the releases that made the files; the current CLI does not have them.

The files hold public evidence only, as the runs' transcripts do. They name the Google Cloud project (`agentlockbox`, number 472298266701), the zone, the instances and the VMs' external addresses (all deleted since). They hold evidence bundles, the release manifest, the collateral and the pinned roots, but no private key, credential, token or local path.

## Single-deployment reports (`v2/`)

The files that `tests/gcp/run.sh` wrote in runs `20261027-063847` (gcp-snp, release `1f4df7db…`, `n2d-standard-4`) and `tdx-20261027-063907` (gcp-tdx, release `940dea1f…` with RTMR references, `c3-standard-4`), byte for byte, under new names. The binaries are those of `c3a91cb`. Each is the report of one verification or call after the boot's one deployment closed, by `vopenshell verify --report` (with `--owner-pub`) or `call --report` (with `--owner-key`), each with `--manifest` and `--access`. Each recorded result is ATTESTATION COMPLETE, with no gap. The nonces come from the reporter's random number generator, the TLS peer keys from the handshake and the times from the reporter's clock.

Image pull from a registry was removed after these runs; the two `pull` reports are kept as a record.

| File | Run file | What it shows | Expectations besides owner key, manifest and access |
|---|---|---|---|
| `gcp-snp-20261027-private-verify.md` | `20261027-063847/pv-verify-report.md` | Private access: the demo agent uploaded as a tar, with a provider (a dummy credential). | `--expect-policy examples/private-agent/policy.yaml` |
| `gcp-snp-20261027-allowlist-verify.md` | `20261027-063847/al-verify-report.md` | Allowlist access: `examples/allowlist-team` with two generated callers. | `--expect-callers` (both), `--expect-policy examples/allowlist-team/policy.yaml` |
| `gcp-snp-20261027-pull-verify.md` | `20261027-063847/pl-verify-report.md` | The demo agent pulled inside the CVM from Artifact Registry by its OCI manifest digest. IMAGE's image ID is `sha256:9e41cb05…`, that digest. | `--expect-policy` (the pull mode's policy, `include_workdir: false`), `--expect-image sha256:9e41cb05…` |
| `gcp-snp-20261027-pi-call.md` | `20261027-063847/pi-call-report.md` | A signed call report: the real `POST /agent/pi/prompt` to `nvidia/nemotron-3.5-lightning:free` (HTTP 200). It records the request body `{"prompt": "Reply with exactly: pong"}` by its SHA-256 (c9d7c295…), and the response only by its hash. It is signed with a reporter key the run generated and deleted, not the owner key. | `--expect-policy examples/pi-agent/policy.yaml`; the call is signed with the owner key |
| `gcp-tdx-20261027-private-verify.md` | `tdx-20261027-063907/pv-verify-report.md` | Private access on gcp-tdx in the default `td+vtpm` anchor: RTMR0 to RTMR3, the CC event log and MROWNER pass. | `--expect-policy examples/private-agent/policy.yaml` |
| `gcp-tdx-20261027-private-td-verify.md` | `tdx-20261027-063907/pv-td-verify-report.md` | The same VM in the `td` anchor (the TD quote alone anchors the ledger), with MROWNER naming the instance. | `--tdx-anchor td`, `--expect-gce-instance 472298266701/us-central1-a/8990201581094697468`, `--expect-policy examples/private-agent/policy.yaml` |
| `gcp-tdx-20261027-pull-verify.md` | `tdx-20261027-063907/pl-verify-report.md` | The pull on gcp-tdx, the same image digest. | as the gcp-snp pull |

`v2/SHA256SUMS` pins each file to the SHA-256 of its run file (`sha256sum -c SHA256SUMS` in `v2/` checks it).

**Secrecy.** Before they were committed, each file was compared with its run file (`sha256sum`: identical) and searched with `grep -F -f <the OpenRouter key file>`, for the operator's address, and for `ya29.` (Google access tokens), `oauth2accesstoken`, `sk-or-`, `PRIVATE KEY`, `Bearer `, `/home/`, `~/` and the local user name. Each search printed nothing. The runs themselves checked that neither the OpenRouter key nor a registry token they used, nor its Basic form, is in any file of the run directory.

These files are not regenerated. The signed report's reporter key no longer exists, and every document records its run's testimony.

## Reports of an earlier release (format v1)

Reports of an earlier release, from the gcp-snp real-hardware runs of 2026-10-08, 2026-10-09 and 2026-10-10 and the gcp-tdx runs of 2026-10-09 and 2026-10-10 (Google Cloud C3 with Intel TDX, `tests/gcp/run.sh --platform gcp-tdx`, runs `20261009-160154` and `20261010-085341`). They are in report format `vopenshell.attestation-report/v1` with claim tree version 2, and their ledgers are of that release's format, which the current ledger parser refuses. Evidence is public by design: these files hold evidence bundles, the release manifest, the collateral (VCEK or, for gcp-tdx, Intel's TCB info, QE identity and CRLs, and AK intermediates) and the pinned roots, but no private key, credential or local path; the OpenRouter key of the Pi, coding-agents and data-analyst runs is in none of them. They name the Google Cloud project, zone and instance, as the runs' transcripts do.

They are kept only as platform-measurement evidence: real quotes, event logs, certificates and collateral. No test replays their ledgers. These tests read them:

- `cargo test -p vopenshell-protocol --locked mrowner_matches_the_committed_reports`: in each gcp-tdx report, the quote's MROWNER equals the formula over the instance its AK certificate names.
- `cargo test -p vopenshell-verifier --locked real_gcp_tdx_reports_in_rtmr_modes`: the platform sections of each gcp-tdx report's primary appraisal, appraised again with `appraise_platform` alone (the ledger is read as raw event digests, chained into the PCR 8 head), as recorded and with in-memory manifest copies that carry RTMR references in the `td+vtpm` and `td` modes.
- `python3 scripts/lib/test_secureboot.py`: the PCR models against the event logs and quoted PCRs of the `20261009-analyst-verify` and `20261010-keyless-analyst-verify` reports, and the gcp-tdx RTMR models against the TD quotes of the gcp-tdx reports.

| File | Run and release | Made by | Expectations |
|---|---|---|---|
| `gcp-snp-20261008-private-final.md` | `20261008-032932`, release `4a18a630…` | `inspect-evidence` on the run's saved `pv-sealed.json` (private access, one round with the final seal), after the run | access `private`, the sandbox set, the request digest of round 1, the policy YAML of `examples/private-agent/policy.yaml`, the final seal |
| `gcp-snp-20261008-pi-deploy.md` | `20261008-111730`, release `d45584d1…` | the `pi` mode's `vopenshell deploy --report` of `examples/pi-agent/deploy.toml`: one appraisal before the upload, one after the final seal | access `private`, the sandbox set, the request digest of round 1 and the policy YAML of `examples/pi-agent/policy.yaml` (both from the deploy), the final seal |
| `gcp-snp-20261008-pi-verify.md` | the same | `vopenshell verify --report` after the deploy | access `private`, the sandbox set, the policy YAML of `examples/pi-agent/policy.yaml`, the final seal |
| `gcp-snp-20261008-pi-call.md` | the same | `vopenshell call --report --report-sign-key` for the run's real `POST /agent/pi/prompt` | as the verify report, and the key the call is signed with; the report is signed with a reporter key the run generated, not the owner key |
| `gcp-snp-20261008-agents-deploy.md` | `20261008-194550`, release `d45584d1…` | the `agents` mode's `vopenshell deploy --report` of `examples/coding-agents/deploy.toml`: one appraisal before the upload, one after the final seal | access `private`, the sandbox set `opencode, pi`, the request digest of round 1 and the policy YAML of each sandbox (`examples/opencode-agent/policy.yaml`, `examples/pi-agent/policy.yaml`; all from the deploy), the final seal |
| `gcp-snp-20261008-agents-verify.md` | the same | `vopenshell verify --report` after the deploy, with the example's expectations | access `private`, the sandbox set, both policy YAMLs, the final seal |
| `gcp-snp-20261008-agents-pi-fix-bug-call.md` | the same | `vopenshell call --timeout 300 --report --report-sign-key` for the run's `POST /agent/pi/task` with `{"task": "fix-bug"}` | as the verify report, and the key the call is signed with (the owner key); the report is signed with a reporter key the run generated |
| `gcp-snp-20261008-agents-opencode-fix-bug-call.md` | the same | the same for `POST /agent/opencode/task` | as the Pi call report; the same reporter key |
| `gcp-snp-20261009-analyst-deploy.md` | `20261009-055727`, release `d45584d1…` | the `analyst` mode's `vopenshell deploy --report` of `examples/data-analyst/deploy.toml`: one appraisal before the upload, one after the final seal | access `private`, the sandbox set `analyst`, the request digest of round 1 and the policy YAML of `examples/data-analyst/policy.yaml` (from the deploy), the final seal |
| `gcp-snp-20261009-analyst-verify.md` | the same | `vopenshell verify --report` after the deploy, with the example's expectations | access `private`, the sandbox set, the policy YAML, the final seal |
| `gcp-snp-20261009-analyst-contact-lookup-call.md` | the same | `vopenshell call --timeout 300 --report --report-sign-key` for the run's `POST /agent/analyst/task` with `{"task": "contact-lookup"}` | as the verify report, and the key the call is signed with; the report is signed with a reporter key the run generated |
| `gcp-tdx-20261009-private-final.md` | `20261009-160154` (gcp-tdx), release `420486dd…` | the `private` mode's `vopenshell verify --report` after the final seal (live, not from saved evidence) | access `private`, the sandbox set `demo-private`, the policy YAML of `examples/private-agent/policy.yaml`, the final seal |
| `gcp-tdx-20261009-agents-verify.md` | the same | the `agents` mode's `vopenshell verify --report` after the deploy of `examples/coding-agents/deploy.toml`, with the example's expectations | access `private`, the sandbox set `opencode, pi`, the policy YAML of each sandbox, the final seal |
| `gcp-tdx-20261009-agents-pi-fix-bug-call.md` | the same | `vopenshell call --timeout 300 --report --report-sign-key` for the run's `POST /agent/pi/task` with `{"task": "fix-bug"}` | as the verify report, and the key the call is signed with (the owner key); the report is signed with a reporter key the run generated |
| `gcp-tdx-20261009-analyst-verify.md` | the same | the `analyst` mode's `vopenshell verify --report` after the deploy of `examples/data-analyst/deploy.toml`, with the example's expectations | access `private`, the sandbox set `analyst`, the policy YAML of `examples/data-analyst/policy.yaml`, the final seal |
| `gcp-tdx-20261009-analyst-contact-lookup-call.md` | the same | `vopenshell call --timeout 300 --report --report-sign-key` for the run's `POST /agent/analyst/task` with `{"task": "contact-lookup"}` | as the verify report, and the key the call is signed with (the owner key); the report is signed with the same reporter key |
| `gcp-snp-20261010-keyless-analyst-verify.md` | `20261010-085321`, release `07acb347…` (keyless Secure Boot) | the `analyst` mode's `vopenshell verify --report` after the deploy of `examples/data-analyst/deploy.toml`, with the example's expectations | access `private`, the sandbox set `analyst`, the policy YAML of `examples/data-analyst/policy.yaml`, the final seal |
| `gcp-tdx-20261010-keyless-analyst-verify.md` | `20261010-085341` (gcp-tdx), release `a2d4c34f…` (keyless Secure Boot) | the same | the same |

### How they were made

The data-analyst reports are the files run `20261009-055727` wrote (`analyst-deploy-report.md`, `analyst-verify-report.md` and `analyst-contact-lookup-report.md`), byte for byte, under new names. The Pi reports are the files run `20261008-111730` wrote (`pi-deploy-report.md`, `pi-verify-report.md` and `pi-call-report.md` in the run directory), byte for byte, under new names. The coding-agents reports are, the same way, `ag-deploy-report.md`, `ag-verify-report.md`, `ag-pi-fix-bug-report.md` and `ag-opencode-fix-bug-report.md` of run `20261008-194550`; the run also wrote and checked a report of each of the other six task calls, which are not committed here. Their nonces come from the reporter's random number generator, their TLS peer keys from the handshake and their times from the reporter's clock, as their testimony says. The runs deleted their private keys, the reporter keys among them.

A call report records the SHA-256 of the request and response bodies, not the bodies. The two gcp-snp `fix-bug` reports record the request body `{"task": "fix-bug"}` (SHA-256 86b8a292…) and the responses that the run's transcript, `tests/gcp/transcript-2026-10-08-prod-agents.txt` (at commit `5d2d1b5`), prints in full on one line each: that line without its four-space indent, with its newline, has the recorded SHA-256 (b636c20c… for Pi, 3cd05092… for opencode). The response holds the service's verdict (`"passed": true`) and what it checked. The verdict is the service's answer and is not part of the attestation.

`inspect-evidence` appraised the private-access bundle offline at the time it was saved, with the nonce and TLS key hash the run recorded next to it (`pv-binding`), the owner key (`pv.pub`), the release manifest (`out/gcp-snp/prod/release.json`, release `4a18a630…`), the collateral the run collected (`state-cross/collateral`) and the request digest from the owner's deployment record. Its testimony therefore says that the nonce, the TLS key and the time were supplied by the operator.

```shell
R=~/.cache/vos-build/gcp-test/20261008-032932
read NONCE SPKI < "$R/pv-binding"
vopenshell inspect-evidence "$R/pv-sealed.json" --nonce "$NONCE" --peer-spki "$SPKI" \
  --owner-pub "$R/pv.pub" --manifest out/gcp-snp/prod/release.json --access private \
  --expect-sandboxes demo-private \
  --expect-deploy 1=a9dcb350ac08a5279f481c29d0468ef1ec3f60d57cc5b3a4638b2a80927d9252 \
  --expect-policy demo-private=examples/private-agent/policy.yaml --require-final \
  --at 2026-10-08T03:32:35Z --collateral "$R/state-cross/collateral" \
  --report tests/fixtures/reports/gcp-snp-20261008-private-final.md
```

The gcp-tdx reports are the files run `20261009-160154` wrote with the `7e195de` build (`pv-verify-report.md`, `ag-verify-report.md`, `ag-pi-fix-bug-report.md`, `analyst-verify-report.md` and `analyst-contact-lookup-report.md`), under new names, with one change: their Markdown was rendered again from their own JSON documents (`VOS_REGEN_FIXTURES=1` with that release's `real_hardware_reports_are_complete`) after changes to the gcp-tdx recipe in "How to check", step 4. First it gained a line that printed the Intel root's SHA-256 for the reader's pin only if `anchors/intel-sgx-root.pem` holds exactly one certificate; then that line became two that copy the root to `intel-sgx-root-pinned.pem` only if it is the file's one certificate and its SHA-256 is the pin, and the PCK chain's `openssl verify` trusts only that copy, so a failed check makes it fail. Their JSON documents, and so their `document_sha256` and signatures, are the run's byte for byte; only that step of the prose differs. As for the other live reports, their nonces, TLS peer keys and times come from the reporter. The run also wrote reports of its other modes, deploys and task calls, which are not committed here. The two call reports are signed with the run's reporter key. They record the request bodies `{"task": "fix-bug"}` (SHA-256 86b8a292…) and `{"task": "contact-lookup"}` (66e61a20…) and the SHA-256 of the responses (51fc1fc0… and 0a8106ab…): the run saved those responses as `ag-task-pi-fix-bug.json` and `an-task-analyst-contact-lookup.json`, and its transcript, `tests/gcp/transcript-2026-10-09-tdx-prod.txt` (at commit `5d2d1b5`), prints each on one line (that line without its four-space indent, with its newline, has the recorded SHA-256). Each response holds the service's verdict (`"passed": true`), which is not part of the attestation. The run deleted its private keys, the reporter key among them.

The two `20261010-keyless` reports are the files runs `20261010-085321` (gcp-snp) and `20261010-085341` (gcp-tdx) wrote (`analyst-verify-report.md`), byte for byte, under new names. They are the first reports of images with keyless Secure Boot: their evidence's event log shows a db that holds only the UKI's Authenticode hash, and `scripts/lib/test_secureboot.py` checks that the committed PK, KEK and dbx and that hash give their quoted PCR 7, and PCR 4 (gcp-snp) or PCR 2 (gcp-tdx).

### They are frozen

Nothing regenerates these files. A change to the claim tree or the ledger leaves them as they are, and the tests above read only their platform evidence. The commands under "How they were made" are those of the release that made them.
