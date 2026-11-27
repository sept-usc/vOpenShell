# Contributing to vopenshell

vopenshell makes [NVIDIA OpenShell](https://github.com/NVIDIA/OpenShell) deployments in confidential VMs (CVMs) independently verifiable. Its current release, v0, runs on Google Cloud N2D with AMD SEV-SNP (`gcp-snp`) and on Google Cloud C3 with Intel TDX (`gcp-tdx`), and both are tested on real hardware. See Cloud Platforms and TEEs for what works and what does not.

You can contribute code, tests and documentation without TEE hardware (a trusted execution environment such as AMD SEV-SNP or Intel TDX) or a cloud account: the unit tests and the local end-to-end test run on any Linux machine with Docker. Real-hardware runs on Google Cloud are done by maintainers.

## Where things are

| Your task | Start with | Then |
|---|---|---|
| Understand the system | [ARCHITECTURE.md](ARCHITECTURE.md) | [docs/design.md](docs/design.md) for formats and normative rules |
| Change what the verifier accepts | `crates/verifier` ([README](crates/verifier/README.md)) | `crates/protocol` for shared formats and the ledger rules, `crates/policy-check` for policy rules |
| Change the in-CVM services | `crates/attestd` ([README](crates/attestd/README.md)), `crates/guest` ([README](crates/guest/README.md)) | `platforms/gcp-snp/appliance/` for the units and image (shared by both platforms; `platforms/gcp-tdx/appliance/` is gcp-tdx's overlay) |
| Change the user's commands | `crates/client`, `crates/cli` | `examples/` |
| Change the image or deployment | [platforms/gcp-snp](platforms/gcp-snp/README.md), [platforms/gcp-tdx](platforms/gcp-tdx/README.md) | [scripts/README.md](scripts/README.md) |
| Check a platform or upstream fact | [docs/reference/](docs/reference/) | The pinned upstream source |
| See what v0 does not do | [Out of scope](docs/design.md#out-of-scope) in the design | [docs/reference/openshell-capabilities.md](docs/reference/openshell-capabilities.md) for what would need OpenShell changes |

## Set up and build

You need Linux on x86-64, Docker (Engine 29 or newer with the containerd image store; see [Installation](README.md#quick-start)), git, jq, curl, python3 and openssl, and for Cargo on the host (`cargo test`, `cargo install`) a C compiler and linker (`build-essential` on Debian and Ubuntu). Rust is pinned in `rust-toolchain.toml` (1.95.0); rustup installs it on first use. Run the workspace tests on the host: the guest's tests look up the running user's account by its UID, so they fail in the builder container, which runs as your UID without an account entry for it.

```shell
cargo test --workspace --locked
```

That builds and tests everything on your machine. Some client tests write large temporary files: if `/tmp` is a small tmpfs and they fail with "Disk quota exceeded", run the tests with `TMPDIR` set to a directory on disk. The guest's `built_*` tests check the example images when `out/images/` holds them (`scripts/build-demo-agent.sh`, `scripts/build-pi-agent.sh`, `scripts/build-opencode-agent.sh`); without the tars they check nothing, pass and print `SKIPPED` (shown with `--nocapture`). Set `VOS_REQUIRE_BUILT_IMAGES=1` to make a missing tar a failure. The binaries that go into the image are built in a Debian trixie container instead (glibc 2.41, as on the appliance; see [scripts/README.md](scripts/README.md) for what is pinned):

```shell
scripts/build-openshell.sh
scripts/build-vopenshell.sh
scripts/build-demo-agent.sh
scripts/build-pi-agent.sh         # only for the Pi example and the opt-in pi and pi-tasks tests
scripts/build-pi-terminal.sh      # only for the pi-terminal example and the opt-in terminal test (builds the Pi image if needed)
scripts/build-opencode-agent.sh   # only for the opencode example and the opt-in opencode test
scripts/build-image.sh --variant debug   # only for the QEMU boot test: the measured image (real-hardware runs build --variant prod; --platform gcp-tdx for gcp-tdx)
```

`build-openshell.sh` clones upstream OpenShell from GitHub once, into `~/.cache/vos-build/openshell-upstream`, and builds the pinned commit; set `OPENSHELL_SOURCE` to a local checkout that contains the commit to skip the download. Outputs go to `out/`; work files go to `~/.cache/vos-build`. Details: [scripts/README.md](scripts/README.md).

To use the command-line tool from a source checkout:

```shell
cargo install --locked --path crates/cli
```

## Tests

Run every layer your change touches, and say in the pull request which ones you ran. Only the last one uses TEE hardware and a cloud; a pass in any other layer, the QEMU boot test included, is not a platform pass.

| Layer | Command | Needs |
|---|---|---|
| Format, lint, unit and vector tests | `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --locked`, `cargo test --workspace --locked` | Rust, a C compiler and linker |
| attestd's real-platform code | `cargo clippy -p vopenshell-attestd --features tpm,snp,tdx --all-targets --locked`; `cargo test -p vopenshell-attestd --features tdx --locked` also runs the configfs-tsm request against a fake report directory | `libtss2-dev` (for `tpm`) |
| Independent oracle for the formats: recomputes the format vectors and fails unless each digest, and each canonical encoding that `crates/protocol/src/vectors.rs` writes out, matches that file | `python3 tests/fixtures/protocol_vectors_oracle.py` | Python |
| The image's Secure Boot databases, boot PCR models and gcp-tdx RTMR models | `python3 scripts/lib/test_secureboot.py` (the Authenticode hash with SHA-256 and SHA-384, the root hash read from the UKI's command line, the db file, the committed PK, KEK and dbx, the PCR models replayed against the event logs and quoted PCRs of the committed real-hardware reports, the RTMR0, RTMR1 and RTMR2 models against the TD quotes of the committed gcp-tdx reports, the systemd-stub section, TDVF firmware and CC event log parsers with crafted files, and the reference files `platforms/gcp-tdx/firmware.json` and `rtmr0-hosts.json`; with `VOS_TDVF_FD` naming Google's TDVF binaries, also their MRTD and CFV) | Python 3 with the pinned [script dependencies](scripts/requirements.txt); see [host setup](scripts/README.md) |
| The build scripts' input checks: the pinned Dockerfile frontend, the artifacts files, the staged files' SHA-256, the image tars' IDs, and the gcp-tdx firmware pin and reference files that `release.json` carries | `scripts/test-build-checks.sh` (made-up inputs and the committed reference files, no Docker) | bash, jq, GNU tar |
| Test helpers: the demo agent's egress reporting and transport routes, the real-hardware run's time limits, signal handling, quota preflight, plan estimate, cleanup of a VM it cannot delete or that gcloud does not find and helpers of its modes (the demo agent image's tag, the wait for GATEWAY_READY, the guard that ends a mode early, the masking of this machine's address and of the home directory, the fault mode's timing of the ends), what the deploy scripts `cleanup.sh` and `create-network.sh` delete, keep and refuse, the reads `upload-image.sh` makes before it uploads, and what `record-golden.sh` records, keeps and refuses (on gcp-tdx with RTMR references too) | `python3 tests/e2e-local/demo_agent_test.py`, `tests/gcp/test-limits.sh` (gcloud, docker and Python stubs, no cloud), `tests/gcp/test-cleanup.sh` and `tests/gcp/test-create-network.sh` (a stateful gcloud stub, no cloud), `tests/gcp/test-upload-image.sh` (a gcloud stub and a stand-in for `secureboot.py`, no cloud or build), `tests/gcp/test-record-golden.sh` (gcloud and CLI stubs, generated evidence, no cloud or build) | Python, jq |
| The Pi example's HTTP service and its task checks | `tests/e2e-local/pi_agent_test.mjs`, which `scripts/build-pi-agent.sh` runs in the image without a network | Docker, the npm registry for the build |
| The pi-terminal example's terminal server on a real pty | `tests/e2e-local/pi_terminal_test.mjs`, which `scripts/build-pi-terminal.sh` runs in the image without a network | Docker (and the pi-agent image, or the npm registry to build it) |
| The opencode example's HTTP service and its task checks, with the image's opencode | `tests/e2e-local/opencode_agent_test.mjs`, which `scripts/build-opencode-agent.sh` runs in the image without a network, against a fake OpenRouter | Docker, `openssl`, the npm registry and github.com for the build |
| Upstream policy conversion vectors | `scripts/gen-policy-vectors.sh`, then `cargo test -p vopenshell-policy-check --locked` | Docker |
| The guest against the pinned gateway, the local Docker engine and Go's tar and image-name code | the ignored tests in the [guest README](crates/guest/README.md#tests) | Docker, the `scripts/build-openshell.sh` outputs, Go 1.26.8 for the differential tests |
| Local end to end, mock platform | `tests/e2e-local/run.sh` (the modes `private` (restricted access, the owner the only caller), `allowlist` (restricted access, the owner and two other callers), `public`, `fault`, `routes` and `sessions`, each a fresh mock boot with its one deployment; or one mode) | Docker, the outputs of `scripts/build-openshell.sh`, `build-vopenshell.sh` and `build-demo-agent.sh`, and on the host glibc 2.39 or newer, libz3, libtss2, `ip` and `openssl` (the script checks) |
| The Pi example end to end, mock platform (opt-in) | `VOS_E2E_OPENROUTER_KEY_FILE=FILE tests/e2e-local/run.sh pi` (the modes `pi` and `pi-tasks`: one or two real calls to a free model, then the four tasks of `deploy-tasks.toml` with Pi's tools on, about 15 more free calls; `pi-tasks` runs the tasks alone). With the key file, `run.sh` without a mode also runs `pi`, `pi-tasks`, `terminal` and `opencode` | As above, plus `scripts/build-pi-agent.sh` and an OpenRouter API key in FILE (mode 0600; it is never printed) |
| The pi-terminal example end to end, mock platform (opt-in) | `VOS_E2E_OPENROUTER_KEY_FILE=FILE tests/e2e-local/run.sh terminal` (Pi's terminal UI through `vopenshell term` on a pty: one real call to a free model, a second only if the first fails) | As for the Pi example, plus `scripts/build-pi-terminal.sh` |
| The opencode example end to end, mock platform (opt-in) | `VOS_E2E_OPENROUTER_KEY_FILE=FILE tests/e2e-local/run.sh opencode` (one prompt and the four tasks with opencode's tools on, about 15 calls to a free model) | As for the Pi example, plus `scripts/build-opencode-agent.sh` |
| Appliance firewall, in containers | `scripts/test-nftables.sh` | Docker |
| Image boot under QEMU (no SEV-SNP or TDX) | `scripts/boot-test-qemu.sh --variant debug --secure-boot` (`--platform gcp-tdx` boots the gcp-tdx image, which must then fail closed without TDX); `--secure-boot-wrong-hash` instead requires the firmware to refuse the UKI | KVM |
| Real hardware (maintainers) | `tests/gcp/run.sh`, one fresh VM per mode: `private`, `allowlist`, `public`, `fault` and `sessions`; with `--openrouter-key-file FILE` also `pi` and `pi-tasks`, and `terminal` when `--modes` names it. `tests/gcp/run.sh --platform gcp-tdx` runs the same modes on C3 TDX VMs, with the TDX tamper checks | A Google Cloud project; see [platforms/gcp-snp/deploy](platforms/gcp-snp/deploy/README.md), and for gcp-tdx [platforms/gcp-tdx/deploy](platforms/gcp-tdx/deploy/README.md) and `C3_CPUS` quota |

The gcp-tdx code has two test sets that need no TDX hardware. The verifier's fixtures `gcp-tdx-testpki-*` and `neg-gcp-tdx-*` (`crates/verifier/tests/fixtures/mock/`) are signed by a deterministic test Intel PKI. The real-data tests `evidence::tdx::tests::real_gcp_tdx_sample_*` verify a quote captured on a C3 VM with Intel's collateral of the same day ([`crates/verifier/tests/data/gcp-tdx-2026-10-09/`](crates/verifier/tests/data/gcp-tdx-2026-10-09/README.md)) against the real pinned Intel root at a fixed time inside the collateral's validity, so they do not expire; attestd's tests check a copy of that quote (`src/platform/gce/testdata/gcp-c3-tdx-quote.bin`). Both run with `cargo test --workspace --locked`. A pass of these is not a platform pass either.

Verifier fixtures under `crates/verifier/tests/fixtures/mock/` are generated; after changing the generator, regenerate them with `VOS_REGEN_FIXTURES=1 cargo test -p vopenshell-verifier --locked fixtures_match_committed` and review the diff.

The pinned roots, the Intel SGX Root CA of gcp-tdx included (`INTEL_SGX_ROOT_SHA256`), are in `crates/verifier/src/anchors.rs`. Record a new or changed root's source and fetch date in [crates/verifier/anchors/README.md](crates/verifier/anchors/README.md); a root change needs two reviews (below).

The Pi example pins its base image by digest and Pi by exact version, with every npm package in `package-lock.json`; to move to another Pi version, follow [examples/pi-agent/README.md](examples/pi-agent/README.md#updating-pi) and rerun its tests. The Pi and opencode images share their fixed tasks ([examples/agent-tasks](examples/agent-tasks/README.md)), and the pi-terminal image starts from the Pi image: after a change there, rebuild the three images, which runs their tests. A changed example policy needs `scripts/gen-policy-vectors.sh` again: `cargo test -p vopenshell-policy-check` fails until every `examples/*/*.yaml` has upstream's current vector.

## Rules for code

- **Fail closed.** A check that cannot be made is NOT CHECKED or FAIL, never PASS. Untrusted input (evidence, collateral, metadata, upstream output) is parsed strictly with size limits; unknown fields are refused.
- **Add a rejection test** for every check you add or change: a case where the code must refuse, and the reason it gives. The [local](tests/e2e-local/run.sh) and [real-hardware](tests/gcp/run.sh) tests show the style.
- **Keep the verifier pure.** It does no I/O and depends only on `crates/protocol`, `crates/policy-check`, the vendored policy schema and pure verification libraries. Nothing in the CVM depends on the verifier.
- **Share pure rules, do not copy them.** The ledger rules and the pre-ADMIT check live in `crates/protocol` (`tracker`, `admit`); the policy model and policy rules live in `crates/policy-check`, which is pure (no I/O) and may be used by the guest, the client and the verifier. A check the verifier makes on a deploy request must also run before ADMIT, so a refusal records nothing.
- **One format, one definition.** Formats live in `crates/protocol`; a format change updates its vectors and `tests/fixtures/protocol_vectors_oracle.py` together, and [docs/design.md](docs/design.md) if it is normative there.
- **Scope every guarantee** in code comments, claim texts and output, as in documentation below.

## Documentation style

- Write everything in English, including code, commits, logs and error messages.
- Use active voice and short sentences. No marketing.
- **Scope every guarantee.** Put its qualification in the same sentence or the next one. Avoid "The verifier proves the evidence belongs to this boot." Write "On gcp-snp, P2 (the evidence belongs to this boot) relies on Google's host-managed virtual TPM behaving honestly. This is an assumption, not a cryptographic check."
- **Say what exists.** Describe v0 in present tense only for what the code does; list what it does not do in the design's [Out of scope](docs/design.md#out-of-scope) section, or label plans **Planned**. Cite public sources with a version or date, or label a statement **To verify**.
- **Link, do not copy.** Use relative links. Draw diagrams in Mermaid, which GitHub renders.

## Commits and pull requests

Use [Conventional Commits](https://www.conventionalcommits.org/): `<type>(<scope>): <description>`.

- **Types:** `feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `ci`, `chore`.
- **Scope:** a crate, directory or document, such as `verifier`, `guest`, `gcp-snp`, `gcp-tdx` or `architecture`.
- Mark breaking changes with `!`. Explain why in the body.

### Pull request checklist

One pull request covers one behavior or one documentation topic.

- [ ] Every commit follows Conventional Commits.
- [ ] The tests I ran are named, and a changed check has a rejection test.
- [ ] No secrets, private keys or unredacted instance identifiers (evidence from a real project names it).
- [ ] Affected claims are named, for example `W1` or `policy.effective`, and README, ARCHITECTURE.md or docs/design.md still describe what the code does.
- [ ] Possible upstream vulnerabilities are not described publicly ([why](#changes-that-touch-openshell)).
- [ ] My employer allows the contribution, if it has rights to my work.

## Review levels

These paths need two maintainer reviews, because they decide what a verifier concludes, what is measured, and what the CVM accepts:

- `crates/protocol/`, `crates/verifier/`, `crates/attestd/`, `crates/guest/`, `third_party/`
- `crates/client/src/deploy.rs` and the TLS and collateral code in `crates/client/`
- `platforms/*/appliance/` (the measured system image) and `scripts/builder/`

Everything else needs one review, except that two are needed for any change that widens a claim, removes a qualification or a "not proven" entry, weakens a rejection (for example accepting mock evidence without `--allow-mock`), or changes a trust root, a component's privileges or who holds a key. For a first contribution to a two-review path, open an issue with your approach first.

## Changes that touch OpenShell

vopenshell v0 runs upstream OpenShell pinned to one commit (`OPENSHELL_COMMIT` in `scripts/lib/common.sh`), with the patches in `third_party/openshell-patches`. Moving to another commit is one change that updates, together: the pin; the patches, regenerated against the new commit (rerun `tests/gcp/hostile.sh redirect`); `third_party/openshell-policy-schema` (copy, hash, README); `third_party/openshell-providers` (upstream's `providers/*.yaml`, `SHA256SUMS`, and the set digest in its README and in the test `pinned_profiles_are_upstreams`); the policy vectors (`scripts/gen-policy-vectors.sh`); the modeled conversion, baseline paths and policy rules in `crates/policy-check` if upstream changed them, including the ports in `crates/policy-check/src/upstream` (each cites the upstream file and lines it ports); the provider-profile model in `crates/guest/src/controller/profiles.rs`, and the controller's other pre-ADMIT ports (`provider_policy.rs` with `crates/policy-check/src/upstream/compose.rs`, the provider-rule composition and upstream's checks of the composed policy; `identity.rs`, the Docker driver's workload identity resolution; each cites upstream's lines); `image_accounts.rs` models how Docker and containerd pick and unpack an image, extended attributes included (cited functions; the attribute limits also cite the kernel, so recheck them after an appliance kernel change), so after a Docker or containerd change rerun its ignored differential tests against the local engine (`cargo test -p vopenshell-guest --lib --locked -- --ignored real_docker_accounts_match_the_model real_docker_layer_application_matches_the_model`); `image_scan.rs` ports Go's `archive/tar` reader, `image_accounts.rs` Go's reading of config timestamps, and `image_names.rs` the names a load gives (moby `LoadImage`, containerd `client.Import` and `ImportIndex`, distribution/reference) and the repo digests Docker reports for them (moby `collectRepoTagsAndDigests`), so after a Docker change also check them against the new release's sources and rerun their differential tests with the Go version that builds it (`VOS_GO=<go> cargo test -p vopenshell-guest --lib --locked -- --ignored go_tar_reader_differential go_time_differential reference_differential`); the ports in `crates/policy-check` must match upstream's verdicts in the regenerated policy vectors (`cargo test -p vopenshell-policy-check --locked`), which leave out every check that depends on the sandbox's providers (`scripts/policy-vectors/main.rs`), so the provider ports are checked by review against the upstream lines they cite, by their unit tests on the vendored profiles (`cargo test -p vopenshell-guest --lib --locked`) and by the local end-to-end run; `MAX_SANDBOX_NAME_LEN` and the other limits taken from upstream; the Pi example's network rule for Node.js, which exists because upstream's `openrouter` provider profile allows only OpenCode's path ([why](examples/pi-agent/README.md#why-the-policy-has-a-rule-for-nodejs)); and the release manifest's pins after a rebuild.

Capabilities that would make v0 stronger, such as a single-deployment mode, are listed in [docs/reference/openshell-capabilities.md](docs/reference/openshell-capabilities.md); each is a candidate for OpenShell's [RFC process](https://github.com/NVIDIA/OpenShell/tree/8719fc9f37a93dd96435cf6753ae53c8ee8809e6/rfc), proposed through its [contributing guide](https://github.com/NVIDIA/OpenShell/blob/8719fc9f37a93dd96435cf6753ae53c8ee8809e6/CONTRIBUTING.md).

**Upstream weaknesses** go privately to NVIDIA first, under [OpenShell's security policy](https://github.com/NVIDIA/OpenShell/blob/main/SECURITY.md), never into public issues, RFCs or patches. Until disclosure is coordinated, public documents, ours included, state only generic requirements.

## Coding agents

You may use coding agents. You remain the author.

- Be able to explain every change, including its effect on trust boundaries, without the agent.
- Review and test the changes yourself.
- Agents invent plausible platform details; cite a public source for each.
- Do not paste agent transcripts into pull requests.
- Never give agents credentials, signing keys or other secrets.

## Reporting security issues

Use GitHub private vulnerability reporting: open the repository's **Security** tab and select **Report a vulnerability**. It will be enabled when the repository is published.

Never report a vulnerability, or ask for a contact, in a public issue, pull request or discussion.

Report privately, for example, when:

- the verifier accepts evidence it should reject;
- a network-facing process can reach a key or credential that [ARCHITECTURE.md](ARCHITECTURE.md#2-components-and-trust-boundaries) does not give it;
- the provisioning credential can be used for anything but the owner-signed deployment recorded in the ledger before use, or administration is possible after the [closing step](ARCHITECTURE.md#5-the-closing-step);
- a secret can reach anything but OpenShell's credential store, or be sent on evidence that did not pass.

Report hardware or cloud provider vulnerabilities to the vendor, and tell us privately if they affect a vopenshell claim.

## License

vopenshell is licensed under the [Apache License 2.0](LICENSE). By contributing, you agree that your contribution is licensed under it.

Copy third-party code only under compatible licenses, keep its notices, and record where it came from, as [third_party/openshell-policy-schema](third_party/openshell-policy-schema/README.md) does. Do not copy from projects under the Business Source License (such as Edgeless Constellation and Contrast), from AGPL-licensed code, or from code without a license.
