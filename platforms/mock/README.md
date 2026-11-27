# Platform: mock

A software stand-in for the hardware report (SNP or TDX) and the vTPM, for unit tests and local runs: `vopenshell-attestd --platform mock --allow-mock` keeps a software PCR bank and signs `MockEvidence` with an Ed25519 key (see `crates/protocol/src/evidence.rs` and `crates/protocol/src/binding.rs`).

Mock evidence proves nothing about hardware. Verifiers accept it only with an explicit `--allow-mock`, and the claim tree then says so.

## Mock-only settings

What the Google Cloud appliance (gcp-snp and gcp-tdx alike) takes from the platform, a local run passes on the command line (`tests/e2e-local/run.sh` shows a complete run):

| Setting | gcp-snp and gcp-tdx | mock |
|---|---|---|
| Owner key and access mode | instance metadata `vopenshell-owner-key` and `vopenshell-access` | attestd `--mock-owner-key B64` (or `--mock-owner-key-file FILE`) and `--mock-access restricted\|public` |
| Containers in `live` | every container on the host | attestd `--mock-live-namespace LABEL`: only OpenShell's containers labelled `openshell.ai/sandbox-namespace=LABEL`. The controller's `--sandbox-label` must be the same LABEL: it is the gateway's sandbox namespace |
| Supervisor image pin | the `openshell/supervisor:vos1` line of `/usr/share/vopenshell/images/images.tsv` | attestd `--supervisor-image-id sha256:<id>` (or `--images-list FILE`). Without a pin no container counts as a supervisor, so no READBACK can be recorded |
| Unit InvocationIDs in `live` | `systemctl show` | attestd `--mock-static-units DOCKERD,GATEWAY,GUEST` |
| Gateway start | `systemctl start openshell-gateway.service` | controller `--gateway-launch spawn` (refused on gcp-snp and gcp-tdx): it runs the gateway itself and writes `gateway.pid` in `--gateway-state-dir` for the test's cleanup; with `--gateway-launch await` something else starts it once the ready file exists |
