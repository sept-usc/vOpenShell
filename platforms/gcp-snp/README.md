# Platform: gcp-snp

Google Cloud N2D confidential VMs with AMD SEV-SNP and Google's vTPM. vopenshell v0 trusts Google's vTPM (R-PRB); see the [roots of trust](../../docs/design.md#roots-of-trust) in the design.

- [`appliance/`](appliance/README.md): the mkosi profile for the measured image (Debian trixie, an unsigned UKI that Secure Boot admits by its hash, dm-verity root, `/var` on tmpfs, static Docker 29, vopenshell units), in `prod` and `debug` variants.
- [`deploy/`](deploy/README.md): gcloud scripts to create the network, upload the image, create VMs, record golden PCRs and clean up every `vos-` resource. They are dry runs unless given `--yes`.

Both directories also serve [gcp-tdx](../gcp-tdx/README.md) (Intel TDX on C3): its image is this appliance plus a small overlay, and the deploy scripts take `--platform gcp-tdx`.

The build scripts are in [`scripts/`](../../scripts/README.md). The Secure Boot PK, KEK and dbx are public files in [`appliance/secureboot/`](appliance/secureboot/README.md); nobody knows a private key for the PK or KEK, and the build signs nothing. Owner keys stay outside this repository (the tutorials use `~/.vopenshell/`).
