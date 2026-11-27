# Secure Boot databases

The appliance image boots with Secure Boot enforced, but the build signs nothing and reads no key: the UKI has no signature (the Debian kernel inside it keeps Debian's own, which nothing checks). GCE enrolls four databases from the image's `shieldedInstanceInitialState`, which [upload-image.sh](../../deploy/upload-image.sh) sets from the files here and from the build:

| Database | Content | File |
|---|---|---|
| PK | the certificate `PK.der`, whose private key nobody knows | `PK.der` (committed) |
| KEK | the certificate `KEK.der`, whose private key nobody knows | `KEK.der` (committed) |
| db | one `EFI_CERT_SHA256` entry: the Authenticode SHA-256 of the build's UKI | `out/<platform>/<variant>/secure-boot-db.bin` (built) |
| dbx | the revocation list GCE enrolls by default | `dbx.bin` (committed, uefi.org's update file) |

Both platforms and both variants use the same PK, KEK and dbx; the db is per build.

## How the UKI is admitted

The firmware loads one file, `EFI/BOOT/BOOTX64.EFI` on the ESP, which is the build's `uki.efi`. The UKI has no signature, so the firmware computes its Authenticode SHA-256 and looks for it in db. db holds that hash and nothing else, so the firmware starts this UKI and refuses any other EFI program. systemd-stub inside the UKI then starts the kernel embedded in the UKI without a second check.

[scripts/lib/secureboot.py](../../../../scripts/lib/secureboot.py) computes the hash (`authenticode`) and writes the db file (`db`). What GCE enrolls is an `EFI_SIGNATURE_LIST` of 76 bytes: type `EFI_CERT_SHA256` (`c1c41626-504c-4092-aca9-41f936934328`), owner `5b8e8c5e-2f6c-4e0b-9a3b-7a1d0c9e4f21`, then the 32-byte hash.

GCE takes a database file whose name ends in `.bin` (gcloud sends it as `BIN`) as an authenticated variable, the format of uefi.org's dbx updates: an `EFI_TIME`, a `WIN_CERTIFICATE_UEFI_GUID` holding a PKCS#7 SignedData, then the signature lists. It enrolls the lists and does not check the signature: a db file signed by a key enrolled nowhere was accepted. A bare list is not accepted: GCE stops the VM about 50 s after creation, before the firmware prints anything (`compute.instances.hostError`), with Secure Boot on or off. The db file therefore wraps the list in a fixed header whose SignedData names the KEK as signer with the dummy value r = s = 1, so the file is the same for every build of the same UKI. These are observations on N2D SEV-SNP and C3 TDX on 2026-10-10, not documented GCE behaviour.

## PK and KEK whose private keys nobody knows

Whoever holds the private key of the PK or a KEK can sign an update of db or dbx and, from inside a running VM, add entries that persist in its firmware storage. Here nobody can. Each public key is a P-256 point derived from a fixed string: its x-coordinate is the first `SHA-256("vopenshell secure boot PK <n>")` (or `KEK`) for n = 0, 1, … that lies on the curve, and y is the even root. Nobody knows the discrete logarithm of such a point, which would be the private key. A certificate needs a signature by its own key, so these two carry the dummy ECDSA value r = s = 1. Firmware never checks the self-signature of a PK or KEK.

The certificates are byte for byte what the script derives:

```shell
python3 scripts/lib/secureboot.py certs platforms/gcp-snp/appliance/secureboot --check
```

## dbx

`dbx.bin` is the uefi.org update [dbxupdate_x64_1.bin](https://uefi.org/sites/default/files/resources/dbxupdate_x64_1.bin), byte for byte (SHA-256 `1d0ef6d139ba323a2b293ff825701cd37fa840cb636d11760d6096e2b4ddea81`). GCE enrolls its signature lists, 11936 bytes (the Canonical, Cisco and Debian signing certificates and 183 SHA-256 hashes): the dbx it enrolls when an image sets none, and the one in the event logs of the real-hardware runs. The image sets it explicitly so that PCR 7 does not follow Google's default when Google changes it. To see the lists:

```shell
python3 scripts/lib/secureboot.py lists platforms/gcp-snp/appliance/secureboot/dbx.bin dbx-lists.bin
sha256sum dbx-lists.bin
```

The SHA-256 is `14bbeada46dcb45efb204f3dce6b80b346b87294c04690a1dd121c4136afaca9`.

## PCR 7

PCR 7 measures the Secure Boot state: `SecureBoot` = 1, PK, KEK, db and dbx as GCE enrolled them (GCE wraps the PK and KEK certificates in signature lists owned by its GUID `d281fad2-8d88-47a4-9792-5baa47bb1b89`, and enrolls the lists of the `.bin` files), a separator, then the db entry that admitted the UKI. `release.json` records the SHA-256 of the PK and KEK certificates (`PK.der`, `KEK.der`, before GCE wraps them) as `secure-boot-pk` and `secure-boot-kek`, of the db and dbx signature lists GCE enrolls as `secure-boot-db` and `secure-boot-dbx`, and the UKI's hash as `uki-authenticode` (`secureboot.py artifacts` prints them). Because db holds the UKI's hash, PCR 7 differs for every release, platform and variant, and anyone can compute it from the repository and the build:

```shell
python3 scripts/lib/secureboot.py predict --platform gcp-snp --uki out/gcp-snp/prod/uki.efi
```

It prints PCR 7 and PCR 4 (the UKI) for gcp-snp. gcp-tdx measures the GPT and the UKI into PCR 2, so pass the disk too:

```shell
python3 scripts/lib/secureboot.py predict --platform gcp-tdx --uki out/gcp-tdx/prod/uki.efi --disk out/gcp-tdx/prod/disk.raw
```

[record-golden.sh](../../deploy/record-golden.sh) refuses to record golden PCRs from a VM whose quoted values differ, for example a VM booted with Secure Boot off. A disk recreated from a snapshot carries none of these databases (GCE applies its defaults), so its PCR 7 differs and verification fails: create VMs from the image. The databases are public, so anyone who can create images in the project can enroll the same ones for another disk; what identifies the boot is the release ID and the boot PCRs, and the image turns partition discovery and swap off so that partitions added to a disk stay unused.

## RTMR0 on gcp-tdx

On gcp-tdx the firmware measures the same Secure Boot events into the TD's RTMR0 too, with SHA-384: `SecureBoot`, PK, KEK, db and dbx after the TD HOB and the firmware's configuration volume, and the db entry that admitted the UKI as RTMR0's last event. `secureboot.py rtmr` computes them from the same files and the build's db, and `build-image.sh` writes them into `release.json` as `tdx.rtmr0.secure_boot` and `tdx.rtmr0.db_authority` ([gcp-tdx](../../../gcp-tdx/README.md#rtmr-references)). The Intel-signed TD quote then carries the Secure Boot state, which matters most in a `td` appraisal: there the vTPM's PCRs are not required, and Secure Boot with a db that holds only the UKI's hash is what keeps systemd-stub's initrd, microcode and devicetree add-ons, which it measures only into the TPM, from loading. A boot with Secure Boot off fails `boot.tdx_rtmr0`.

## Changing these files

A new PK, KEK or dbx changes PCR 7 of every image built afterwards and needs its golden PCRs recorded again; on gcp-tdx it also changes the RTMR0 events that the rebuild writes into `release.json`. Images uploaded before keep the databases they were created with.
