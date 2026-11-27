#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Uploads a built appliance image (scripts/build-image.sh) of one platform,
# gcp-snp (default) or gcp-tdx, to GCE in project $VOS_GCP_PROJECT (or
# --project; required):
# 0. checks the build: SHA256SUMS, and that secure-boot-db.bin holds the
#    Authenticode hash of uki.efi that release.json records, with the
#    committed PK, KEK and dbx release.json names; if an image of that name
#    already exists, stops at once: done if its description shows the same
#    release ID and UKI and its stored Secure Boot databases are these files
#    (a rebuild of the same inputs gives the same image), refused otherwise (give the new build another image_name in
#    release.json);
# 1. packs disk.raw into a sparse, gzipped GNU tar (the format GCE imports)
#    under ~/.cache/vos-build/upload/;
# 2. creates the bucket gs://$VOS_BUCKET (default vos-artifacts-<project>)
#    if needed (us-central1, uniform access, public access prevention, label
#    owner=vopenshell, and no soft delete, so that the staging object step 4
#    deletes is gone at once, not kept and billed for GCS's default 7 days)
#    and copies the tar. A bucket that already exists must belong to the
#    project (bucket names are global: a bucket of that name in another
#    project stops the script), and keeps its own soft-delete policy
#    (`gcloud storage buckets update gs://B --clear-soft-delete` turns it
#    off);
# 3. `gcloud compute images create` with the exact name from
#    out/<platform>/<variant>/release.json, label owner=vopenshell, the
#    Secure Boot databases (shieldedInstanceInitialState): the committed PK
#    and KEK certificates, which have no private key, db = the build's
#    secure-boot-db.bin (the UKI's Authenticode hash) and dbx = the committed
#    dbx.bin (uefi.org's update file), both sent as BIN because their names
#    end in .bin (all four set, so GCE adds none of its defaults), and per
#    platform:
#      gcp-snp  family vos-snp, guest OS features UEFI_COMPATIBLE,
#               SEV_CAPABLE, SEV_SNP_CAPABLE, GVNIC, VIRTIO_SCSI_MULTIQUEUE
#      gcp-tdx  family vos-tdx, guest OS features UEFI_COMPATIBLE,
#               TDX_CAPABLE, GVNIC, VIRTIO_SCSI_MULTIQUEUE, label
#               platform=gcp-tdx and the platform in the description
#    (each image has only its own platform's features, so GCE refuses an
#    SNP VM from a TDX image and the reverse);
# 4. deletes the staging object, also when step 3 fails;
# 5. reads the image back and checks that GCE stored PK, KEK, db and dbx byte
#    for byte (PCR 7 measures them).
#
# A read of the image or the bucket that fails for another reason than "not
# found" (no login, a missing permission, an API that is not enabled), and a
# bucket of another project, stop the script before it packs or uploads
# anything.
#
# Usage: upload-image.sh [--platform gcp-snp|gcp-tdx] [--variant prod|debug]
#                        [--yes] [--project P] [--keep-object]
#   --platform  default: $VOS_PLATFORM, else gcp-snp

set -euo pipefail
# shellcheck source=platforms/gcp-snp/deploy/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

platform="${VOS_PLATFORM_ENV:-gcp-snp}"
variant=prod
keep_object=0
while [[ $# -gt 0 ]]; do
	case "$1" in
		--platform) platform="${2:-}"; shift 2 ;;
		--variant) variant="${2:-}"; shift 2 ;;
		--project) VOS_GCP_PROJECT="${2:-}"; shift 2 ;;
		--keep-object) keep_object=1; shift ;;
		--yes) DRY_RUN=0; shift ;;
		-h | --help) sed -n '2,/^set -euo/p' "$0" | sed -e '$d' -e 's/^# \{0,1\}//'; exit 0 ;;
		*) die "unknown argument: $1" ;;
	esac
done
case "$variant" in prod | debug) ;; *) die "--variant must be prod or debug" ;; esac
vos_set_platform "$platform"

dir="${VOS_OUT_DIR}/${VOS_PLATFORM}/${variant}"
raw="${dir}/disk.raw"
release="${dir}/release.json"
db="${dir}/secure-boot-db.bin"
sb="${VOS_REPO_ROOT}/platforms/gcp-snp/appliance/secureboot"
[[ -f "$raw" ]] || die "missing $raw (run scripts/build-image.sh --platform ${VOS_PLATFORM} --variant $variant)"
[[ -f "$release" ]] || die "missing $release (an incomplete image cannot be uploaded)"
[[ -f "$db" ]] || die "missing $db (an image built before the keyless Secure Boot change; rebuild it)"
command -v python3 >/dev/null || die "python3 is required"
(cd "$dir" && sha256sum --quiet -c SHA256SUMS) || die "checksums in ${dir}/SHA256SUMS do not match"
check_release_platform "$release"

image_name="$(jq -er '.image_name' "$release")"
release_id="$(jq -er '.release_id' "$release")"
# release.json is not covered by SHA256SUMS, and the image name also names
# a local file: only a valid GCE name and a hex release ID go further.
check_gce_name "$image_name"
[[ "$release_id" =~ ^[0-9a-f]{64}$ ]] || die "release_id in $release is not 64 hex digits"
uki_sha="$(jq -er '.artifacts.uki' "$release")"
uki_auth="$(jq -er '.artifacts["uki-authenticode"]' "$release")"
# The db must hold uki.efi's Authenticode hash, and release.json must name
# these db, PK, KEK and dbx files; `predict --release` checks both.
python3 -I "${VOS_REPO_ROOT}/scripts/lib/secureboot.py" predict --platform "$VOS_PLATFORM" \
	--uki "${dir}/uki.efi" --disk "$raw" --release "$release" >/dev/null ||
	die "release.json does not match uki.efi and the committed Secure Boot files in ${sb}"
# Scratch files of this run only (two uploads may run at once).
mkdir -p "$VOS_BUILD_DIR"
scratch="$(mktemp -d "${VOS_BUILD_DIR}/upload-check.XXXXXX")"
trap 'rm -rf "$scratch"' EXIT
python3 -I "${VOS_REPO_ROOT}/scripts/lib/secureboot.py" db "$uki_auth" "${scratch}/db.bin"
cmp -s "${scratch}/db.bin" "$db" || die "$db does not hold the UKI's Authenticode hash ${uki_auth}"
guard_name "$image_name"
check_image_platform "$image_name"
if [[ "$variant" == debug && "$image_name" != *-debug-* ]]; then
	die "debug image name must carry the debug marker: $image_name"
fi
size="$(stat -c %s "$raw")"
((size % (1024 * 1024 * 1024) == 0)) || die "$raw is not a whole number of GiB"

require_gcloud
guard_name "$VOS_BUCKET"
dry_run_banner

# Before packing and uploading: GCE refuses an existing name only at
# `images create`, after the whole upload. A rebuild of the same inputs gives
# the same release ID, UKI and db, so the same image: nothing to upload.
image_json="${scratch}/image.json"
rc=0 image_out=""
vos_read image_out "/global/images/${image_name}' was not found" \
	compute images describe "$image_name" --project "$VOS_GCP_PROJECT" --format=json || rc=$?
((rc != 2)) || die "could not read the image ${image_name} (gcloud said why, above); nothing was uploaded"
if ((rc == 0)); then
	printf '%s\n' "$image_out" >"$image_json"
	if jq -e --arg r "$release_id" --arg a "$uki_auth" \
		'.description | fromjson? // {} | .schema == "vopenshell.gce_image.v2" and .release_id == $r and .uki_authenticode_sha256 == $a' \
		"$image_json" >/dev/null 2>&1 &&
		python3 -I "${VOS_REPO_ROOT}/scripts/lib/secureboot.py" check-image "$image_json" "$db"; then
		log "image $image_name already exists with release ID ${release_id}, this UKI (Authenticode ${uki_auth}) and these Secure Boot databases; nothing to upload"
		exit 0
	fi
	existing="$(printable "$(jq -r '.description // "none"' "$image_json")")"
	die "image $image_name already exists in project $VOS_GCP_PROJECT with another UKI, release or Secure Boot databases (description: ${existing}): set a new image_name in $release before uploading"
fi

# The bucket's state, before the long packing step.
bucket_rc=0
vos_bucket_exists || bucket_rc=$?
((bucket_rc != 3)) || die "refusing gs://${VOS_BUCKET}, a bucket of another project (above); nothing was uploaded"
((bucket_rc != 2)) || die "could not read the bucket gs://${VOS_BUCKET} (gcloud said why, above); nothing was uploaded"

upload_dir="${VOS_BUILD_DIR}/upload"
tarball="${upload_dir}/${image_name}.tar.gz"
object="gs://${VOS_BUCKET}/images/${image_name}.tar.gz"
if [[ "$DRY_RUN" == 1 ]]; then
	log "would pack $raw into $tarball"
else
	# In this run's own scratch directory, so uploads can run at once.
	pack="${scratch}/pack"
	mkdir -p "$pack" "$upload_dir"
	cp --sparse=always "$raw" "${pack}/disk.raw"
	tar --format=oldgnu -Sczf "$tarball" -C "$pack" disk.raw
	rm -f "${pack}/disk.raw"
	log "packed $(du -h "$tarball" | cut -f1) $tarball"
fi

if ((bucket_rc == 0)); then
	log "bucket gs://${VOS_BUCKET} exists"
else
	# Another upload started at the same time may create it first.
	if ! mut "$GCLOUD" storage buckets create "gs://${VOS_BUCKET}" \
		--project "$VOS_GCP_PROJECT" \
		--location "$VOS_REGION" \
		--uniform-bucket-level-access \
		--public-access-prevention \
		--soft-delete-duration 0 \
		--default-storage-class STANDARD; then
		bucket_rc=0
		vos_bucket_exists || bucket_rc=$?
		((bucket_rc == 0)) || die "could not create the bucket gs://${VOS_BUCKET}"
		log "bucket gs://${VOS_BUCKET} was created by another run"
	fi
	mut "$GCLOUD" storage buckets update "gs://${VOS_BUCKET}" --update-labels "$VOS_OWNER_LABEL"
fi

mut "$GCLOUD" storage cp "$tarball" "$object"

description="$(jq -cn --arg r "$release_id" --arg u "$uki_sha" --arg a "$uki_auth" --arg v "$variant" \
	'{schema: "vopenshell.gce_image.v2", release_id: $r, uki_sha256: $u, uki_authenticode_sha256: $a, variant: $v}')"
labels="${VOS_OWNER_LABEL},variant=${variant},release=${release_id:0:12}"
if [[ -n "$VOS_PLATFORM_LABEL" ]]; then
	description="$(jq -c --arg p "$VOS_PLATFORM" '. + {platform: $p}' <<<"$description")"
	labels+=",${VOS_PLATFORM_LABEL}"
fi
if ! mut "$GCLOUD" compute images create "$image_name" \
	--project "$VOS_GCP_PROJECT" \
	--source-uri "$object" \
	--family "$VOS_IMAGE_FAMILY" \
	--storage-location "$VOS_REGION" \
	--guest-os-features "$VOS_GUEST_OS_FEATURES" \
	--platform-key-file "${sb}/PK.der" \
	--key-exchange-key-file "${sb}/KEK.der" \
	--signature-database-file "$db" \
	--forbidden-database-file "${sb}/dbx.bin" \
	--labels "$labels" \
	--description "$description"; then
	if [[ "$keep_object" == 0 ]]; then
		"$GCLOUD" storage rm "$object" >/dev/null 2>&1 ||
			warn "could not delete the staging object; delete it with: gcloud storage rm $object"
	fi
	rm -f "$tarball"
	die "gcloud compute images create failed (see above); no image was created"
fi

if [[ "$keep_object" == 0 ]]; then
	mut "$GCLOUD" storage rm "$object"
fi
[[ "$DRY_RUN" == 1 ]] || rm -f "$tarball"

# GCE must keep PK, KEK, db and dbx as given (db and dbx are authenticated
# variables, type BIN): PCR 7 measures them, and record-golden.sh predicts
# it from these files.
if [[ "$DRY_RUN" == 0 ]]; then
	ro compute images describe "$image_name" --project "$VOS_GCP_PROJECT" --format=json >"$image_json"
	python3 -I "${VOS_REPO_ROOT}/scripts/lib/secureboot.py" check-image "$image_json" "$db" ||
		die "image $image_name was created, but GCE did not keep the Secure Boot databases as given (above). Delete it: gcloud compute images delete $image_name --project $VOS_GCP_PROJECT"
	log "GCE stored PK, KEK, db (the UKI's Authenticode hash ${uki_auth}) and dbx as given"
fi
log "image: projects/${VOS_GCP_PROJECT}/global/images/${image_name} (family ${VOS_IMAGE_FAMILY})"
