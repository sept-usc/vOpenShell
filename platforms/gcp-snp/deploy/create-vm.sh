#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Creates one confidential VM from the exact appliance image (never a
# family), for one platform:
#   gcp-snp  (default) N2D with AMD SEV-SNP: n2d-standard-4, AMD Milan
#   gcp-tdx  C3 with Intel TDX: c3-standard-4, no minimum CPU platform (C3
#            is Sapphire Rapids only), label platform=gcp-tdx
# Both: us-central1-a, Secure Boot, vTPM and integrity monitoring on,
# TERMINATE on host maintenance and no
# automatic restart, no service account and no scopes, project SSH keys
# blocked, OS Login and the serial console off, an ephemeral external IP on
# vos-vpc, network tag vos-gw, labels owner=vopenshell. The owner's Ed25519
# public key and the access mode go into instance metadata
# (vopenshell-owner-key, vopenshell-access), where attestd reads them and
# records them as OWNER_KEY before any deployment; a missing or invalid
# value stops attestd and the VM powers off. The access mode is fixed for
# the boot. Verifiers never trust metadata itself: they compare OWNER_KEY with
# the key and mode they expect.
#
# Usage: create-vm.sh --owner-pub KEY --access restricted|public
#                     [--platform gcp-snp|gcp-tdx] [--variant prod|debug]
#                     [--image NAME] [--name NAME] [--ttl YYYYMMDD] [--yes]
#   --platform   default: $VOS_PLATFORM, else gcp-snp
#   --owner-pub  base64 of the raw 32-byte Ed25519 public key, or a file
#                holding it (`vopenshell keygen` prints it)
#   --access     who may call the agent: exactly the callers the boot's
#                deployment lists, signed (restricted; the owner only if
#                listed), or anyone, unsigned (public)
#   --image      image name (default: image_name from
#                out/<platform>/<variant>/release.json, and then the image's
#                description must name that release ID and UKI); an image
#                named for the other platform (vos-snp-*, vos-tdx-*) is
#                refused
#   --name       instance name (default vos-<access>-gw-<UTC yyyymmdd-hhmm>,
#                for gcp-tdx vos-<access>-tdx-gw-<UTC yyyymmdd-hhmm>)
#   --ttl        label ttl=YYYYMMDD (default: tomorrow, UTC)

set -euo pipefail
# shellcheck source=platforms/gcp-snp/deploy/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

owner_key=""
access=""
variant=prod
image=""
name=""
ttl="$(date -u -d tomorrow +%Y%m%d)"
platform="${VOS_PLATFORM_ENV:-gcp-snp}"
while [[ $# -gt 0 ]]; do
	case "$1" in
		--platform) platform="${2:-}"; shift 2 ;;
		--owner-pub | --owner-key) owner_key="${2:-}"; shift 2 ;;
		--access) access="${2:-}"; shift 2 ;;
		--scenario) die "--scenario was replaced by --access restricted|public" ;;
		--variant) variant="${2:-}"; shift 2 ;;
		--image) image="${2:-}"; shift 2 ;;
		--name) name="${2:-}"; shift 2 ;;
		--ttl) ttl="${2:-}"; shift 2 ;;
		--project) VOS_GCP_PROJECT="${2:-}"; shift 2 ;;
		--yes) DRY_RUN=0; shift ;;
		-h | --help) sed -n '2,/^set -euo/p' "$0" | sed -e '$d' -e 's/^# \{0,1\}//'; exit 0 ;;
		*) die "unknown argument: $1" ;;
	esac
done

case "$access" in
	restricted | public) ;;
	private | allowlist) die "--access $access is from deploy format 4: use restricted and list the callers (the owner too, if it calls) in the deploy file" ;;
	*) die "--access must be restricted or public" ;;
esac
case "$variant" in prod | debug) ;; *) die "--variant must be prod or debug" ;; esac
vos_set_platform "$platform"
machine_type="$VOS_MACHINE_TYPE"
[[ "$ttl" =~ ^[0-9]{8}$ ]] || die "--ttl must be YYYYMMDD"
[[ -n "$owner_key" ]] || die "--owner-pub is required"
if [[ -f "$owner_key" ]]; then
	owner_key="$(tr -d '[:space:]' <"$owner_key")"
fi
# Raw 32-byte key, standard padded base64 (44 characters).
[[ "$owner_key" =~ ^[A-Za-z0-9+/]{43}=$ ]] || die "--owner-pub must be base64 of 32 bytes (44 characters)"
key_len="$(printf '%s' "$owner_key" | base64 -d 2>/dev/null | wc -c)"
[[ "$key_len" == 32 ]] || die "--owner-pub decodes to $key_len bytes, expected 32"

if [[ -z "$image" ]]; then
	release="${VOS_OUT_DIR}/${VOS_PLATFORM}/${variant}/release.json"
	[[ -f "$release" ]] || die "missing $release; pass --image"
	check_release_platform "$release"
	image="$(jq -er '.image_name' "$release")"
fi
guard_name "$image"
check_gce_name "$image"
check_image_platform "$image"
if [[ "$variant" == prod && "$image" == *-debug-* ]]; then
	die "image $image is a debug image; pass --variant debug to use it deliberately"
fi
[[ -n "$name" ]] || name="vos-${access}-${VOS_VM_INFIX}gw-$(date -u +%Y%m%d-%H%M)"
guard_name "$name"
check_gce_name "$name"

require_gcloud
dry_run_banner

if [[ "$DRY_RUN" == 0 ]]; then
	description="$(ro compute images describe "$image" --project "$VOS_GCP_PROJECT" --format='value(description)')" ||
		die "image $image not found in project $VOS_GCP_PROJECT"
	# The image upload-image.sh made from this build: same release ID and UKI
	# (and so the same Secure Boot db), or the VM would not be the build that
	# release.json describes.
	if [[ -n "${release:-}" ]] && ! jq -e --arg r "$(jq -r '.release_id' "$release")" \
		--arg a "$(jq -r '.artifacts["uki-authenticode"]' "$release")" \
		'.schema == "vopenshell.gce_image.v2" and .release_id == $r and .uki_authenticode_sha256 == $a' \
		<<<"$description" >/dev/null 2>&1; then
		die "image $image is not the build in $release (its description: $(printable "${description:-none}"))"
	fi
fi

# Metadata values may contain '+', '/' and '=', never ',' or '^'.
metadata="block-project-ssh-keys=true,enable-oslogin=false,serial-port-enable=false"
metadata+=",enable-guest-attributes=false,vopenshell-owner-key=${owner_key},vopenshell-access=${access}"

# The platform's hardware: gcp-snp names a minimum CPU platform, gcp-tdx
# none.
hw=(--machine-type "$machine_type")
[[ -z "$VOS_MIN_CPU_PLATFORM" ]] || hw+=(--min-cpu-platform "$VOS_MIN_CPU_PLATFORM")
hw+=(--confidential-compute-type "$VOS_CC_TYPE")
labels="${VOS_OWNER_LABEL},access=${access},variant=${variant},purpose=mvp,ttl=${ttl}"
[[ -z "$VOS_PLATFORM_LABEL" ]] || labels+=",${VOS_PLATFORM_LABEL}"

mut "$GCLOUD" compute instances create "$name" \
	--project "$VOS_GCP_PROJECT" \
	--zone "$VOS_ZONE" \
	"${hw[@]}" \
	--maintenance-policy TERMINATE \
	--no-restart-on-failure \
	--shielded-secure-boot \
	--shielded-vtpm \
	--shielded-integrity-monitoring \
	--image "$image" \
	--image-project "$VOS_GCP_PROJECT" \
	--boot-disk-type pd-balanced \
	--boot-disk-auto-delete \
	--network-interface "network=${VOS_NETWORK},subnet=${VOS_SUBNET},nic-type=GVNIC,stack-type=IPV4_ONLY,network-tier=PREMIUM" \
	--tags "$VOS_NET_TAG" \
	--no-service-account \
	--no-scopes \
	--labels "$labels" \
	--metadata "$metadata"

log "instance ${name} (${access} access, ${variant}) in ${VOS_ZONE}"
if [[ "$DRY_RUN" == 0 ]]; then
	ip="$(ro compute instances describe "$name" --project "$VOS_GCP_PROJECT" --zone "$VOS_ZONE" \
		--format='value(networkInterfaces[0].accessConfigs[0].natIP)')"
	log "external IP: ${ip} (endpoint ${ip}:443)"
	# Paste-ready for the tutorials, which name the VM and its address so.
	log "set in your shell: VM=${name} HOST=${ip}"
fi
