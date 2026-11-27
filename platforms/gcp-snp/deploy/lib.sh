# SPDX-License-Identifier: Apache-2.0
#
# Shared settings and helpers for the deploy scripts of both platforms,
# gcp-snp and gcp-tdx (the scripts live here and serve both). Source it.
#
# Platform: upload-image.sh, create-vm.sh and record-golden.sh act for one
# platform, --platform gcp-snp|gcp-tdx, default $VOS_PLATFORM, else gcp-snp;
# each applies it with vos_set_platform after reading its arguments.
# cleanup.sh covers both platforms unless --platform or VOS_PLATFORM narrows
# it; create-network.sh makes the network both share.
#
# Every script is a dry run unless given --yes: mutating gcloud commands are
# printed (shell-quoted), not run. Read-only commands (describe, list) run in
# both modes. Set VOS_GCLOUD to substitute the gcloud binary (tests use a stub).
#
# Project: there is no default. Every gcloud call needs VOS_GCP_PROJECT (or
# a script's --project), so the scripts never act on another project by
# accident; require_gcloud checks it. The staging bucket is VOS_BUCKET, by
# default vos-artifacts-<project>; an existing one must belong to the
# project (vos_bucket_exists).
#
# Naming and safety rules (docs/design.md section 8):
# - everything this project creates is named `vos-*` and, where GCP supports
#   labels, labelled owner=vopenshell;
# - the scripts create, select and delete only `vos-*` names, so other
#   resources in a shared project are never deleted, even if they carry the
#   label (a persistent disk of another name attached to a `vos-*` instance
#   that cleanup.sh deletes is detached and kept);
# - a read that fails for another reason than "not found" (no login, a
#   missing permission, an API that is not enabled) stops a script: it never
#   counts as "the resource does not exist" (vos_read).
#
# Settings (environment, all optional except the project):
#   VOS_GCP_PROJECT   your Google Cloud project (required)
#   VOS_BUCKET        staging bucket for image uploads (default
#                     vos-artifacts-<project>; must start with vos-)
#   VOS_REGION, VOS_ZONE                  us-central1, us-central1-a
#   VOS_NETWORK, VOS_SUBNET, VOS_SUBNET_RANGE
#                                         vos-vpc, vos-us-central1, 10.60.0.0/24
#   VOS_FIREWALL, VOS_NET_TAG             vos-allow-443, vos-gw
#   VOS_MACHINE_TYPE, VOS_IMAGE_FAMILY    the platform's (see vos_set_platform)

# shellcheck shell=bash
# Settings defined here are used by the scripts that source this file.
# shellcheck disable=SC2034

VOS_GCP_PROJECT="${VOS_GCP_PROJECT:-}"
VOS_REGION="${VOS_REGION:-us-central1}"
VOS_ZONE="${VOS_ZONE:-us-central1-a}"
VOS_NETWORK="${VOS_NETWORK:-vos-vpc}"
VOS_SUBNET="${VOS_SUBNET:-vos-us-central1}"
VOS_SUBNET_RANGE="${VOS_SUBNET_RANGE:-10.60.0.0/24}"
VOS_FIREWALL="${VOS_FIREWALL:-vos-allow-443}"
VOS_NET_TAG="${VOS_NET_TAG:-vos-gw}"
VOS_BUCKET="${VOS_BUCKET:-}"
VOS_OWNER_LABEL="owner=vopenshell"
GCLOUD="${VOS_GCLOUD:-gcloud}"

# The environment's platform and overrides, read before vos_set_platform
# sets the variables below: an override wins over the platform's default.
VOS_PLATFORM_ENV="${VOS_PLATFORM:-}"
VOS_IMAGE_FAMILY_ENV="${VOS_IMAGE_FAMILY:-}"
VOS_MACHINE_TYPE_ENV="${VOS_MACHINE_TYPE:-}"

# vos_set_platform PLATFORM: the settings of one platform.
#   VOS_PLATFORM           gcp-snp | gcp-tdx
#   VOS_PLATFORM_SHORT     snp | tdx: images are vos-<short>-<variant>-<12 hex>
#                          (scripts/build-image.sh)
#   VOS_IMAGE_FAMILY       vos-snp | vos-tdx (the VOS_IMAGE_FAMILY override wins)
#   VOS_MACHINE_TYPE       n2d-standard-4 | c3-standard-4, both 4 vCPUs and
#                          16 GB (the VOS_MACHINE_TYPE override wins)
#   VOS_CC_TYPE            SEV_SNP | TDX (--confidential-compute-type)
#   VOS_MIN_CPU_PLATFORM   "AMD Milan" | none (C3 is Sapphire Rapids only)
#   VOS_GUEST_OS_FEATURES  the image's guest OS features: only the platform's
#                          own, so GCE refuses an SNP VM from a TDX image and
#                          the reverse
#   VOS_CPU_QUOTA          N2D_CPUS | C3_CPUS (the region's vCPU quota metric)
#   VOS_VM_INFIX           none | tdx-: default VM names vos-<access>-gw-<time>
#                          (unchanged for gcp-snp) and vos-<access>-tdx-gw-<time>
#   VOS_PLATFORM_LABEL     none | platform=gcp-tdx: an extra label on images and
#                          VMs (gcp-snp's commands are unchanged)
vos_set_platform() {
	case "$1" in
		gcp-snp)
			VOS_PLATFORM_SHORT=snp
			VOS_MACHINE_TYPE="${VOS_MACHINE_TYPE_ENV:-n2d-standard-4}"
			VOS_CC_TYPE=SEV_SNP
			VOS_MIN_CPU_PLATFORM="AMD Milan"
			VOS_GUEST_OS_FEATURES=UEFI_COMPATIBLE,SEV_CAPABLE,SEV_SNP_CAPABLE,GVNIC,VIRTIO_SCSI_MULTIQUEUE
			VOS_CPU_QUOTA=N2D_CPUS
			VOS_VM_INFIX=""
			VOS_PLATFORM_LABEL=""
			;;
		gcp-tdx)
			VOS_PLATFORM_SHORT=tdx
			VOS_MACHINE_TYPE="${VOS_MACHINE_TYPE_ENV:-c3-standard-4}"
			VOS_CC_TYPE=TDX
			VOS_MIN_CPU_PLATFORM=""
			VOS_GUEST_OS_FEATURES=UEFI_COMPATIBLE,TDX_CAPABLE,GVNIC,VIRTIO_SCSI_MULTIQUEUE
			VOS_CPU_QUOTA=C3_CPUS
			VOS_VM_INFIX="tdx-"
			VOS_PLATFORM_LABEL="platform=gcp-tdx"
			;;
		*) die "unknown platform '$1' (--platform or VOS_PLATFORM: gcp-snp or gcp-tdx)" ;;
	esac
	VOS_PLATFORM="$1"
	VOS_IMAGE_FAMILY="${VOS_IMAGE_FAMILY_ENV:-vos-${VOS_PLATFORM_SHORT}}"
}

VOS_DEPLOY_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VOS_REPO_ROOT="$(cd "${VOS_DEPLOY_DIR}/../../.." && pwd)"
VOS_OUT_DIR="${VOS_OUT_DIR:-${VOS_REPO_ROOT}/out}"
VOS_BUILD_DIR="${VOS_BUILD_DIR:-${HOME}/.cache/vos-build}"
VOS_STATE_DIR="${VOS_STATE_DIR:-${HOME}/.local/state/vopenshell}"

DRY_RUN=1

log() { printf '==> %s\n' "$*" >&2; }
warn() { printf 'warning: %s\n' "$*" >&2; }
die() {
	printf 'error: %s\n' "$*" >&2
	exit 1
}

# Prints a command, shell-quoted, on one line.
show_cmd() {
	local out="" a
	for a in "$@"; do out+="$(printf '%q' "$a") "; done
	printf '%s\n' "${out% }"
}

# Mutating command: printed in dry-run mode, executed with --yes.
mut() {
	if [[ "$DRY_RUN" == 1 ]]; then
		printf '[dry-run] ' >&2
		show_cmd "$@" >&2
	else
		show_cmd "$@" >&2
		"$@"
	fi
}

# Read-only gcloud call.
ro() {
	"$GCLOUD" "$@"
}

dry_run_banner() {
	if [[ "$DRY_RUN" == 1 ]]; then
		log "DRY RUN: nothing is created, changed or deleted (pass --yes to execute)"
	fi
}

# Refuses names without the vos- prefix: the scripts create, select and
# delete nothing else.
guard_name() {
	local name="$1"
	case "$name" in
		vos-*) ;;
		*) die "refusing '$name': vopenshell resources must be named vos-*" ;;
	esac
}

# check_gce_name NAME: a Compute Engine resource name (image, instance):
# 1 to 63 lowercase letters, digits and hyphens, starting with a letter and
# not ending with a hyphen. Names from release.json also become local file
# names, so nothing else may pass.
check_gce_name() {
	[[ "$1" =~ ^[a-z]([-a-z0-9]{0,61}[a-z0-9])?$ ]] ||
		die "invalid resource name $(printf '%q' "$1"): 1 to 63 lowercase letters, digits and hyphens, starting with a letter"
}

# printable TEXT: TEXT with every character that is not printable ASCII
# replaced by '?', for messages that show values others can set (an image
# description), so that they cannot send terminal escape sequences.
printable() {
	printf '%s' "$1" | LC_ALL=C tr -c '[:print:]' '?'
}

# vos_read VAR ABSENT ARGS...: runs the read-only `gcloud ARGS` (a describe
# or a listing) and stores its standard output in VAR. Returns 0 if gcloud
# succeeds, and 1 (VAR empty) if it fails with an error that contains one of
# the lines of ABSENT, the texts by which gcloud says that the resource does
# not exist. For Compute Engine pass the resource's own path, such as
# "/global/networks/NAME' was not found" (from "The resource
# 'projects/P/global/networks/NAME' was not found"), so that a missing
# project does not count. Any other failure (no login, a missing
# permission, an API that is not enabled, a server error) returns 2 after
# printing gcloud's error: it does not mean that the resource is absent,
# and the caller stops.
vos_read() {
	local _var="$1" _absent="$2" _errf _out _err _line _rc=0
	shift 2
	printf -v "$_var" '%s' ""
	# Callers test the status, so set -e does not apply in here: every step
	# is checked, and a step that fails gives 2.
	_errf="$(mktemp)" || return 2
	_out="$(ro "$@" 2>"$_errf")" || _rc=$?
	_err="$(cat "$_errf")" || _rc=2
	rm -f "$_errf"
	if ((_rc == 0)); then
		printf -v "$_var" '%s' "$_out"
		return 0
	fi
	while IFS= read -r _line; do
		[[ -n "$_line" && "$_err" == *"$_line"* ]] && return 1
	done <<<"$_absent"
	printf '%s\n' "$_err" >&2
	return 2
}

# vos_bucket_exists: whether gs://$VOS_BUCKET exists in project
# $VOS_GCP_PROJECT, read with vos_read: 0 if it does, 1 if gcloud answers
# 404 ("gs://B not found: 404." from current gcloud, "HTTPError 404: ..."
# from others), 3 if it belongs to another project, and 2 for any other
# failure, also when the project's number cannot be read; 2 and 3 print
# why. Bucket names are global, and `--project` does not narrow which
# bucket a describe reads, so VOS_BUCKET (or the default name) can name
# another project's bucket: the bucket's project number must be the
# project's, so that no script uses or deletes another project's bucket.
vos_bucket_exists() {
	local _bucket_project _project _rc=0
	vos_read _bucket_project "gs://${VOS_BUCKET} not found: 404"$'\n'"HTTPError 404" \
		storage buckets describe "gs://${VOS_BUCKET}" --project "$VOS_GCP_PROJECT" --raw \
		--format='value(projectNumber)' || return $?
	vos_read _project "" projects describe "$VOS_GCP_PROJECT" --format='value(projectNumber)' || _rc=$?
	if ((_rc != 0)) || [[ ! "$_project" =~ ^[0-9]+$ ]]; then
		printf 'error: could not read the number of project %s, to check that gs://%s belongs to it\n' \
			"$VOS_GCP_PROJECT" "$VOS_BUCKET" >&2
		return 2
	fi
	if [[ ! "$_bucket_project" =~ ^[0-9]+$ ]]; then
		printf 'error: gcloud gave no project number for gs://%s\n' "$VOS_BUCKET" >&2
		return 2
	fi
	if [[ "$_bucket_project" != "$_project" ]]; then
		printf 'error: gs://%s belongs to the project numbered %s, not to %s (number %s); set VOS_BUCKET to a bucket of %s, or to an unused vos-* name\n' \
			"$VOS_BUCKET" "$_bucket_project" "$VOS_GCP_PROJECT" "$_project" "$VOS_GCP_PROJECT" >&2
		return 3
	fi
}

# vos_subnet_problems: reads a subnet's JSON (gcloud compute networks
# subnets describe --format=json) on stdin and prints why it is not a
# subnet of $VOS_NETWORK, or nothing. Subnet names are unique per region,
# not per network, so a subnet of that name may be another network's.
vos_subnet_problems() {
	jq -r --arg net "$VOS_NETWORK" '
		(.network // "" | split("/") | last // "") as $n
		| if $n != $net then "it belongs to network \($n), not \($net)" else "" end'
}

# vos_firewall_problems: reads a firewall rule's JSON (gcloud compute
# firewall-rules describe --format=json) on stdin and prints every way in
# which it differs from the rule create-network.sh makes, joined by "; ", or
# nothing: on $VOS_NETWORK, INGRESS, enabled, allowing tcp:443 only, to the
# tag $VOS_NET_TAG only, with no source tags, service accounts or
# destination ranges. The source range is not compared (create-network.sh
# replaces it). Firewall rule names are project-wide, so a rule of that name
# may be on another network.
vos_firewall_problems() {
	jq -r --arg net "$VOS_NETWORK" --arg tag "$VOS_NET_TAG" '
		def rules: [.allowed[]? | .IPProtocol + ((.ports // []) | if . == [] then "" else ":" + join(",") end)];
		(.network // "" | split("/") | last // "") as $n
		| [ if $n != $net then "on network \($n), not \($net)" else empty end,
		    if .direction != "INGRESS" then "direction \(.direction)" else empty end,
		    if (.disabled // false) then "disabled" else empty end,
		    if (.denied // []) != [] then "a DENY rule" else empty end,
		    if rules != ["tcp:443"] then "allows \(rules | join(","))" else empty end,
		    if (.targetTags // []) != [$tag] then "targets tags \((.targetTags // []) | join(",")), not \($tag)" else empty end,
		    if ((.sourceTags // []) + (.sourceServiceAccounts // []) + (.targetServiceAccounts // [])
		        + (.destinationRanges // [])) != []
		    then "has source tags, service accounts or destination ranges" else empty end
		  ] | join("; ")'
}

# vos_require_project: the project must be named (no default), and the
# bucket defaults to vos-artifacts-<project>. Call it after reading the
# arguments (--project); require_gcloud does.
vos_require_project() {
	[[ -n "$VOS_GCP_PROJECT" ]] ||
		die "set VOS_GCP_PROJECT to your Google Cloud project (or pass --project P); there is no default"
	VOS_BUCKET="${VOS_BUCKET:-vos-artifacts-${VOS_GCP_PROJECT}}"
	[[ "$VOS_BUCKET" =~ ^vos-[a-z0-9][a-z0-9._-]*[a-z0-9]$ ]] ||
		die "bucket name '$VOS_BUCKET' is not a valid name starting with vos- (set VOS_BUCKET)"
}

require_gcloud() {
	command -v "$GCLOUD" >/dev/null 2>&1 || die "gcloud not found (VOS_GCLOUD=$GCLOUD)"
	vos_require_project
}

# check_release_platform RELEASE_JSON: the manifest is the selected
# platform's.
check_release_platform() {
	local p
	p="$(jq -r '.platform // empty' "$1")"
	[[ "$p" == "$VOS_PLATFORM" ]] ||
		die "$1 is for platform '${p:-none}', not ${VOS_PLATFORM} (pass --platform ${p:-...} or set VOS_PLATFORM)"
}

# check_image_platform NAME: an image named for a platform (vos-snp-*,
# vos-tdx-*) is the selected platform's.
check_image_platform() {
	case "$1" in
		vos-snp-* | vos-tdx-*)
			[[ "$1" == "vos-${VOS_PLATFORM_SHORT}-"* ]] ||
				die "image $1 is not a ${VOS_PLATFORM} image (vos-${VOS_PLATFORM_SHORT}-*); pass --platform"
			;;
	esac
}

# Historic defaults (gcp-snp) until a script applies its platform.
vos_set_platform gcp-snp
