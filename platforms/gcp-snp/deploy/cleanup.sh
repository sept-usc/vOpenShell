#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Deletes vopenshell resources, and only those: the resources of project
# $VOS_GCP_PROJECT (or --project) that are named vos-* (found by that name
# or by the label owner=vopenshell). A labelled resource with another name
# is skipped with a warning, and every deletion is by exact name. Dry run by
# default. The selection spans every vos-* instance, disk, image (deprecated
# ones too) and address (regional or global) of the project, the Docker
# repositories that tests/gcp/run.sh creates in Artifact Registry (named
# vos-test-*, in any location; other repositories are never selected), but
# only one network: $VOS_NETWORK (default vos-vpc) and the vos-* firewall
# rules and subnets on it. In a project that other people or test runs
# share, set VOS_NETWORK to your network, narrow the selection with
# --name-contains to your own names (a run's stamp, or the prefix you gave
# VOS_NETWORK, VOS_BUCKET and --name), and review the dry run.
#
# Disks: a selected instance's boot disk is deleted with it if it is set to
# auto-delete (create-vm.sh sets it) and is a vos-* disk that the selection
# includes. Every other persistent disk attached to it, of any name, is
# detached and kept (gcloud's --keep-disks), and is deleted afterwards only
# if it is a selected vos-* disk that no other instance uses. The run prints
# what happens to each attached disk. Local SSDs, which vopenshell never
# creates, end with their instance; the run warns about each one, because
# --keep-disks asks GCE to turn its auto-delete off, and if GCE refuses, the
# instance is not deleted and the script stops.
#
# Order: instances, disks (unattached ones, and those detached from the
# instances deleted here), images, Artifact Registry repositories,
# addresses (before the subnets, which an internal address keeps in use),
# firewall rules, subnets, the network, then the staging objects in
# gs://$VOS_BUCKET (default vos-artifacts-<project>). The bucket itself is
# kept unless --bucket is given. A bucket of that name in another project
# (bucket names are global) stops the script before it deletes anything.
# The network is kept, with a warning, while a firewall rule or a subnet
# that this run does not delete is on it.
#
# Every listing and description runs first, in the dry run too, so the dry
# run prints exactly the deletions --yes makes. A read that fails (an
# expired login, a missing permission, an API error, a zone or region that
# does not answer) stops the script with an error before anything is
# deleted; a bucket that does not exist, an empty images/ prefix and a
# project without the Artifact Registry API are not errors. Repositories
# that cannot be listed (a role without artifactregistry.repositories.list)
# stop it too: --keep-repositories leaves them out, so that the VMs of an
# interrupted run can still be deleted. A deletion that fails also stops it (for example a subnet that an instance of another
# name still uses), and it then lists what it deleted before.
#
# Both platforms' resources by default. --platform gcp-snp|gcp-tdx (or
# VOS_PLATFORM) narrows it to that platform's instances (by their
# confidential computing type), the disks made from its images that no
# other instance uses, its images and their staging objects (named
# vos-snp-* or vos-tdx-*) and its runs' repositories (vos-test-tdx-* for
# gcp-tdx, the other vos-test-* for gcp-snp); the firewall rules, subnets,
# networks, addresses and the bucket, which both platforms share, are kept
# then. --platform all overrides VOS_PLATFORM.
#
# Usage: cleanup.sh [--yes] [--bucket] [--keep-images] [--keep-repositories]
#                   [--project P] [--platform gcp-snp|gcp-tdx|all]
#                   [--name-contains TEXT]
#   --keep-repositories  neither list nor delete Artifact Registry
#                    repositories
#   --name-contains  select only resources whose names contain TEXT, for
#                    example 20261009-210947 for the VMs and the repository
#                    of one tests/gcp/run.sh run; staging objects by their
#                    image's name. With --bucket, the bucket's name must
#                    contain TEXT too.

set -euo pipefail
# shellcheck source=platforms/gcp-snp/deploy/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# An aggregated listing (instances, disks, subnets, addresses) that misses a
# zone or region fails, instead of warning and returning what it has.
export CLOUDSDK_COMPUTE_ALLOW_PARTIAL_ERROR=false

delete_bucket=0
keep_images=0
keep_repositories=0
contains=""
platform="${VOS_PLATFORM_ENV:-all}"
while [[ $# -gt 0 ]]; do
	case "$1" in
		--platform) platform="${2:-}"; shift 2 ;;
		--yes) DRY_RUN=0; shift ;;
		--bucket) delete_bucket=1; shift ;;
		--keep-images) keep_images=1; shift ;;
		--keep-repositories) keep_repositories=1; shift ;;
		--name-contains) contains="${2:-}"; shift 2; [[ -n "$contains" ]] || die "--name-contains needs a non-empty TEXT" ;;
		--project) VOS_GCP_PROJECT="${2:-}"; shift 2 ;;
		-h | --help) sed -n '2,/^set -euo/p' "$0" | sed -e '$d' -e 's/^# \{0,1\}//'; exit 0 ;;
		*) die "unknown argument: $1" ;;
	esac
done

# only: empty for both platforms, else the platform's image prefix.
only=""
if [[ "$platform" != all ]]; then
	vos_set_platform "$platform"
	only="vos-${VOS_PLATFORM_SHORT}-"
	[[ "$delete_bucket" == 0 ]] || die "--bucket deletes the bucket both platforms share; not with --platform ${platform} (or VOS_PLATFORM=${platform}); pass --platform all"
fi

require_gcloud
command -v jq >/dev/null 2>&1 || die "jq is required"
# Refused before anything is read or deleted.
if [[ "$delete_bucket" == 1 && -n "$contains" && "$VOS_BUCKET" != *"$contains"* ]]; then
	die "--bucket deletes gs://${VOS_BUCKET}, whose name does not contain '${contains}'"
fi
guard_name "$VOS_BUCKET"
[[ -n "$only" ]] || guard_name "$VOS_NETWORK"
dry_run_banner
if [[ -n "$contains" ]]; then
	log "only names that contain '${contains}'"
fi
if [[ -n "$only" ]]; then
	log "${VOS_PLATFORM} only: its instances, disks made from its images (${only}*), those images and their staging objects; the shared network and bucket are kept (--platform all for everything)"
else
	log "firewall rules and subnets only on network ${VOS_NETWORK}, and no other network (VOS_NETWORK names another)"
fi

owned='labels.owner=vopenshell OR name~^vos-'
p=(--project "$VOS_GCP_PROJECT")

# selected NAME: a vos-* name that contains the --name-contains text.
selected() {
	[[ "$1" == vos-* && (-z "$contains" || "$1" == *"$contains"*) ]]
}

# Second, independent check on every name a filter returned: only vos-*
# names are deleted, even if another resource carries the label; with
# --name-contains, only names that contain its text.
safe() {
	case "$1" in
		vos-*) selected "$1" ;;
		*)
			warn "skipping $1: labelled owner=vopenshell but not named vos-*"
			return 1
			;;
	esac
}

# unread WHAT: a read failed; nothing has been deleted yet.
unread() {
	die "could not read the ${1} of project ${VOS_GCP_PROJECT} (gcloud said why, above); stopped before deleting anything"
}

# ---------------------------------------------------------------------------
# 1. Read everything, in both modes. Every gcloud call inside a loop reads
# /dev/null, never the loop's list.

# Instances (zonal); with --platform only those of its confidential
# computing type. Each selected one is described, to decide and print what
# happens to its disks.
if [[ -z "$only" ]]; then
	instance_format='value(name,zone.basename())'
else
	instance_format='value(name,zone.basename(),confidentialInstanceConfig.confidentialInstanceType)'
fi
rows="$(ro compute instances list "${p[@]}" --filter="$owned" --format="$instance_format" </dev/null)" || unread instances
# vm_*: the instances to delete, and how; vms: their paths (projects/...),
# gone: the paths of the boot disks deleted with them.
vm_names=() vm_zones=() vm_keep=() vms=() gone=() vm_json=""
while read -r name zone cc; do
	if [[ -z "$name" ]] || ! safe "$name"; then continue; fi
	[[ -z "$only" || "$cc" == "$VOS_CC_TYPE" ]] || continue
	rc=0
	vos_read vm_json "/zones/${zone}/instances/${name}' was not found" \
		compute instances describe "$name" --zone "$zone" "${p[@]}" --format=json </dev/null || rc=$?
	if ((rc == 1)); then
		log "instance ${name} is already gone"
		continue
	fi
	((rc == 0)) || unread "instance ${name}"
	# One line per attached disk: boot|data auto|keep TYPE NAME PATH, where
	# PATH is projects/... (resource URLs without their API prefix).
	disks="$(jq -r '
		def rel: sub("^https://[^/]*/compute/[^/]*/"; "");
		.disks[]? | (.source // "") as $src
		| [ (if .boot then "boot" else "data" end), (if .autoDelete then "auto" else "keep" end),
		    (.type // "PERSISTENT"),
		    (if $src == "" then (.deviceName // "unnamed") else ($src | split("/") | last) end),
		    (if $src == "" then "-" else ($src | rel) end) ]
		| join(" ")' <<<"$vm_json")"
	vm_path="$(jq -r '.selfLink | sub("^https://[^/]*/compute/[^/]*/"; "")' <<<"$vm_json")"
	keep=data
	while read -r kind auto type disk path; do
		[[ -n "$kind" ]] || continue
		what="disk ${disk}"
		[[ "$kind" != boot ]] || what="boot disk ${disk}"
		if [[ "$type" == SCRATCH ]]; then
			warn "instance ${name}: local SSD ${disk} ends with it, but vopenshell creates none: --keep-disks asks GCE to turn its auto-delete off, and if GCE refuses, the instance is not deleted and the script stops"
		elif [[ "$kind" == boot && "$auto" == auto ]] && selected "$disk"; then
			log "instance ${name}: ${what} is deleted with it (auto-delete)"
			gone+=("$path")
		elif [[ "$kind" == boot && "$auto" == auto ]]; then
			keep=all
			why="not a vos-* name"
			[[ -z "$contains" ]] || why+=" that contains '${contains}'"
			log "instance ${name}: ${what} is detached and kept (${why})"
		elif ! selected "$disk"; then
			why="not a vos-* name"
			[[ -z "$contains" ]] || why+=" that contains '${contains}'"
			log "instance ${name}: ${what} is detached and kept (${why})"
		else
			why="if no other instance uses it"
			[[ -z "$only" ]] || why+=" and it is made from a ${only}* image"
			log "instance ${name}: ${what} is detached, and deleted below ${why}"
		fi
	done <<<"$disks"
	vm_names+=("$name") vm_zones+=("$zone") vm_keep+=("$keep") vms+=("$vm_path")
done <<<"$rows"

# Disks (zonal): those no instance uses once the selected instances are
# deleted, except the boot disks deleted with them; with --platform only
# those made from its images.
json="$(ro compute disks list "${p[@]}" --filter="$owned" --format=json </dev/null)" || unread disks
disk_rows="$(jq -r --argjson vms "$(jq -n '$ARGS.positional' --args "${vms[@]}")" \
	--argjson gone "$(jq -n '$ARGS.positional' --args "${gone[@]}")" '
	def rel: sub("^https://[^/]*/compute/[^/]*/"; "");
	.[] | select((.selfLink | rel) | IN($gone[]) | not)
	| select(((.users // []) | map(rel)) - $vms == [])
	| [.name, ((.zone // "") | split("/") | last // "-"), ((.sourceImage // "") | split("/") | last // "")]
	| join(" ")' <<<"$json")"

# Images, also deprecated ones, which the listing hides by default.
image_rows=""
if [[ "$keep_images" == 0 ]]; then
	image_rows="$(ro compute images list "${p[@]}" --no-standard-images --show-deprecated --filter="$owned" \
		--format='value(name)' </dev/null)" || unread images
fi

# Artifact Registry repositories, in every location: their paths
# (projects/P/locations/L/repositories/R). A project that has not enabled
# the Artifact Registry API has none; gcloud's answer for it (with the
# reason SERVICE_DISABLED) is not an error.
ar_rows=""
if [[ "$keep_repositories" == 0 ]]; then
	rc=0
	vos_read ar_rows "SERVICE_DISABLED"$'\n'"has not been used in project"$'\n'"artifactregistry.googleapis.com] not enabled" \
		artifacts repositories list "${p[@]}" --location=all --format='value(name)' </dev/null || rc=$?
	case "$rc" in
		0) ;;
		1) log "the Artifact Registry API is not enabled in project ${VOS_GCP_PROJECT}: no repositories" ;;
		*)
			die "could not read the Artifact Registry repositories of project ${VOS_GCP_PROJECT} (gcloud said why, above); stopped before deleting anything (--keep-repositories leaves them out)"
			;;
	esac
fi

# Firewall rules, subnets, the network and addresses serve both platforms:
# only without --platform. Every firewall rule and subnet on $VOS_NETWORK is
# listed, also those of other names, which keep the network.
fw_rows="" subnet_rows="" network_rows="" address_rows=""
if [[ -z "$only" ]]; then
	on_network="network~/global/networks/${VOS_NETWORK}\$"
	fw_rows="$(ro compute firewall-rules list "${p[@]}" --filter="$on_network" \
		--format='value(name,network.basename())' </dev/null)" || unread "firewall rules"
	subnet_rows="$(ro compute networks subnets list "${p[@]}" --filter="$on_network" \
		--format='value(name,region.basename(),network.basename())' </dev/null)" || unread subnets
	network_rows="$(ro compute networks list "${p[@]}" --filter="name~^${VOS_NETWORK}\$" \
		--format='value(name)' </dev/null)" || unread networks
	# Regional and global addresses: a global one has no region.
	address_rows="$(ro compute addresses list "${p[@]}" --filter="$owned" \
		--format='value(name,region.basename())' </dev/null)" || unread addresses
fi

# The bucket, and its staging objects unless --bucket deletes it all.
bucket=1 object_rows=""
rc=0
vos_bucket_exists </dev/null || rc=$?
case "$rc" in
	0) ;;
	1)
		bucket=0
		log "bucket gs://${VOS_BUCKET} does not exist"
		;;
	3) die "refusing gs://${VOS_BUCKET}, a bucket of another project (above); stopped before deleting anything" ;;
	*) unread "bucket gs://${VOS_BUCKET}" ;;
esac
if [[ "$bucket" == 1 && "$delete_bucket" == 0 ]]; then
	rc=0
	vos_read object_rows "One or more URLs matched no objects" \
		storage ls "gs://${VOS_BUCKET}/images/" "${p[@]}" </dev/null || rc=$?
	((rc != 2)) || unread "staging objects in gs://${VOS_BUCKET}/images/"
fi

# ---------------------------------------------------------------------------
# 2. Delete (print, in the dry run) in order. A deletion that fails stops
# the script (set -e); the trap then lists what was deleted before it.
deleted=()
stopped() {
	local rc=$?
	((rc != 0)) && [[ "$DRY_RUN" == 0 ]] || return 0
	if ((${#deleted[@]} > 0)); then
		log "stopped by the error above after deleting ${#deleted[@]} resource(s): $(printf '%s, ' "${deleted[@]}" | sed 's/, $//')"
	else
		log "stopped by the error above before deleting anything"
	fi
}
trap stopped EXIT

# del WHAT COMMAND...: deletes (prints, in the dry run) and records WHAT.
del() {
	local what="$1"
	shift
	mut "$@" </dev/null
	deleted+=("$what")
}

for i in "${!vm_names[@]}"; do
	del "instance ${vm_names[$i]}" "$GCLOUD" compute instances delete "${vm_names[$i]}" --zone "${vm_zones[$i]}" \
		"${p[@]}" --quiet --keep-disks="${vm_keep[$i]}"
done

while read -r name zone image; do
	if [[ -z "$name" ]] || ! safe "$name"; then continue; fi
	[[ -z "$only" || "$image" == "$only"* ]] || continue
	if [[ "$zone" == - ]]; then
		warn "skipping disk ${name}: not a zonal disk"
		continue
	fi
	del "disk ${name}" "$GCLOUD" compute disks delete "$name" --zone "$zone" "${p[@]}" --quiet
done <<<"$disk_rows"

while read -r name; do
	if [[ -z "$name" ]] || ! safe "$name"; then continue; fi
	[[ -z "$only" || "$name" == "$only"* ]] || continue
	del "image ${name}" "$GCLOUD" compute images delete "$name" "${p[@]}" --quiet
done <<<"$image_rows"

# The test runs' repositories, by name and location: vos-test-* only (a
# run's is vos-test-<stamp> or, on gcp-tdx, vos-test-tdx-<stamp>), never
# another repository, even one named vos-*.
while read -r path; do
	[[ "$path" =~ ^projects/[^/]+/locations/([a-z0-9-]+)/repositories/(vos-test-[a-z0-9-]+)$ ]] || continue
	location="${BASH_REMATCH[1]}" name="${BASH_REMATCH[2]}"
	selected "$name" || continue
	case "$only" in
		vos-tdx-) [[ "$name" == vos-test-tdx-* ]] || continue ;;
		vos-snp-) [[ "$name" != vos-test-tdx-* ]] || continue ;;
	esac
	del "Artifact Registry repository ${name} (${location})" "$GCLOUD" artifacts repositories delete "$name" \
		--location "$location" "${p[@]}" --quiet
done <<<"$ar_rows"

if [[ -z "$only" ]]; then
	# Static addresses, if any were reserved: a regional one by its region,
	# a global one (no region) with --global; before the subnets, since an
	# internal address keeps its subnet in use.
	while read -r name region; do
		if [[ -z "$name" ]] || ! safe "$name"; then continue; fi
		if [[ -n "$region" ]]; then
			scope=(--region "$region")
		else
			scope=(--global)
		fi
		del "address ${name}" "$GCLOUD" compute addresses delete "$name" "${scope[@]}" "${p[@]}" --quiet
	done <<<"$address_rows"

	# keeps: what stays on the network, so the network stays too.
	keeps=()
	# Firewall rules carry no labels: by name, and only on our network, both
	# in the filter and again on each returned rule.
	while read -r name network; do
		[[ -n "$name" ]] || continue
		if [[ "$network" != "$VOS_NETWORK" ]]; then
			warn "skipping firewall rule $name: on network '${network}', not ${VOS_NETWORK}"
			continue
		fi
		if selected "$name"; then
			del "firewall rule ${name}" "$GCLOUD" compute firewall-rules delete "$name" "${p[@]}" --quiet
		else
			keeps+=("firewall rule ${name}")
		fi
	done <<<"$fw_rows"

	# Subnets (by name; no labels), the same way.
	while read -r name region network; do
		[[ -n "$name" ]] || continue
		if [[ "$network" != "$VOS_NETWORK" ]]; then
			warn "skipping subnet $name: on network '${network}', not ${VOS_NETWORK}"
			continue
		fi
		if selected "$name"; then
			del "subnet ${name}" "$GCLOUD" compute networks subnets delete "$name" --region "$region" "${p[@]}" --quiet
		else
			keeps+=("subnet ${name} (${region})")
		fi
	done <<<"$subnet_rows"

	while read -r name; do
		if [[ "$name" != "$VOS_NETWORK" ]] || ! selected "$name"; then continue; fi
		if ((${#keeps[@]} > 0)); then
			warn "keeping network ${name}: $(printf '%s, ' "${keeps[@]}" | sed 's/, $//') stay(s) on it"
			continue
		fi
		del "network ${name}" "$GCLOUD" compute networks delete "$name" "${p[@]}" --quiet
	done <<<"$network_rows"
fi

# Staging objects, or the bucket with everything in it.
if [[ "$bucket" == 1 && "$delete_bucket" == 1 ]]; then
	del "bucket gs://${VOS_BUCKET}" "$GCLOUD" storage rm --recursive "gs://${VOS_BUCKET}"
elif [[ "$bucket" == 1 ]]; then
	while read -r obj; do
		[[ -n "$obj" ]] || continue
		[[ "$obj" == "gs://${VOS_BUCKET}/"* ]] || continue
		[[ -z "$only" || "${obj##*/}" == "$only"* ]] || continue
		[[ -z "$contains" || "${obj##*/}" == *"$contains"* ]] || continue
		del "$obj" "$GCLOUD" storage rm "$obj"
	done <<<"$object_rows"
fi

trap - EXIT
summary="${#deleted[@]} resource(s)"
((${#gone[@]} == 0)) || summary+=" and ${#gone[@]} boot disk(s) with their instances"
log "${summary} $([[ "$DRY_RUN" == 1 ]] && echo 'would be' || echo 'were') deleted"
