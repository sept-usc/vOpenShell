#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Creates the vopenshell network in its own VPC in project $VOS_GCP_PROJECT
# (or --project; required): VPC $VOS_NETWORK (default vos-vpc), subnet
# $VOS_SUBNET (vos-us-central1, $VOS_SUBNET_RANGE 10.60.0.0/24) in
# $VOS_REGION, and the firewall rule $VOS_FIREWALL (vos-allow-443), which
# admits TCP 443 from the allowed source CIDR, to instances tagged
# $VOS_NET_TAG (vos-gw). Existing resources are kept (idempotent), except
# that an existing firewall rule's source range is replaced by
# --allowed-source-cidr: rerun it when your address changes. GCP allows egress by
# default (the agent's egress uses it); the
# appliance's own nftables admits only 443 inbound.
#
# Subnet names are unique per region and firewall rule names per project,
# so in a shared project a subnet or rule of these names may be someone
# else's. An existing subnet must be on $VOS_NETWORK (one with another range
# is kept, with a warning), and an existing rule must be the rule above
# except for its source range: on $VOS_NETWORK, ingress, enabled, allowing
# tcp:443 only, to the tag $VOS_NET_TAG only, with no source tags, service
# accounts or destination ranges. Otherwise the script stops before it
# creates or changes anything, in the dry run too, and names each
# difference; it never repairs a rule (one may have been disabled on
# purpose). Every check runs first, read-only; a read that fails for
# another reason than "not found" (no login, a missing permission, the
# Compute Engine API not enabled) stops it too.
#
# Usage: create-network.sh --allowed-source-cidr A.B.C.D/NN [--yes] [--project P]
#   --allowed-source-cidr  IPv4 network allowlist for TCP 443 (required).
#                          /32 allows one address; 0.0.0.0/0 allows any IPv4 source.
#                          --operator-cidr is retained as a legacy alias.
#                          Requires Python 3 to validate the IPv4 network.
#   --yes            execute (default: dry run)

set -euo pipefail
# shellcheck source=platforms/gcp-snp/deploy/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

cidr=""
while [[ $# -gt 0 ]]; do
	case "$1" in
		--allowed-source-cidr | --operator-cidr) cidr="${2:-}"; shift 2 ;;
		--project) VOS_GCP_PROJECT="${2:-}"; shift 2 ;;
		--yes) DRY_RUN=0; shift ;;
		-h | --help) sed -n '2,/^set -euo/p' "$0" | sed -e '$d' -e 's/^# \{0,1\}//'; exit 0 ;;
		*) die "unknown argument: $1" ;;
	esac
done

[[ -n "$cidr" ]] || die "--allowed-source-cidr is required"
command -v python3 >/dev/null 2>&1 || die "python3 is required"
if ! python3 - "$cidr" <<'PY'
import ipaddress
import sys

try:
    if "/" not in sys.argv[1]:
        raise ValueError()
    ipaddress.IPv4Network(sys.argv[1], strict=True)
except ValueError:
    sys.exit(1)
PY
then
	die "--allowed-source-cidr must be a valid IPv4 network CIDR such as 203.0.113.7/32 or 0.0.0.0/0"
fi

require_gcloud
command -v jq >/dev/null 2>&1 || die "jq is required"
dry_run_banner
for n in "$VOS_NETWORK" "$VOS_SUBNET" "$VOS_FIREWALL"; do guard_name "$n"; done

# exists VAR WHAT ABSENT ARGS...: vos_read: true if the resource exists (its
# JSON in VAR), false if gcloud says it does not; a failed read stops here.
exists() {
	local var="$1" what="$2" rc=0
	shift 2
	vos_read "$var" "$@" || rc=$?
	((rc != 2)) || die "could not read the ${what} (gcloud said why, above); nothing was created or changed"
	return "$rc"
}

# Read-only checks first, so that a conflict stops the run before anything
# is created or changed.
have_network=0 subnet_json="" fw_json="" conflicts=()
if exists network_json "network ${VOS_NETWORK}" "/global/networks/${VOS_NETWORK}' was not found" \
	compute networks describe "$VOS_NETWORK" --project "$VOS_GCP_PROJECT" --format=json; then
	have_network=1
fi
if exists subnet_json "subnet ${VOS_SUBNET} in ${VOS_REGION}" "/regions/${VOS_REGION}/subnetworks/${VOS_SUBNET}' was not found" \
	compute networks subnets describe "$VOS_SUBNET" --project "$VOS_GCP_PROJECT" --region "$VOS_REGION" --format=json; then
	problems="$(vos_subnet_problems <<<"$subnet_json")"
	if [[ -n "$problems" ]]; then
		conflicts+=("subnet ${VOS_SUBNET} in ${VOS_REGION}: ${problems}; set VOS_SUBNET (and VOS_SUBNET_RANGE) to your own")
	fi
	range="$(jq -r '.ipCidrRange // ""' <<<"$subnet_json")"
	if [[ -z "$problems" && "$range" != "$VOS_SUBNET_RANGE" ]]; then
		warn "subnet ${VOS_SUBNET} has the range $(printable "$range"), not ${VOS_SUBNET_RANGE}; keeping it"
	fi
fi
if exists fw_json "firewall rule ${VOS_FIREWALL}" "/global/firewalls/${VOS_FIREWALL}' was not found" \
	compute firewall-rules describe "$VOS_FIREWALL" --project "$VOS_GCP_PROJECT" --format=json; then
	problems="$(vos_firewall_problems <<<"$fw_json")"
	if [[ -n "$problems" ]]; then
		conflicts+=("firewall rule ${VOS_FIREWALL}: ${problems}; set VOS_FIREWALL to your own name, or fix or delete the rule if it is yours (a disabled one: gcloud compute firewall-rules update ${VOS_FIREWALL} --project ${VOS_GCP_PROJECT} --no-disabled)")
	fi
fi
if ((${#conflicts[@]} > 0)); then
	for c in "${conflicts[@]}"; do printf 'error: %s\n' "$(printable "$c")" >&2; done
	die "existing resources of these names do not match; nothing was created or changed"
fi

if [[ "$have_network" == 1 ]]; then
	log "network $VOS_NETWORK exists"
else
	mut "$GCLOUD" compute networks create "$VOS_NETWORK" \
		--project "$VOS_GCP_PROJECT" \
		--subnet-mode custom \
		--description "vopenshell MVP (owner=vopenshell)"
fi

if [[ -n "$subnet_json" ]]; then
	log "subnet $VOS_SUBNET exists on $VOS_NETWORK"
else
	mut "$GCLOUD" compute networks subnets create "$VOS_SUBNET" \
		--project "$VOS_GCP_PROJECT" \
		--network "$VOS_NETWORK" \
		--region "$VOS_REGION" \
		--range "$VOS_SUBNET_RANGE" \
		--stack-type IPV4_ONLY \
		--description "vopenshell MVP (owner=vopenshell)"
fi

if [[ -n "$fw_json" ]]; then
	existing="$(jq -r '(.sourceRanges // []) | join(",")' <<<"$fw_json")"
	if [[ "$existing" == "$cidr" ]]; then
		log "firewall rule $VOS_FIREWALL exists (source $existing)"
	else
		log "firewall rule $VOS_FIREWALL exists with source '$(printable "$existing")'; updating to $cidr"
		mut "$GCLOUD" compute firewall-rules update "$VOS_FIREWALL" \
			--project "$VOS_GCP_PROJECT" --source-ranges "$cidr"
	fi
else
	mut "$GCLOUD" compute firewall-rules create "$VOS_FIREWALL" \
		--project "$VOS_GCP_PROJECT" \
		--network "$VOS_NETWORK" \
		--direction INGRESS \
		--action ALLOW \
		--rules tcp:443 \
		--source-ranges "$cidr" \
		--target-tags "$VOS_NET_TAG" \
		--priority 1000 \
		--description "vopenshell MVP: attested endpoint from the operator only (owner=vopenshell)"
fi
