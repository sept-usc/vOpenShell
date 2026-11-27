#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Checks platforms/gcp-snp/deploy/create-network.sh without a cloud
# project. VOS_GCLOUD is a stateful gcloud stub that keeps networks,
# regional subnets and project-wide firewall rules in a JSON file, answers
# describe as Compute Engine does (resource URLs, "The resource '...' was
# not found") and can fail a describe as gcloud does without a permission,
# with the Compute Engine API disabled, or for a project that does not
# exist. A `gcloud` first in PATH fails if it is ever called,
# CLOUDSDK_CONFIG is an empty directory, and VOS_GCP_PROJECT is vos-test.
#
#   1. An empty project: the dry run creates nothing; --yes creates the
#      network, the subnet and the rule (tcp:443 to the tag, from the CIDR).
#   2. A rerun with the same CIDR changes nothing; with another CIDR it only
#      replaces the rule's source range.
#   3. A rule of our name on another network (ours does not exist yet): the
#      dry run and --yes stop, and nothing is created, not even the network.
#   4. A subnet of our name on another network: refused the same way.
#   5. Our rule on our network, but disabled, allowing another port or more
#      ports, targeting another tag or an extra one, a DENY rule, with
#      source tags, source service accounts or destination ranges, or an
#      egress rule: each refused with its reason, nothing changed.
#   6. A subnet and a rule both on another network: both reported.
#   7. A subnet with another range: a warning, kept.
#   8. A describe that fails for another reason than "not found" (no
#      permission, the API disabled, a project that does not exist): the dry
#      run and --yes stop with gcloud's error, and nothing is created.
#   9. Valid IPv4 source networks, including 0.0.0.0/0, are accepted for
#      TCP 443 only. Invalid IPv4 networks are refused before any gcloud call.
#
# Usage: tests/gcp/test-create-network.sh

# The bash -c scripts and jq programs are single-quoted on purpose: they
# expand in the child shell or in jq.
# shellcheck disable=SC2016
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
case "${1:-}" in
	"") ;;
	-h | --help)
		sed -n '2,/^$/p' "${BASH_SOURCE[0]}" | sed -e '$d' -e 's/^# \{0,1\}//'
		exit 0
		;;
	*)
		echo "unknown argument: $1" >&2
		exit 2
		;;
esac
script="${here}/../../platforms/gcp-snp/deploy/create-network.sh"
command -v jq >/dev/null || { echo "jq is required" >&2; exit 2; }

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/guard" "$tmp/cloudsdk"
cat >"$tmp/guard/gcloud" <<'EOF'
#!/bin/sh
echo "the real gcloud was called: $*" >>"${GUARD_LOG:?}"
exit 97
EOF
chmod 0755 "$tmp/guard/gcloud"

cat >"$tmp/gcloud" <<'EOF'
#!/usr/bin/env python3
# A stateful gcloud for tests/gcp/test-create-network.sh (see its header).
import json, os, sys

a = sys.argv[1:]
with open(os.environ["STUB_LOG"], "a") as f:
    f.write(" ".join(a) + "\n")
path = os.environ["STUB_STATE"]
st = json.load(open(path)) if os.path.exists(path) else {}
for k in ("networks", "subnets", "firewalls"):
    st.setdefault(k, {})


def opt(n):
    for i, x in enumerate(a):
        if x == n:
            return a[i + 1]
        if x.startswith(n + "="):
            return x.split("=", 1)[1]
    return None


project = opt("--project")
api = "https://www.googleapis.com/compute/v1/projects/%s/" % project
if a[:3] == ["compute", "networks", "subnets"]:
    kind, verb, name = "subnets", a[3], a[4]
    key = opt("--region") + "/" + name
    ref = "projects/%s/regions/%s/subnetworks/%s" % (project, opt("--region"), name)
else:
    kind, verb, name = {"networks": "networks", "firewall-rules": "firewalls"}[a[1]], a[2], a[3]
    key = name
    ref = "projects/%s/global/%s/%s" % (project, kind, name)
cmd = "gcloud.compute.%s.%s" % (a[1] if kind != "subnets" else "networks.subnets", verb)


def fail(msg):
    sys.stderr.write("ERROR: (%s) %s\n" % (cmd, msg))
    sys.exit(1)


# STUB_FAIL: command prefixes that fail, one per line, as STUB_FAIL_KIND says.
line = " ".join(a)
for prefix in os.environ.get("STUB_FAIL", "").splitlines():
    if prefix and line.startswith(prefix):
        how = os.environ.get("STUB_FAIL_KIND", "permission")
        if how == "permission":
            fail("Could not fetch resource:\n - Required 'compute.%s.get' permission for '%s'" % (kind, ref))
        if how == "disabled":
            fail("Could not fetch resource:\n - Compute Engine API has not been used in project %s before or it "
                 "is disabled. Enable it by visiting https://console.developers.google.com/apis/api/"
                 "compute.googleapis.com/overview?project=%s then retry." % (project, project))
        fail("Could not fetch resource:\n - The resource 'projects/%s' was not found" % project)

if verb == "describe":
    if key not in st[kind]:
        fail("Could not fetch resource:\n - The resource '%s' was not found" % ref)
    o = st[kind][key]
    fmt = opt("--format")
    if fmt == "json":
        print(json.dumps(o, indent=1))
    elif fmt == "value(name)":
        print(o["name"])
    elif fmt == "value(sourceRanges.list())":
        print(",".join(o.get("sourceRanges", [])))
    else:
        sys.stderr.write("stub: unknown format %r\n" % fmt)
        sys.exit(2)
    sys.exit(0)
if verb == "create":
    if key in st[kind]:
        fail("Could not fetch resource:\n - The resource '%s' already exists" % ref)
    o = {"kind": "compute#" + {"networks": "network", "subnets": "subnetwork", "firewalls": "firewall"}[kind],
         "name": name, "selfLink": "https://www.googleapis.com/compute/v1/" + ref, "id": "1234567890",
         "description": opt("--description")}
    if kind == "subnets":
        o.update(network=api + "global/networks/" + opt("--network"), ipCidrRange=opt("--range"),
                 region=api + "regions/" + opt("--region"), stackType="IPV4_ONLY")
    if kind == "firewalls":
        proto, _, port = opt("--rules").partition(":")
        o.update(network=api + "global/networks/" + opt("--network"), direction=opt("--direction"),
                 disabled=False, priority=int(opt("--priority")), logConfig={"enable": False},
                 allowed=[{"IPProtocol": proto, "ports": [port]}],
                 sourceRanges=[opt("--source-ranges")], targetTags=[opt("--target-tags")])
    st[kind][key] = o
elif verb == "update" and kind == "firewalls" and key in st[kind]:
    st[kind][key]["sourceRanges"] = opt("--source-ranges").split(",")
else:
    sys.stderr.write("stub: unexpected call: %s\n" % line)
    sys.exit(2)
json.dump(st, open(path, "w"))
EOF
chmod 0755 "$tmp/gcloud"

export VOS_GCLOUD="$tmp/gcloud" STUB_STATE="$tmp/state.json" STUB_LOG="$tmp/calls.log" GUARD_LOG="$tmp/guard.log"
export PATH="$tmp/guard:$PATH" CLOUDSDK_CONFIG="$tmp/cloudsdk"
url="https://www.googleapis.com/compute/v1/projects/vos-test/global/networks"

fails=0
# report <ok|FAIL> <description>
report() {
	echo "$1   $2"
	[[ "$1" == ok ]] || fails=$((fails + 1))
}

# run [VAR=VALUE...] CIDR [ARGS...]: runs the script with only those
# settings; sets rc and out (its output) and clears the call log first.
run() {
	local envs=()
	while [[ $# -gt 0 && "$1" == [A-Z_]*=* ]]; do
		envs+=("$1")
		shift
	done
	: >"$STUB_LOG"
	rc=0
	out="$(env -u VOS_NETWORK -u VOS_SUBNET -u VOS_SUBNET_RANGE -u VOS_FIREWALL -u VOS_NET_TAG -u VOS_REGION \
		-u STUB_FAIL -u STUB_FAIL_KIND VOS_GCP_PROJECT=vos-test "${envs[@]}" \
		timeout 60 bash "$script" "${NETWORK_CIDR_FLAG:---allowed-source-cidr}" "$@" </dev/null 2>&1)" || rc=$?
}
mutations() { grep -cE '^compute (networks |networks subnets |firewall-rules )?(create|update) ' "$STUB_LOG" || true; }
# refused LABEL TEXT: the last run stopped with TEXT and changed nothing.
refused() {
	if [[ "$rc" == 1 && "$out" == *"$2"* && "$(mutations)" == 0 ]]; then
		report ok "$1: refused ('$2'), nothing created or changed"
	else
		report FAIL "$1: refused with '$2', nothing created or changed (exit ${rc}, $(mutations) change(s))"
		printf '%s\n' "$out" | sed -e 's/^/    /'
	fi
}
# seed JQ: the state after the script ran once with 198.51.100.10/32 (as the
# stub records it), changed by JQ.
seed() {
	rm -f "$STUB_STATE"
	run 198.51.100.10/32 --yes
	[[ "$rc" == 0 ]] || { echo "seeding failed: $out" >&2; exit 1; }
	jq --arg u "$url" "$1" "$STUB_STATE" >"$STUB_STATE.new"
	mv "$STUB_STATE.new" "$STUB_STATE"
}

echo "==> 1. an empty project"
rm -f "$STUB_STATE"
run 198.51.100.10/32
if [[ "$rc" == 0 && "$(mutations)" == 0 && "$(grep -c '^\[dry-run\]' <<<"$out")" == 3 ]]; then
	report ok "the dry run plans the network, the subnet and the rule, and creates nothing"
else
	report FAIL "the dry run plans 3 creations and creates nothing (exit ${rc}, $(mutations) change(s))"
fi
run 198.51.100.10/32 --yes
if [[ "$rc" == 0 && "$(mutations)" == 3 ]] && jq -e --arg u "$url" '.firewalls["vos-allow-443"]
	| .network == ($u + "/vos-vpc") and .allowed == [{IPProtocol: "tcp", ports: ["443"]}] and .direction == "INGRESS"
	  and .targetTags == ["vos-gw"] and .sourceRanges == ["198.51.100.10/32"]' "$STUB_STATE" >/dev/null &&
	jq -e --arg u "$url" '.subnets["us-central1/vos-us-central1"].network == ($u + "/vos-vpc")' "$STUB_STATE" >/dev/null; then
	report ok "--yes creates vos-vpc, vos-us-central1 on it, and vos-allow-443: tcp:443 from the CIDR to the tag vos-gw"
else
	report FAIL "--yes creates the network, subnet and rule (exit ${rc}, $(mutations) change(s)): $out"
fi

echo "==> 2. reruns"
run 198.51.100.10/32 --yes
if [[ "$rc" == 0 && "$(mutations)" == 0 ]]; then
	report ok "the same CIDR: nothing changed (the rule the script made passes its own check)"
else
	report FAIL "the same CIDR: nothing changed (exit ${rc}, $(mutations) change(s)): $out"
fi
run 198.51.100.11/32 --yes
if [[ "$rc" == 0 && "$(mutations)" == 1 ]] &&
	grep -qx 'compute firewall-rules update vos-allow-443 --project vos-test --source-ranges 198.51.100.11/32' "$STUB_LOG"; then
	report ok "another CIDR: only the rule's source range is replaced"
else
	report FAIL "another CIDR: only the rule's source range is replaced (exit ${rc}): $(cat "$STUB_LOG")"
fi

echo "==> 3. a rule of our name on another network"
seed '.firewalls["vos-allow-443"].network = ($u + "/vos-other") | del(.networks["vos-vpc"]) | .subnets = {}'
for mode in "" --yes; do
	run 203.0.113.7/32 $mode
	refused "${mode:-dry run}" "firewall rule vos-allow-443: on network vos-other, not vos-vpc"
done

echo "==> 4. a subnet of our name on another network"
seed '.subnets["us-central1/vos-us-central1"].network = ($u + "/vos-other")'
for mode in "" --yes; do
	run 198.51.100.10/32 $mode
	refused "${mode:-dry run}" "subnet vos-us-central1 in us-central1: it belongs to network vos-other, not vos-vpc"
done

echo "==> 5. our rule, changed"
for c in '.disabled = true|disabled' \
	'.allowed = [{IPProtocol: "tcp", ports: ["22"]}]|allows tcp:22' \
	'.allowed = [{IPProtocol: "tcp", ports: ["443", "22"]}]|allows tcp:443,22' \
	'.allowed += [{IPProtocol: "udp"}]|allows tcp:443,udp' \
	'.targetTags = ["vos-other-gw"]|targets tags vos-other-gw, not vos-gw' \
	'.targetTags += ["web"]|targets tags vos-gw,web, not vos-gw' \
	'del(.targetTags)|targets tags , not vos-gw' \
	'del(.allowed) + {denied: [{IPProtocol: "tcp", ports: ["443"]}]}|a DENY rule' \
	'.sourceTags = ["vos-gw"]|has source tags, service accounts or destination ranges' \
	'.sourceServiceAccounts = ["sa@vos-test.iam.gserviceaccount.com"]|has source tags, service accounts or destination ranges' \
	'.destinationRanges = ["10.0.0.0/8"]|has source tags, service accounts or destination ranges' \
	'.direction = "EGRESS"|direction EGRESS'; do
	seed ".firewalls[\"vos-allow-443\"] |= (${c%%|*})"
	run 198.51.100.10/32 --yes
	refused "${c%%|*}" "firewall rule vos-allow-443: ${c#*|}"
done
seed '.firewalls["vos-allow-443"].disabled = true'
run 198.51.100.99/32 --yes
refused "a disabled rule and a new CIDR (not re-enabled, not updated; the hint names the project)" \
	"gcloud compute firewall-rules update vos-allow-443 --project vos-test --no-disabled"

echo "==> 6. a subnet and a rule both on another network"
seed '.subnets["us-central1/vos-us-central1"].network = ($u + "/vos-other") | .firewalls["vos-allow-443"].network = ($u + "/vos-other")'
run 198.51.100.10/32 --yes
refused "both" "subnet vos-us-central1 in us-central1: it belongs to network vos-other"
if [[ "$out" == *"firewall rule vos-allow-443: on network vos-other, not vos-vpc"* ]]; then
	report ok "both: the rule is reported in the same run"
else
	report FAIL "both: the rule is reported in the same run"
fi

echo "==> 7. a subnet with another range"
seed '.subnets["us-central1/vos-us-central1"].ipCidrRange = "10.70.0.0/24"'
run 198.51.100.10/32 --yes
if [[ "$rc" == 0 && "$(mutations)" == 0 && "$out" == *"warning: subnet vos-us-central1 has the range 10.70.0.0/24, not 10.60.0.0/24; keeping it"* ]]; then
	report ok "a warning, the subnet kept, nothing changed"
else
	report FAIL "a warning, the subnet kept, nothing changed (exit ${rc}): $out"
fi

echo "==> 8. a describe that fails for another reason than 'not found'"
rm -f "$STUB_STATE"
for target in "compute networks describe|network vos-vpc" \
	"compute networks subnets describe|subnet vos-us-central1 in us-central1" \
	"compute firewall-rules describe|firewall rule vos-allow-443"; do
	for kind in permission disabled project; do
		for mode in "" --yes; do
			run STUB_FAIL="${target%%|*}" STUB_FAIL_KIND="$kind" 198.51.100.10/32 $mode
			refused "${target%%|*} (${kind}), ${mode:-dry run}" "could not read the ${target#*|} (gcloud said why, above)"
			if [[ "$out" != *"ERROR: (gcloud.compute."* ]]; then
				report FAIL "${target%%|*} (${kind}), ${mode:-dry run}: gcloud's error is shown"
			fi
		done
	done
done

echo "==> 9. the allowed source range"
rm -f "$STUB_STATE"
for cidr in 999.0.0.1/32 198.51.100.7/24 198.51.100.10 198.51.100.0/33 ::1/128 0.0.0.1/0; do
	run "$cidr" --yes
	refused "$cidr" "--allowed-source-cidr must be a valid IPv4 network CIDR"
	if [[ -s "$STUB_LOG" ]]; then
		report FAIL "${cidr}: refused before any gcloud call: $(cat "$STUB_LOG")"
	fi
done
for cidr in 198.51.100.0/24 198.51.100.0/23 10.0.0.0/8 0.0.0.0/0; do
	rm -f "$STUB_STATE"
	run "$cidr"
	if [[ "$rc" == 0 && "$(mutations)" == 0 && "$(grep -c '^\[dry-run\]' <<<"$out")" == 3 ]]; then
		report ok "$cidr: accepted, the dry run plans the network, the subnet and the rule"
	else
		report FAIL "$cidr: accepted, the dry run plans 3 creations (exit ${rc}): $out"
	fi
done
rm -f "$STUB_STATE"
run 0.0.0.0/0 --yes
if [[ "$rc" == 0 ]] && jq -e '.firewalls["vos-allow-443"]
	| .sourceRanges == ["0.0.0.0/0"] and .allowed == [{IPProtocol: "tcp", ports: ["443"]}]
	  and .targetTags == ["vos-gw"]' "$STUB_STATE" >/dev/null; then
	report ok "0.0.0.0/0 allows any IPv4 source on TCP 443 only, to the expected tag"
else
	report FAIL "0.0.0.0/0 creates the expected HTTPS-only rule (exit ${rc}): $out"
fi
NETWORK_CIDR_FLAG=--operator-cidr run 198.51.100.10/32 --yes
if [[ "$rc" == 0 ]] && jq -e '.firewalls["vos-allow-443"].sourceRanges == ["198.51.100.10/32"]' "$STUB_STATE" >/dev/null; then
	report ok "the legacy --operator-cidr alias can restrict a public rule back to one address"
else
	report FAIL "the legacy flag updates the source range (exit ${rc}): $out"
fi

if [[ -e "$GUARD_LOG" ]]; then
	report FAIL "the real gcloud (first in PATH) was never called: $(cat "$GUARD_LOG")"
else
	report ok "the real gcloud (first in PATH) was never called"
fi

if ((fails)); then
	echo "error: ${fails} check(s) failed" >&2
	exit 1
fi
echo "==> create-network.sh checks passed"
