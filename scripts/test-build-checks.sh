#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Checks the input checks of scripts/lib/build-checks.sh, which
# scripts/build-openshell.sh and scripts/build-image.sh run, on made-up
# inputs: no Docker, no build. Every check is shown to accept a good input
# and to refuse each bad one, with its reason.
#
#   1. Upstream's Dockerfiles must start with `# syntax=` and the frontend
#      tag that OPENSHELL_DOCKERFILE_FRONTEND pins.
#   2. out/openshell-artifacts.json must be for the pinned commit, record
#      the pinned frontend, and record exactly the patches of a patch
#      directory (names and SHA-256, in name order); the committed
#      third_party/openshell-patches is used for the good case.
#   3. out/vopenshell-artifacts.json must record a release build, and attestd
#      with the features tpm and the platform's TEE.
#   4. A staged file must have the SHA-256 its artifacts file records.
#   5. A staged image tar must name exactly the recorded image, by the
#      recorded image ID, and hold that manifest.
#   6. platforms/gcp-tdx/firmware.json must hold exactly one well-formed
#      firmware entry, for the firmware platforms/gcp-tdx/pins.env pins; the
#      committed file and pin must pass.
#   7. platforms/gcp-tdx/rtmr0-hosts.json must hold host entries that
#      release.json can carry (the manifest's rules), no ACPI triple twice
#      in a host, and their review notes; the committed file must pass.
#   8. One rule for the labels of host entries: the labels of
#      scripts/lib/test_secureboot.py HOST_LABEL_VECTORS (the manifest
#      test's and two more) are accepted or refused alike by
#      tdx_hosts_problem and by scripts/lib/secureboot.py's HOST_LABEL
#      (`ccel --host-entry`).
#
# Usage: scripts/test-build-checks.sh

# The jq programs are single-quoted on purpose: they expand in jq.
# shellcheck disable=SC2016
set -euo pipefail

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
for c in jq tar sha256sum python3; do
	command -v "$c" >/dev/null || { echo "$c is required" >&2; exit 2; }
done

# shellcheck source=scripts/lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"
# shellcheck source=scripts/lib/build-checks.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/build-checks.sh"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

fails=0
# report <ok|FAIL> <description>
report() {
	echo "$1   $2"
	[[ "$1" == ok ]] || fails=$((fails + 1))
}
# accepts <description> <function> <args...>: the check prints nothing and
# returns 0.
accepts() {
	local what="$1" out rc=0
	shift
	out="$("$@")" || rc=$?
	out="${out//"$tmp"/TMP}"
	if [[ "$rc" == 0 && -z "$out" ]]; then
		report ok "accepts ${what}"
	else
		report FAIL "accepts ${what} (exit ${rc}: ${out})"
	fi
}
# refuses <description> <reason> <function> <args...>: the check returns 1
# and prints one line that contains <reason>.
refuses() {
	local what="$1" reason="$2" out rc=0
	shift 2
	out="$("$@")" || rc=$?
	out="${out//"$tmp"/TMP}"
	reason="${reason//"$tmp"/TMP}"
	if [[ "$rc" == 1 && "$out" == *"$reason"* && "$(wc -l <<<"$out")" == 1 ]]; then
		report ok "refuses ${what}: ${out}"
	else
		report FAIL "refuses ${what} with '${reason}' (exit ${rc}: ${out})"
	fi
}
# json FILE JQ: writes the result of the jq program JQ (no input) to FILE.
json() {
	jq -n "$2" >"$1"
}

echo "==> 1. the Dockerfile frontend"
printf '# syntax=%s\n\n# SPDX-License-Identifier: Apache-2.0\nFROM scratch\n' "$OPENSHELL_DOCKERFILE_SYNTAX" >"$tmp/Dockerfile.good"
accepts "a Dockerfile whose first line is '# syntax=${OPENSHELL_DOCKERFILE_SYNTAX}'" \
	dockerfile_syntax_problem "$tmp/Dockerfile.good"
printf '# syntax=docker/dockerfile:1.7\nFROM scratch\n' >"$tmp/Dockerfile.other"
refuses "another frontend tag" "is '# syntax=docker/dockerfile:1.7', not '# syntax=${OPENSHELL_DOCKERFILE_SYNTAX}'" \
	dockerfile_syntax_problem "$tmp/Dockerfile.other"
printf '# syntax=%s\nFROM scratch\n' "$OPENSHELL_DOCKERFILE_FRONTEND" >"$tmp/Dockerfile.digest"
refuses "a frontend named with a digest of its own" "not '# syntax=${OPENSHELL_DOCKERFILE_SYNTAX}'" \
	dockerfile_syntax_problem "$tmp/Dockerfile.digest"
printf 'FROM scratch\n# syntax=%s\n' "$OPENSHELL_DOCKERFILE_SYNTAX" >"$tmp/Dockerfile.none"
refuses "no syntax line first" "is 'FROM scratch'" dockerfile_syntax_problem "$tmp/Dockerfile.none"
refuses "a missing Dockerfile" "cannot read" dockerfile_syntax_problem "$tmp/Dockerfile.missing"

echo "==> 2. out/openshell-artifacts.json"
os_good="{openshell_commit: \"${OPENSHELL_COMMIT}\", dockerfile_frontend: \"${OPENSHELL_DOCKERFILE_FRONTEND}\"}"
json "$tmp/os.json" "$os_good"
accepts "the pinned commit and frontend" openshell_artifacts_problem "$tmp/os.json"
json "$tmp/os-commit.json" "${os_good} | .openshell_commit = \"$(printf '0%.0s' {1..40})\""
refuses "another OpenShell commit" "is not for OpenShell ${OPENSHELL_COMMIT}" openshell_artifacts_problem "$tmp/os-commit.json"
json "$tmp/os-nofrontend.json" "${os_good} | del(.dockerfile_frontend)"
refuses "no recorded frontend (an older build-openshell.sh)" "does not record the pinned Dockerfile frontend" \
	openshell_artifacts_problem "$tmp/os-nofrontend.json"
json "$tmp/os-tag.json" "${os_good} | .dockerfile_frontend = \"${OPENSHELL_DOCKERFILE_SYNTAX}\""
refuses "the frontend by its tag only" "does not record the pinned Dockerfile frontend" \
	openshell_artifacts_problem "$tmp/os-tag.json"
printf 'not json' >"$tmp/os-bad.json"
refuses "a file that is not JSON" "is not for OpenShell" openshell_artifacts_problem "$tmp/os-bad.json"
pdir="${VOS_REPO_ROOT}/third_party/openshell-patches"
patches_good="$(for f in "$pdir"/*.patch; do [[ -e "$f" ]] || continue; jq -n --arg n "${f##*/}" --arg h "$(sha256_of "$f")" '{name: $n, sha256: $h}'; done | jq -cs .)"
json "$tmp/os-patches.json" "${os_good} | .openshell_patches = ${patches_good}"
accepts "the patches of third_party/openshell-patches" openshell_patches_problem "$tmp/os-patches.json" "$pdir"
refuses "no recorded patch list (a build without the patches)" "records no OpenShell patch list" \
	openshell_patches_problem "$tmp/os.json" "$pdir"
json "$tmp/os-nopatch.json" "${os_good} | .openshell_patches = []"
refuses "an empty patch list" "not the ones" openshell_patches_problem "$tmp/os-nopatch.json" "$pdir"
mkdir -p "$tmp/patches"
printf 'patch one\n' >"$tmp/patches/0001-a.patch"
printf 'patch two\n' >"$tmp/patches/0002-b.patch"
json "$tmp/os-two.json" "${os_good} | .openshell_patches = [
	{name: \"0001-a.patch\", sha256: \"$(sha256_of "$tmp/patches/0001-a.patch")\"},
	{name: \"0002-b.patch\", sha256: \"$(sha256_of "$tmp/patches/0002-b.patch")\"}]"
accepts "two patches in name order" openshell_patches_problem "$tmp/os-two.json" "$tmp/patches"
jq '.openshell_patches |= reverse' "$tmp/os-two.json" >"$tmp/os-order.json"
refuses "the patches in another order" "not the ones" openshell_patches_problem "$tmp/os-order.json" "$tmp/patches"
jq '.openshell_patches |= .[:1]' "$tmp/os-two.json" >"$tmp/os-one.json"
refuses "a patch added since the build" "not the ones" openshell_patches_problem "$tmp/os-one.json" "$tmp/patches"
jq '.openshell_patches[1].sha256 = "'"$(printf '0%.0s' {1..64})"'"' "$tmp/os-two.json" >"$tmp/os-changed.json"
refuses "a patch changed since the build" "not the ones" openshell_patches_problem "$tmp/os-changed.json" "$tmp/patches"
mkdir -p "$tmp/nopatches"
refuses "a patch removed since the build" "not the ones" openshell_patches_problem "$tmp/os-two.json" "$tmp/nopatches"
json "$tmp/os-nonepatches.json" "${os_good} | .openshell_patches = []"
accepts "no patches recorded for a directory without patches" openshell_patches_problem "$tmp/os-nonepatches.json" "$tmp/nopatches"

echo "==> 3. out/vopenshell-artifacts.json"
vos_good='{profile: "release", attestd_features: ["tpm", "snp", "tdx"]}'
json "$tmp/vos.json" "$vos_good"
accepts "a release build with tpm,snp,tdx, for snp" vopenshell_artifacts_problem "$tmp/vos.json" snp
accepts "a release build with tpm,snp,tdx, for tdx" vopenshell_artifacts_problem "$tmp/vos.json" tdx
json "$tmp/vos-debug.json" "${vos_good} | .profile = \"debug\""
refuses "a debug build" "the cargo profile 'debug'" vopenshell_artifacts_problem "$tmp/vos-debug.json" snp
json "$tmp/vos-noprofile.json" "${vos_good} | del(.profile)"
refuses "no recorded profile" "the cargo profile 'none'" vopenshell_artifacts_problem "$tmp/vos-noprofile.json" snp
json "$tmp/vos-snp.json" "${vos_good} | .attestd_features = [\"tpm\", \"snp\"]"
refuses "attestd without tdx, for tdx" 'built with the features ["tpm","snp"]' \
	vopenshell_artifacts_problem "$tmp/vos-snp.json" tdx
json "$tmp/vos-notpm.json" "${vos_good} | .attestd_features = [\"snp\", \"tdx\"]"
refuses "attestd without tpm" "the platform needs tpm and snp" vopenshell_artifacts_problem "$tmp/vos-notpm.json" snp
json "$tmp/vos-string.json" "${vos_good} | .attestd_features = \"tpm,snp,tdx\""
refuses "features that are not a list" "the platform needs tpm and snp" \
	vopenshell_artifacts_problem "$tmp/vos-string.json" snp

echo "==> 4. a staged file and its recorded SHA-256"
printf 'gateway binary' >"$tmp/openshell-gateway"
sha="$(sha256_of "$tmp/openshell-gateway")"
json "$tmp/files.json" "{files: {\"openshell-gateway\": {sha256: \"${sha}\"}}}"
accepts "the recorded file" artifact_file_problem "$tmp/files.json" openshell-gateway "$tmp/openshell-gateway"
printf 'a newer gateway binary' >"$tmp/openshell-gateway.new"
refuses "another file (new binaries next to an old record)" "is not the openshell-gateway that ${tmp}/files.json records" \
	artifact_file_problem "$tmp/files.json" openshell-gateway "$tmp/openshell-gateway.new"
refuses "a key the file does not record" "records no SHA-256 for openshell" \
	artifact_file_problem "$tmp/files.json" openshell "$tmp/openshell-gateway"
json "$tmp/files-upper.json" "{files: {\"openshell-gateway\": {sha256: \"${sha^^}\"}}}"
refuses "a recorded SHA-256 that is not lowercase hex" "records no SHA-256 for openshell-gateway" \
	artifact_file_problem "$tmp/files-upper.json" openshell-gateway "$tmp/openshell-gateway"
refuses "a missing file" "SHA-256 unreadable" \
	artifact_file_problem "$tmp/files.json" openshell-gateway "$tmp/missing"

echo "==> 5. an image tar and its recorded image ID"
ref="openshell/supervisor:vos1"
# oci DIR MANIFEST INDEX: an OCI layout in DIR with the manifest blob
# MANIFEST and index.json INDEX (a jq program with $id, the manifest's
# digest); prints the digest.
oci() {
	local dir="$1" d
	mkdir -p "$dir/blobs/sha256"
	printf '%s' "$2" >"$dir/manifest"
	d="$(sha256_of "$dir/manifest")"
	mv "$dir/manifest" "$dir/blobs/sha256/$d"
	jq -cn --arg id "sha256:$d" --arg name "docker.io/${ref}" "$3" >"$dir/index.json"
	echo "sha256:$d"
}
index='{schemaVersion: 2, manifests: [{mediaType: "application/vnd.oci.image.manifest.v1+json", digest: $id,
	annotations: {"io.containerd.image.name": $name, "org.opencontainers.image.ref.name": "vos1"}}]}'
id="$(oci "$tmp/img" '{"schemaVersion":2,"config":{}}' "$index")"
tar -C "$tmp/img" -cf "$tmp/good.tar" index.json blobs
accepts "a tar that names ${ref} by the recorded ID and holds its manifest" image_tar_problem "$tmp/good.tar" "$ref" "$id"
other="sha256:$(printf 'f%.0s' {1..64})"
refuses "another recorded ID (a stale record)" "does not name exactly one image, ${ref} with the ID ${other}" \
	image_tar_problem "$tmp/good.tar" "$ref" "$other"
refuses "a recorded ID without sha256:" "is not sha256: and 64 hex digits" image_tar_problem "$tmp/good.tar" "$ref" "${id#sha256:}"
refuses "no recorded ID" "the image ID recorded for ${ref}, ''" image_tar_problem "$tmp/good.tar" "$ref" ""
refuses "the tar of another image" "does not name exactly one image, openshell/sandbox:vos1" \
	image_tar_problem "$tmp/good.tar" openshell/sandbox:vos1 "$id"
id2="$(oci "$tmp/two" '{"schemaVersion":2,"config":{}}' "${index} | .manifests += .manifests")"
tar -C "$tmp/two" -cf "$tmp/two.tar" index.json blobs
refuses "a tar that names the image twice" "does not name exactly one image" image_tar_problem "$tmp/two.tar" "$ref" "$id2"
id3="$(oci "$tmp/noblob" '{"schemaVersion":2,"config":{}}' "$index")"
rm -f "$tmp/noblob/blobs/sha256/${id3#sha256:}"
tar -C "$tmp/noblob" -cf "$tmp/noblob.tar" index.json blobs
refuses "a tar without the manifest" "does not hold the manifest ${id3}" image_tar_problem "$tmp/noblob.tar" "$ref" "$id3"
id4="$(oci "$tmp/swapped" '{"schemaVersion":2,"config":{}}' "$index")"
printf '{"schemaVersion":2,"config":{"swapped":true}}' >"$tmp/swapped/blobs/sha256/${id4#sha256:}"
tar -C "$tmp/swapped" -cf "$tmp/swapped.tar" index.json blobs
refuses "a tar whose manifest blob has another SHA-256" "does not hold the manifest ${id4}" \
	image_tar_problem "$tmp/swapped.tar" "$ref" "$id4"
tar -C "$tmp/img" -cf "$tmp/noindex.tar" blobs
refuses "a tar without index.json" "has no index.json" \
	image_tar_problem "$tmp/noindex.tar" "$ref" "$id"
refuses "a missing tar" "has no index.json" image_tar_problem "$tmp/missing.tar" "$ref" "$id"

echo "==> 6. platforms/gcp-tdx/firmware.json and the pinned firmware"
d1="$(printf '1%.0s' {1..96})"
d2="$(printf '2%.0s' {1..96})"
d3="$(printf '3%.0s' {1..96})"
d4="$(printf '4%.0s' {1..96})"
z96="$(printf '0%.0s' {1..96})"
# Hex letters, to show that upper case is refused.
hex_upper="$(printf 'AB%.0s' {1..48})"
fw_good="[{sha384: \"${d1}\", mrtd: \"${d2}\", cfv: \"${d3}\", source_url: \"https://example.invalid/${d1}.fd\", checked: [\"made up\"]}]"
json "$tmp/fw.json" "$fw_good"
accepts "the pinned firmware's entry" tdx_firmware_problem "$tmp/fw.json" "$d1"
tdx_pin="$(
	# shellcheck source=platforms/gcp-tdx/pins.env
	source "${VOS_REPO_ROOT}/platforms/gcp-tdx/pins.env"
	echo "${TDX_FIRMWARE_SHA384:-}"
)"
accepts "the committed firmware.json and pin" tdx_firmware_problem \
	"${VOS_REPO_ROOT}/platforms/gcp-tdx/firmware.json" "$tdx_pin"
refuses "a pin that firmware.json does not list" "lists the firmware ${d1}, not the pinned firmware ${d4}" \
	tdx_firmware_problem "$tmp/fw.json" "$d4"
json "$tmp/fw-two.json" "${fw_good} | . + [.[0] | .sha384 = \"${d4}\"]"
refuses "another firmware next to the pinned one" "holds 2 firmware entries, not one" \
	tdx_firmware_problem "$tmp/fw-two.json" "$d1"
json "$tmp/fw-dup.json" "${fw_good} | . + ."
refuses "the pinned firmware listed twice" "holds 2 firmware entries, not one" tdx_firmware_problem "$tmp/fw-dup.json" "$d1"
refuses "no pin" "the pinned TDX firmware '' is not a SHA-384" tdx_firmware_problem "$tmp/fw.json" ""
refuses "a pin in upper case" "is not a SHA-384 of 96 lowercase hex digits" tdx_firmware_problem "$tmp/fw.json" "$hex_upper"
refuses "a pin with a final newline" "the pinned TDX firmware \$'${d1}\\n' is not a SHA-384" \
	tdx_firmware_problem "$tmp/fw.json" "${d1}"$'\n'
refuses "an all-zero pin" "not all zero (TDX_FIRMWARE_SHA384" tdx_firmware_problem "$tmp/fw.json" "$z96"
json "$tmp/fw-zero-mrtd.json" "${fw_good} | .[0].mrtd = \"${z96}\""
refuses "a zero MRTD (the old placeholder)" "has an entry whose mrtd is not 96 lowercase hex digits, not all zero" \
	tdx_firmware_problem "$tmp/fw-zero-mrtd.json" "$d1"
json "$tmp/fw-nocfv.json" "${fw_good} | del(.[0].cfv)"
refuses "an entry without cfv" "has an entry whose cfv is not 96 lowercase hex digits" \
	tdx_firmware_problem "$tmp/fw-nocfv.json" "$d1"
json "$tmp/fw-short.json" "${fw_good} | .[0].cfv |= .[1:]"
refuses "a cfv of 95 digits" "has an entry whose cfv is not 96 lowercase hex digits" \
	tdx_firmware_problem "$tmp/fw-short.json" "$d1"
json "$tmp/fw-upper.json" "${fw_good} | .[0].sha384 = \"${hex_upper}\""
refuses "a sha384 in upper case" "has an entry whose sha384 is not 96 lowercase hex digits" \
	tdx_firmware_problem "$tmp/fw-upper.json" "$d1"
# jq's `$` also matches before a final newline; the checks must not.
for k in sha384 mrtd cfv; do
	json "$tmp/fw-newline.json" "${fw_good} | .[0].${k} += \"\\n\""
	refuses "a ${k} with a final newline" "has an entry whose ${k} is not 96 lowercase hex digits" \
		tdx_firmware_problem "$tmp/fw-newline.json" "$d1"
done
json "$tmp/fw-string.json" "[\"${d1}\"]"
refuses "an entry that is not an object" "holds an entry that is not an object" \
	tdx_firmware_problem "$tmp/fw-string.json" "$d1"
json "$tmp/fw-empty.json" "[]"
refuses "no entry" "holds 0 firmware entries, not one" tdx_firmware_problem "$tmp/fw-empty.json" "$d1"
json "$tmp/fw-object.json" "${fw_good} | .[0]"
refuses "one entry without the list" "is not a list of firmware entries" tdx_firmware_problem "$tmp/fw-object.json" "$d1"
printf 'not json' >"$tmp/fw-bad.json"
refuses "a file that is not JSON" "is not readable JSON" tdx_firmware_problem "$tmp/fw-bad.json" "$d1"
refuses "a missing file" "is not readable JSON" tdx_firmware_problem "$tmp/missing.json" "$d1"

echo "==> 7. platforms/gcp-tdx/rtmr0-hosts.json"
host_good="{label: \"c3-standard-4\", td_hob: \"${d1}\", acpi: [[\"${d2}\", \"${d3}\", \"${d4}\"]],
	boot_variables: [\"${d2}\", \"${d3}\"], td_attributes: \"0000000010000000\", xfam: \"00000000000602e7\",
	observed: [\"made up\"]}"
json "$tmp/hosts.json" "[${host_good}]"
accepts "one host entry" tdx_hosts_problem "$tmp/hosts.json"
json "$tmp/hosts-two.json" "[${host_good}, (${host_good} | .label = \"C3_standard.8\" | .acpi += [.acpi[0] | reverse])]"
accepts "two hosts with an ACPI triple in common, one with a second triple" tdx_hosts_problem "$tmp/hosts-two.json"
json "$tmp/hosts-attrs.json" "[${host_good} | .td_attributes = \"80000000d0000000\"]"
accepts "TD attributes with PERFMON, KL and PKS" tdx_hosts_problem "$tmp/hosts-attrs.json"
# triples(n): n different ACPI triples.
triples="def triples(n): [range(n) | [(\"1\" * 94) + ((100 + .) | tostring | .[1:]), \"${d3}\", \"${d4}\"]];"
json "$tmp/hosts-64.json" "${triples} [${host_good} | .acpi = triples(64)]"
accepts "64 ACPI triples in one host" tdx_hosts_problem "$tmp/hosts-64.json"
json "$tmp/hosts-64-two.json" "${triples} [(${host_good} | .acpi = triples(32)),
	(${host_good} | .label = \"c3-standard-8\" | .acpi = triples(32))]"
accepts "64 ACPI triples over two hosts" tdx_hosts_problem "$tmp/hosts-64-two.json"
accepts "the committed rtmr0-hosts.json" tdx_hosts_problem "${VOS_REPO_ROOT}/platforms/gcp-tdx/rtmr0-hosts.json"
# hosts_refuses <description> <reason> <jq edit of the one-host list>
hosts_refuses() {
	json "$tmp/hosts-bad.json" "[${host_good}] | $3"
	refuses "$1" "$2" tdx_hosts_problem "$tmp/hosts-bad.json"
}
hosts_refuses "no observed notes" "entry 0 has the members acpi, boot_variables, label, td_attributes, td_hob, xfam, not" \
	'del(.[0].observed)'
hosts_refuses "an unknown member" "entry 0 has the members acpi, boot_variables, label, observed, rtmr3," \
	".[0].rtmr3 = \"${d1}\""
hosts_refuses "an empty observed list" "entry 0 (c3-standard-4): observed is not a non-empty list" '.[0].observed = []'
hosts_refuses "an empty observed note" "entry 0 (c3-standard-4): observed is not a non-empty list of notes" \
	'.[0].observed += [""]'
hosts_refuses "an observed note that is a number" "entry 0 (c3-standard-4): observed is not a non-empty list of notes" \
	'.[0].observed += [1]'
hosts_refuses "an observed note without the list" "entry 0 (c3-standard-4): observed is not a non-empty list of notes" \
	'.[0].observed = "made up"'
hosts_refuses "an empty label" "entry 0 has a label that is not 1 to 64" '.[0].label = ""'
hosts_refuses "a label with a space" "entry 0 has a label that is not" '.[0].label = "c3 standard"'
hosts_refuses "a label starting with a hyphen" "entry 0 has a label that is not" '.[0].label = "-c3"'
hosts_refuses "a label of 65 characters" "entry 0 has a label that is not" '.[0].label = ("c" * 65)'
hosts_refuses "a label that is a number" "entry 0 has a label that is not" '.[0].label = 4'
# jq's `$` also matches before a final newline; the checks must not.
hosts_refuses "a label with a final newline" "entry 0 has a label that is not" '.[0].label += "\n"'
hosts_refuses "a TD HOB with a final newline" "(c3-standard-4): td_hob is not 96 lowercase hex digits" \
	'.[0].td_hob += "\n"'
hosts_refuses "an ACPI digest with a final newline" "(c3-standard-4): an ACPI entry is not three digests" \
	'.[0].acpi[0][1] += "\n"'
hosts_refuses "a boot variable with a final newline" "(c3-standard-4): a boot variable is not 96 lowercase hex digits" \
	'.[0].boot_variables[0] += "\n"'
hosts_refuses "TD attributes with a final newline" "(c3-standard-4): td_attributes is not 16 lowercase hex digits" \
	'.[0].td_attributes += "\n"'
hosts_refuses "XFAM with a final newline" "(c3-standard-4): xfam is not 16 lowercase hex digits" '.[0].xfam += "\n"'
hosts_refuses "an all-zero TD HOB" "(c3-standard-4): td_hob is not 96 lowercase hex digits, not all zero" \
	".[0].td_hob = \"${z96}\""
hosts_refuses "no ACPI triple" "(c3-standard-4): no ACPI triple" '.[0].acpi = []'
hosts_refuses "an ACPI pair" "(c3-standard-4): an ACPI entry is not three digests" '.[0].acpi[0] |= .[1:]'
hosts_refuses "a flat ACPI triple" "(c3-standard-4): an ACPI entry is not three digests" '.[0].acpi |= .[0]'
hosts_refuses "an all-zero ACPI digest" "(c3-standard-4): an ACPI entry is not three digests" \
	".[0].acpi[0][2] = \"${z96}\""
hosts_refuses "an ACPI triple listed twice in a host" "(c3-standard-4): an ACPI triple is listed twice" \
	'.[0].acpi += .[0].acpi'
hosts_refuses "no boot variable" "(c3-standard-4): no boot variable" '.[0].boot_variables = []'
hosts_refuses "a boot variable in upper case" "(c3-standard-4): a boot variable is not 96 lowercase hex digits" \
	".[0].boot_variables[1] = \"${hex_upper}\""
hosts_refuses "TD attributes as a number" "(c3-standard-4): td_attributes is not 16 lowercase hex digits" \
	'.[0].td_attributes = 268435456'
hosts_refuses "TD attributes of 8 digits" "(c3-standard-4): td_attributes is not 16 lowercase hex digits" \
	'.[0].td_attributes = "10000000"'
hosts_refuses "a debuggable TD" "td_attributes 0000000010000001 has DEBUG or a reserved bit set" \
	'.[0].td_attributes = "0000000010000001"'
hosts_refuses "SEPT_VE_DISABLE clear" "td_attributes 0000000000000000 has DEBUG or a reserved bit set, or SEPT_VE_DISABLE clear" \
	'.[0].td_attributes = "0000000000000000"'
hosts_refuses "reserved bit 29 (MIGRATABLE)" "td_attributes 0000000030000000 has DEBUG or a reserved bit set" \
	'.[0].td_attributes = "0000000030000000"'
hosts_refuses "a reserved bit above 31" "td_attributes 0000000110000000 has DEBUG or a reserved bit set" \
	'.[0].td_attributes = "0000000110000000"'
hosts_refuses "reserved bit 62" "td_attributes 4000000010000000 has DEBUG or a reserved bit set" \
	'.[0].td_attributes = "4000000010000000"'
hosts_refuses "PERFMON (bit 63) with reserved bit 60" "td_attributes 9000000010000000 has DEBUG or a reserved bit set" \
	'.[0].td_attributes = "9000000010000000"'
hosts_refuses "XFAM in upper case" "(c3-standard-4): xfam is not 16 lowercase hex digits" \
	'.[0].xfam = "00000000000602E7"'
hosts_refuses "a label listed twice" "lists a label twice" '. + .'
hosts_refuses "65 ACPI triples over two hosts" "has more than 64 ACPI triples (RTMR0 candidates) in all" \
	"${triples} .[0].acpi = triples(33) | . + [.[0] | .label = \"c3-standard-8\" | .acpi = triples(32)]"
hosts_refuses "a host that is not an object" "entry 1 is not an object" '. + ["c3-standard-8"]'
hosts_refuses "no host" "is not a non-empty list of host entries" '[]'
printf 'not json' >"$tmp/hosts-text.json"
refuses "a file that is not JSON" "is not readable JSON" tdx_hosts_problem "$tmp/hosts-text.json"

echo "==> 8. one host label rule: tdx_hosts_problem and secureboot.py's HOST_LABEL"
# The labels of scripts/lib/test_secureboot.py HOST_LABEL_VECTORS (the
# manifest test's and two more), each accepted or refused by both checks.
# label_py vectors: prints the vectors as JSON; label_py label VECTOR: exit
# 0 if HOST_LABEL takes the label of VECTOR, a [label, accepted] pair as
# JSON (the label is never a shell word: a final newline would be lost).
label_py() {
	python3 -I -B -c 'import json, sys
sys.path.insert(0, sys.argv[1])
import secureboot, test_secureboot
if sys.argv[2] == "vectors":
    print(json.dumps(test_secureboot.HOST_LABEL_VECTORS))
else:
    sys.exit(0 if secureboot.HOST_LABEL.fullmatch(json.loads(sys.argv[3])[0]) else 1)' "${VOS_REPO_ROOT}/scripts/lib" "$@"
}
vectors="$(label_py vectors)" || { echo "error: cannot read HOST_LABEL_VECTORS (python3 is required)" >&2; exit 2; }
n=0
while IFS= read -r v; do
	ok="$(jq -r '.[1]' <<<"$v")"
	n=$((n + 1))
	jq -n --argjson v "$v" "[${host_good} | .label = \$v[0]]" >"$tmp/hosts-label.json"
	problem="$(tdx_hosts_problem "$tmp/hosts-label.json")" && build=true || build=false
	label_py label "$v" && python=true || python=false
	if [[ "$build" == "$ok" && "$python" == "$ok" ]]; then
		report ok "label $(jq -c '.[0]' <<<"$v"): $([[ "$ok" == true ]] && echo accepted || echo refused) by both"
	else
		report FAIL "label $(jq -c '.[0]' <<<"$v"): want accepted ${ok}; tdx_hosts_problem ${build} (${problem}), HOST_LABEL ${python}"
	fi
done < <(jq -c '.[]' <<<"$vectors")
((n >= 10)) || report FAIL "HOST_LABEL_VECTORS has ${n} labels, not the manifest test's"

if ((fails)); then
	echo "error: ${fails} check(s) failed" >&2
	exit 1
fi
echo "==> build-checks.sh checks passed"
