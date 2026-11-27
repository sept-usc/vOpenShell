# SPDX-License-Identifier: Apache-2.0
#
# Checks of the component inputs that scripts/build-openshell.sh builds and
# scripts/build-image.sh stages into the measured root. Source it after
# lib/common.sh; scripts/test-build-checks.sh tests every refusal.
#
# Each *_problem function prints nothing and returns 0 if its input is the
# one expected, and otherwise prints the reason on one line and returns 1.
# The caller decides whether that stops the build.

# shellcheck shell=bash

# dockerfile_syntax_problem DOCKERFILE: its first line is
# `# syntax=$OPENSHELL_DOCKERFILE_SYNTAX`, the frontend tag that
# OPENSHELL_DOCKERFILE_FRONTEND pins. BUILDKIT_SYNTAX replaces that line, so
# after an upstream change of the line the pin must be reviewed, not
# applied to a Dockerfile written for another frontend.
dockerfile_syntax_problem() {
	local f="$1" first=""
	if ! IFS= read -r first 2>/dev/null <"$f" && [[ -z "$first" ]]; then
		echo "cannot read ${f}"
		return 1
	fi
	if [[ "$first" != "# syntax=${OPENSHELL_DOCKERFILE_SYNTAX}" ]]; then
		echo "the first line of ${f} is '${first}', not '# syntax=${OPENSHELL_DOCKERFILE_SYNTAX}', the frontend that OPENSHELL_DOCKERFILE_FRONTEND (scripts/lib/common.sh) pins; pin the frontend the Dockerfile names"
		return 1
	fi
}

# openshell_artifacts_problem JSON: out/openshell-artifacts.json is for the
# pinned OpenShell commit, and records that its runtime image tars were
# built with the pinned Dockerfile frontend.
openshell_artifacts_problem() {
	local json="$1"
	if ! jq -e --arg c "$OPENSHELL_COMMIT" '.openshell_commit == $c' "$json" >/dev/null 2>&1; then
		echo "${json} is not for OpenShell ${OPENSHELL_COMMIT}"
		return 1
	fi
	if ! jq -e --arg f "$OPENSHELL_DOCKERFILE_FRONTEND" '.dockerfile_frontend == $f' "$json" >/dev/null 2>&1; then
		echo "${json} does not record the pinned Dockerfile frontend ${OPENSHELL_DOCKERFILE_FRONTEND} (it records $(jq -c '.dockerfile_frontend' "$json" 2>/dev/null || echo '(unreadable)'))"
		return 1
	fi
}

# openshell_patches_problem JSON DIR: out/openshell-artifacts.json records
# (openshell_patches) exactly the patches DIR holds
# (third_party/openshell-patches/*.patch), in name order, each by its name
# and SHA-256: the list scripts/build-openshell.sh applies and records. An
# out/ built without a patch, with an older version of one, or before a
# patch was added or removed is refused, so an image never stages an
# OpenShell build without the patches the tree has (receiver binding).
openshell_patches_problem() {
	local json="$1" dir="$2" want="[]" patch h recorded
	for patch in "$dir"/*.patch; do
		[[ -e "$patch" ]] || continue
		h="$(sha256_of "$patch" 2>/dev/null)" || h=""
		if [[ ! "$h" =~ ^[0-9a-f]{64}$ ]]; then
			echo "cannot hash ${patch}"
			return 1
		fi
		want="$(jq -c --arg n "${patch##*/}" --arg h "$h" '. + [{name: $n, sha256: $h}]' <<<"$want")"
	done
	if ! recorded="$(jq -c '.openshell_patches | if type == "array" then map({name, sha256}) else error("none") end' "$json" 2>/dev/null)"; then
		echo "${json} records no OpenShell patch list (openshell_patches); ${dir} holds $(jq -r 'if length == 0 then "no patch" else map(.name) | join(", ") end' <<<"$want")"
		return 1
	fi
	if [[ "$recorded" != "$want" ]]; then
		echo "${json} records the OpenShell patches ${recorded}, not the ones ${dir} holds, ${want}"
		return 1
	fi
}

# vopenshell_artifacts_problem JSON TEE: out/vopenshell-artifacts.json
# records a release build (build-vopenshell.sh --debug is not for images),
# and attestd built with the cargo features tpm and TEE (snp or tdx), which
# attestd needs on the platform: without them it stops at boot (FAULT,
# power-off) instead of failing the build.
vopenshell_artifacts_problem() {
	local json="$1" tee="$2" profile
	profile="$(jq -r '.profile // "none" | tostring' "$json" 2>/dev/null)" || profile="(unreadable)"
	if [[ "$profile" != release ]]; then
		echo "the vopenshell binaries were built with the cargo profile '${profile}' (${json}); an image needs release (scripts/build-vopenshell.sh without --debug)"
		return 1
	fi
	if ! jq -e --arg tee "$tee" \
		'.attestd_features | type == "array" and any(.[]; . == "tpm") and any(.[]; . == $tee)' \
		"$json" >/dev/null 2>&1; then
		echo "vopenshell-attestd was built with the features $(jq -c '.attestd_features' "$json" 2>/dev/null || echo '(unreadable)') (${json}); the platform needs tpm and ${tee}"
		return 1
	fi
}

# artifact_file_problem JSON KEY FILE: FILE has the SHA-256 that JSON (an
# artifacts file of build-openshell.sh or build-vopenshell.sh) records as
# .files[KEY].sha256.
artifact_file_problem() {
	local json="$1" key="$2" file="$3" want got
	want="$(jq -r --arg k "$key" '.files[$k].sha256 // empty | strings' "$json" 2>/dev/null)" || want=""
	if [[ ! "$want" =~ ^[0-9a-f]{64}$ ]]; then
		echo "${json} records no SHA-256 for ${key}"
		return 1
	fi
	got="$(sha256_of "$file" 2>/dev/null)" || got=""
	if [[ "$got" != "$want" ]]; then
		echo "${file} is not the ${key} that ${json} records (SHA-256 ${got:-unreadable}, recorded ${want})"
		return 1
	fi
}

# image_tar_problem TAR REF ID: TAR, a `docker save` archive as Docker's
# containerd image store writes it (an OCI layout), names exactly one
# image, REF, by the manifest digest ID, and holds that manifest, which
# hashes to ID. Loaded into that store, the image's ID is ID, which
# load-images.sh checks again at boot.
image_tar_problem() {
	local tar="$1" ref="$2" id="$3" index got
	if [[ ! "$id" =~ ^sha256:[0-9a-f]{64}$ ]]; then
		echo "the image ID recorded for ${ref}, '${id}', is not sha256: and 64 hex digits"
		return 1
	fi
	if ! index="$(tar -xOf "$tar" index.json 2>/dev/null)"; then
		echo "${tar} has no index.json (not a docker save archive in the OCI layout)"
		return 1
	fi
	if ! jq -e --arg name "docker.io/${ref}" --arg id "$id" '
		.manifests | type == "array" and length == 1
		and .[0].digest == $id
		and .[0].annotations["io.containerd.image.name"] == $name' <<<"$index" >/dev/null 2>&1; then
		echo "${tar} does not name exactly one image, ${ref} with the ID ${id} (index.json: $(jq -c '[.manifests[]? | {name: .annotations["io.containerd.image.name"], digest}]' <<<"$index" 2>/dev/null || echo unreadable))"
		return 1
	fi
	got="$(tar -xOf "$tar" "blobs/sha256/${id#sha256:}" 2>/dev/null | sha256sum | cut -d' ' -f1)" || got=""
	if [[ "sha256:${got}" != "$id" ]]; then
		echo "${tar} does not hold the manifest ${id} of ${ref} (its blob is missing or has another SHA-256)"
		return 1
	fi
}

# tdx_firmware_problem JSON SHA384: JSON (platforms/gcp-tdx/firmware.json)
# is a list of exactly one firmware entry, for SHA384, the Google TDVF
# binary the release targets (TDX_FIRMWARE_SHA384 in
# platforms/gcp-tdx/pins.env): its SHA-384 (sha384) with the MRTD and the
# CFV digest computed from it (mrtd, cfv), all three 96 lowercase hex
# digits and none all zero. A release carries one (mrtd, cfv) pair, never a
# mix of two, and scripts/lib/test_secureboot.py reads the file's one
# entry; so moving to new firmware replaces the entry and changes the pin
# together, and a firmware.json edit alone cannot retarget a release.
#
# The jq patterns are anchored with \A and \z: jq's `$` also matches before
# a final newline.
tdx_firmware_problem() {
	local json="$1" want="$2" problem
	if [[ ! "$want" =~ ^[0-9a-f]{96}$ || ! "$want" =~ [1-9a-f] ]]; then
		echo "the pinned TDX firmware $(printf '%q' "$want") is not a SHA-384 of 96 lowercase hex digits, not all zero (TDX_FIRMWARE_SHA384 in platforms/gcp-tdx/pins.env)"
		return 1
	fi
	if ! problem="$(jq -r --arg want "$want" '
		def digest: type == "string" and test("\\A[0-9a-f]{96}\\z") and test("[1-9a-f]");
		if type != "array" then "is not a list of firmware entries"
		elif length != 1 then
			"holds \(length) firmware entries, not one: a release targets the one firmware that TDX_FIRMWARE_SHA384 in platforms/gcp-tdx/pins.env names"
		elif (.[0] | type != "object") then "holds an entry that is not an object"
		else .[0] | first(
			(("sha384", "mrtd", "cfv") as $k | select(.[$k] | digest | not)
				| "has an entry whose \($k) is not 96 lowercase hex digits, not all zero"),
			(select(.sha384 != $want)
				| "lists the firmware \(.sha384), not the pinned firmware \($want) (TDX_FIRMWARE_SHA384 in platforms/gcp-tdx/pins.env)"),
			"")
		end' "$json" 2>/dev/null)"; then
		echo "${json} is not readable JSON"
		return 1
	fi
	if [[ -n "$problem" ]]; then
		echo "${json} ${problem}"
		return 1
	fi
}

# tdx_hosts_problem JSON: JSON (platforms/gcp-tdx/rtmr0-hosts.json) is a
# non-empty list of RTMR0 host entries with exactly the members of the
# manifest's tdx.rtmr0.hosts (vopenshell_protocol::TdxHostReference: label,
# td_hob, acpi, boot_variables, td_attributes, xfam) plus observed, the
# review record (a non-empty list of notes) that build-image.sh leaves out
# of release.json. The entries follow the rules ReleaseManifest::validate
# applies to tdx.rtmr0.hosts: a unique label of 1 to 64 ASCII letters,
# digits, '.', '_' and '-' starting with a letter or digit; digests of 96
# lowercase hex digits, none all zero; at least one ACPI triple and one
# boot variable; td_attributes and xfam of 16 lowercase hex digits (the
# 64-bit value, most significant digit first), and TD attributes that pass
# check_td_attributes (DEBUG and the reserved bits clear and SEPT_VE_DISABLE
# set: bit 28 set, no bit other than 28, 30, 31 and 63); at most 64 ACPI
# triples (RTMR0 candidates) in all. One rule is the reviewed file's own,
# as in scripts/lib/test_secureboot.py: no host lists an ACPI triple twice
# (the manifest accepts that; it only wastes a candidate). The jq patterns
# are anchored with \A and \z: jq's `$` also matches before a final newline.
tdx_hosts_problem() {
	local json="$1" problem
	if ! problem="$(jq -r '
		def digest: type == "string" and test("\\A[0-9a-f]{96}\\z") and test("[1-9a-f]");
		def hex16: type == "string" and test("\\A[0-9a-f]{16}\\z");
		def problem:
			if type != "object" then "is not an object"
			elif keys != ["acpi", "boot_variables", "label", "observed", "td_attributes", "td_hob", "xfam"] then
				"has the members \(keys | join(", ")), not label, td_hob, acpi, boot_variables, td_attributes, xfam and observed"
			elif (.label | type == "string" and test("\\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\\z") | not) then
				"has a label that is not 1 to 64 ASCII letters, digits, dots, underscores and hyphens starting with a letter or digit"
			elif (.td_hob | digest | not) then "(\(.label)): td_hob is not 96 lowercase hex digits, not all zero"
			elif (.acpi | type != "array" or length == 0) then "(\(.label)): no ACPI triple"
			elif (.acpi | all(.[]; type == "array" and length == 3 and all(.[]; digest)) | not) then
				"(\(.label)): an ACPI entry is not three digests of 96 lowercase hex digits, not all zero"
			elif (.acpi | unique | length) != (.acpi | length) then "(\(.label)): an ACPI triple is listed twice"
			elif (.boot_variables | type != "array" or length == 0) then "(\(.label)): no boot variable"
			elif (.boot_variables | all(.[]; digest) | not) then
				"(\(.label)): a boot variable is not 96 lowercase hex digits, not all zero"
			elif (.td_attributes | hex16 | not) then "(\(.label)): td_attributes is not 16 lowercase hex digits"
			elif (.td_attributes | test("\\A[08]0{7}[159d]0{7}\\z") | not) then
				"(\(.label)): td_attributes \(.td_attributes) has DEBUG or a reserved bit set, or SEPT_VE_DISABLE clear"
			elif (.xfam | hex16 | not) then "(\(.label)): xfam is not 16 lowercase hex digits"
			elif (.observed | type == "array" and length > 0 and all(.[]; type == "string" and length > 0) | not) then
				"(\(.label)): observed is not a non-empty list of notes"
			else empty end;
		if type != "array" or length == 0 then "is not a non-empty list of host entries"
		else
			([to_entries[] | .key as $i | .value | problem | "entry \($i) \(.)"] | first)
			// (if (map(.label) | unique | length) != length then "lists a label twice" else empty end)
			// (if (map(.acpi | length) | add) > 64 then "has more than 64 ACPI triples (RTMR0 candidates) in all"
				else empty end)
			// ""
		end' "$json" 2>/dev/null)"; then
		echo "${json} is not readable JSON"
		return 1
	fi
	if [[ -n "$problem" ]]; then
		echo "${json} ${problem}"
		return 1
	fi
}
