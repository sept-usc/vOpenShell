#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Checks the reads that platforms/gcp-snp/deploy/upload-image.sh makes
# before it packs or uploads anything, without a cloud project or a built
# image. The build is a fake out/gcp-snp/prod/ (a sparse 1 GiB disk.raw, a
# release.json, a db file and their SHA256SUMS); a `python3` first in PATH
# stands in for scripts/lib/secureboot.py (predict passes, db writes the
# fake db, check-image fails). VOS_GCLOUD is a gcloud stub that answers the
# image and bucket describes as STUB_IMAGE and STUB_BUCKET say (exists,
# absent, absent-old for the older 404 text, denied, project; foreign for a
# bucket of another project, nonumber for a describe that shows no project
# number) and the project's describe as STUB_PROJECT says (exists, denied,
# nonumber). A `gcloud` first in PATH fails if it is ever
# called, CLOUDSDK_CONFIG is an empty directory, and VOS_GCP_PROJECT is
# vos-test.
#
#   1. No image and no bucket: the dry run plans the bucket with soft
#      delete off (--soft-delete-duration 0), the copy and the image, and
#      changes nothing; gcloud's older 404 text counts as no bucket too.
#   2. An existing bucket of the project is not created again.
#   3. An image describe that fails for another reason than "not found"
#      (a missing permission, a project that is not found): the dry run and
#      --yes stop with gcloud's error before they pack or upload anything.
#   4. A bucket that cannot be read (403, "or it may not exist"): the same.
#   5. A bucket of that name in another project (bucket names are global),
#      a project whose number cannot be read, or a bucket describe or
#      project describe that succeeds but shows no number: the same.
#
# Usage: tests/gcp/test-upload-image.sh

# The bash -c scripts are single-quoted on purpose: they expand in the
# child shell.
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
script="${here}/../../platforms/gcp-snp/deploy/upload-image.sh"
command -v jq >/dev/null || { echo "jq is required" >&2; exit 2; }
py="$(command -v python3)" || { echo "python3 is required" >&2; exit 2; }

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/guard" "$tmp/cloudsdk" "$tmp/build" "$tmp/out/gcp-snp/prod"
cat >"$tmp/guard/gcloud" <<'EOF'
#!/bin/sh
echo "the real gcloud was called: $*" >>"${GUARD_LOG:?}"
exit 97
EOF
cat >"$tmp/guard/python3" <<'EOF'
#!/bin/sh
# secureboot.py: python3 -I secureboot.py COMMAND ARGS...
case "$3" in
	predict) exit 0 ;;
	db) cp "${STUB_DB:?}" "$5" ;;
	*) exit 1 ;;
esac
EOF
chmod 0755 "$tmp/guard/gcloud" "$tmp/guard/python3"

# The gcloud stub runs on the real python3, not on the stand-in.
{
	printf '#!%s\n' "$py"
	cat <<'EOF'
# A gcloud for tests/gcp/test-upload-image.sh (see its header).
import os, sys

a = sys.argv[1:]
with open(os.environ["STUB_LOG"], "a") as f:
    f.write(" ".join(a) + "\n")
NUMBER = "123456789012"
if a[:2] == ["projects", "describe"]:
    how = os.environ.get("STUB_PROJECT", "exists")
    if how in ("exists", "nonumber"):
        print(NUMBER if how == "exists" else "")
        sys.exit(0)
    sys.stderr.write("ERROR: (gcloud.projects.describe) [tester@example.com] does not have permission to access "
                     "projects instance [%s] (or it may not exist): The caller does not have permission\n" % a[2])
    sys.exit(1)
project = a[a.index("--project") + 1]


def answer(how, cmd, ref, absent, old):
    if how == "exists":
        print("{}")
        sys.exit(0)
    sys.stderr.write("ERROR: (gcloud.%s) " % cmd)
    if how == "absent":
        sys.stderr.write(absent + "\n")
    elif how == "absent-old":
        sys.stderr.write(old + "\n")
    elif how == "project":
        sys.stderr.write("Could not fetch resource:\n - The resource 'projects/%s' was not found\n" % project)
    else:
        sys.stderr.write("Could not fetch resource:\n - Required permission for '%s'\n" % ref)
    sys.exit(1)


if a[:3] == ["compute", "images", "describe"]:
    ref = "projects/%s/global/images/%s" % (project, a[3])
    answer(os.environ.get("STUB_IMAGE", "absent"), "compute.images.describe", ref,
           "Could not fetch resource:\n - The resource '%s' was not found" % ref, "")
if a[:3] == ["storage", "buckets", "describe"]:
    how = os.environ.get("STUB_BUCKET", "absent")
    # As gcloud, only --raw shows the API's projectNumber.
    if how in ("exists", "foreign", "nonumber"):
        if "--raw" in a and "--format=value(projectNumber)" in a:
            print({"exists": NUMBER, "foreign": "999999999999", "nonumber": ""}[how])
        sys.exit(0)
    if how == "denied":
        sys.stderr.write("ERROR: (gcloud.storage.buckets.describe) HTTPError 403: tester@example.com does not have "
                         "storage.buckets.get access to the Google Cloud Storage bucket. Permission "
                         "'storage.buckets.get' denied on resource (or it may not exist).\n")
        sys.exit(1)
    answer(how, "storage.buckets.describe", a[3], "%s not found: 404." % a[3],
           "HTTPError 404: The specified bucket does not exist.")
sys.stderr.write("stub: unexpected call: %s\n" % " ".join(a))
sys.exit(2)
EOF
} >"$tmp/gcloud"
chmod 0755 "$tmp/gcloud"

# The fake build.
dir="$tmp/out/gcp-snp/prod"
image=vos-snp-prod-0123456789ab
truncate -s 1G "$dir/disk.raw"
printf 'uki' >"$dir/uki.efi"
printf 'db' >"$dir/secure-boot-db.bin"
jq -n --arg n "$image" --arg r "$(printf 'a%.0s' {1..64})" \
	'{platform: "gcp-snp", image_name: $n, release_id: $r, artifacts: {uki: "u", "uki-authenticode": "x"}}' \
	>"$dir/release.json"
(cd "$dir" && sha256sum disk.raw uki.efi secure-boot-db.bin >SHA256SUMS)

export VOS_GCLOUD="$tmp/gcloud" STUB_LOG="$tmp/calls.log" STUB_DB="$dir/secure-boot-db.bin" GUARD_LOG="$tmp/guard.log"
export PATH="$tmp/guard:$PATH" CLOUDSDK_CONFIG="$tmp/cloudsdk"

fails=0
# report <ok|FAIL> <description>
report() {
	echo "$1   $2"
	[[ "$1" == ok ]] || fails=$((fails + 1))
}
# check <description> <command...>: ok if the command succeeds.
check() {
	local what="$1"
	shift
	if "$@"; then report ok "$what"; else report FAIL "$what"; fi
}
# run [VAR=VALUE...] [ARGS...]: runs the script with only those settings;
# sets rc and out (its output); clears the call log and the build directory
# first.
run() {
	local envs=()
	while [[ $# -gt 0 && "$1" == *=* ]]; do
		envs+=("$1")
		shift
	done
	: >"$STUB_LOG"
	rm -rf "$tmp/build"
	mkdir "$tmp/build"
	rc=0
	out="$(env -u VOS_PLATFORM -u VOS_BUCKET -u STUB_IMAGE -u STUB_BUCKET -u STUB_PROJECT VOS_GCP_PROJECT=vos-test \
		VOS_OUT_DIR="$tmp/out" VOS_BUILD_DIR="$tmp/build" "${envs[@]}" \
		timeout 120 bash "$script" "$@" </dev/null 2>&1)" || rc=$?
}
# untouched: nothing was packed and gcloud made no change.
untouched() {
	[[ ! -e "$tmp/build/upload/${image}.tar.gz" ]] && ! grep -qvE '^(compute images|storage buckets|projects) describe ' "$STUB_LOG"
}

echo "==> 1. no image and no bucket"
for b in absent absent-old; do
	run STUB_BUCKET="$b"
	check "bucket ${b}: the dry run plans the bucket without soft delete, the copy and the image, and changes nothing" \
		bash -c '[[ "$1" == 0 && "$2" == *"[dry-run] "*" storage buckets create gs://vos-artifacts-vos-test "*" --soft-delete-duration 0 "* &&
			"$2" == *"[dry-run] "*" storage cp "* && "$2" == *"[dry-run] "*" compute images create '"$image"' "* ]]' _ "$rc" "$out"
	check "bucket ${b}: nothing packed, no change made" untouched
done

echo "==> 2. an existing bucket of the project"
run STUB_BUCKET=exists
check "the bucket is not created again" \
	bash -c '[[ "$1" == 0 && "$2" == *"bucket gs://vos-artifacts-vos-test exists"* && "$2" != *"buckets create"* ]]' _ "$rc" "$out"

echo "==> 3. an image describe that fails for another reason than 'not found'"
for how in denied project; do
	for mode in "" --yes; do
		run STUB_IMAGE="$how" $mode
		check "image describe ${how}, ${mode:-dry run}: exit 1, gcloud's error shown, nothing packed or uploaded" \
			bash -c '[[ "$1" == 1 && "$2" == *"ERROR: (gcloud.compute.images.describe)"* &&
				"$2" == *"could not read the image '"$image"' (gcloud said why, above); nothing was uploaded"* ]]' _ "$rc" "$out"
		check "image describe ${how}, ${mode:-dry run}: the bucket is not even read, no change made" \
			bash -c '! grep -q "^storage " "$1"' _ "$STUB_LOG"
		check "image describe ${how}, ${mode:-dry run}: nothing packed" untouched
	done
done

echo "==> 4. a bucket that cannot be read"
for mode in "" --yes; do
	run STUB_BUCKET=denied $mode
	check "bucket describe denied (403, 'or it may not exist'), ${mode:-dry run}: exit 1, nothing packed or uploaded" \
		bash -c '[[ "$1" == 1 && "$2" == *"HTTPError 403"* &&
			"$2" == *"could not read the bucket gs://vos-artifacts-vos-test (gcloud said why, above); nothing was uploaded"* ]]' _ "$rc" "$out"
	check "bucket describe denied, ${mode:-dry run}: nothing packed, no change made" untouched
done

echo "==> 5. a bucket of another project, a project number that cannot be read or is not shown"
for mode in "" --yes; do
	run STUB_BUCKET=foreign $mode
	check "a bucket of another project, ${mode:-dry run}: exit 1, refused, nothing packed or uploaded" \
		bash -c '[[ "$1" == 1 && "$2" == *"error: gs://vos-artifacts-vos-test belongs to the project numbered 999999999999, not to vos-test (number 123456789012)"* &&
			"$2" == *"refusing gs://vos-artifacts-vos-test, a bucket of another project (above); nothing was uploaded"* ]]' _ "$rc" "$out"
	check "a bucket of another project, ${mode:-dry run}: nothing packed, no change made" untouched
	run STUB_BUCKET=exists STUB_PROJECT=denied $mode
	check "the project's number cannot be read, ${mode:-dry run}: exit 1, gcloud's error shown, nothing packed or uploaded" \
		bash -c '[[ "$1" == 1 && "$2" == *"ERROR: (gcloud.projects.describe)"* &&
			"$2" == *"could not read the bucket gs://vos-artifacts-vos-test (gcloud said why, above); nothing was uploaded"* ]]' _ "$rc" "$out"
	check "the project's number cannot be read, ${mode:-dry run}: nothing packed, no change made" untouched
	run STUB_BUCKET=exists STUB_PROJECT=nonumber $mode
	check "the project describe shows no number, ${mode:-dry run}: exit 1, refused, nothing packed or uploaded" \
		bash -c '[[ "$1" == 1 && "$2" == *"error: could not read the number of project vos-test, to check that gs://vos-artifacts-vos-test belongs to it"* &&
			"$2" == *"could not read the bucket gs://vos-artifacts-vos-test (gcloud said why, above); nothing was uploaded"* ]]' _ "$rc" "$out"
	check "the project describe shows no number, ${mode:-dry run}: nothing packed, no change made" untouched
	run STUB_BUCKET=nonumber $mode
	check "the bucket describe shows no project number, ${mode:-dry run}: exit 1, refused, nothing packed or uploaded" \
		bash -c '[[ "$1" == 1 && "$2" == *"error: gcloud gave no project number for gs://vos-artifacts-vos-test"* &&
			"$2" == *"could not read the bucket gs://vos-artifacts-vos-test (gcloud said why, above); nothing was uploaded"* ]]' _ "$rc" "$out"
	check "the bucket describe shows no project number, ${mode:-dry run}: nothing packed, no change made" untouched
done

check "the real gcloud (first in PATH) was never called" [ ! -e "$GUARD_LOG" ]

if ((fails)); then
	echo "error: ${fails} check(s) failed" >&2
	exit 1
fi
echo "==> upload-image.sh checks passed"
