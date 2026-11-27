#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Builds the DealPulse API image (examples/dealpulse) from one commit of a
# DealPulse checkout and saves it for `vopenshell deploy`:
#
#   out/images/dealpulse-vos1.tar      docker save (the [agent.image] tar in deploy.toml)
#   out/dealpulse-artifacts.json       commit, image ID, tar SHA-256 and size
#
# The build context is `git archive <commit>`, never the working tree, and
# DealPulse's own Dockerfile is used unchanged. One layer goes over it
# (examples/dealpulse/Dockerfile.vos): /sandbox, owned by app, as the
# working directory, since OpenShell requires a working directory the
# sandbox user can write and DealPulse's, /app, belongs to root. The image ID it prints is
# the ID the appliance's Docker reports after the load (the manifest or
# index digest under the containerd image store), the value callers pin
# with `--expect-image`. Publish that line.
#
# Not reproducible: DealPulse's Dockerfile names python:3.13-slim by tag
# and requirements.txt pins only the direct dependencies, so a rebuild of
# the same commit can give another image ID. Publish the ID of the tar you
# deploy, not of a rebuild.
#
# Before it writes the artifact record, it checks what the guest refuses or
# examples/dealpulse relies on: a linux/amd64 image of at most 1 GiB, no
# HEALTHCHECK, the non-root user `app` (uid and gid not 0), the working
# directory /sandbox writable by it and /app not, no volume or
# reserved label, /usr/local/bin/python3.13 a regular file (the policy's
# binary), and the API module importable without a network.
#
# Usage: scripts/build-dealpulse.sh [DEALPULSE_REPO COMMIT]
#   DEALPULSE_REPO  a git checkout of DealPulse (e.g. ~/Documents/dealpulse)
#   COMMIT          the commit to build (any name git resolves; recorded in full)
# Without arguments it reads both from the environment variables
# DEALPULSE_REPO and DEALPULSE_COMMIT.

set -euo pipefail

# shellcheck source=scripts/lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"
# shellcheck source=scripts/lib/build-checks.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/build-checks.sh"

case "${1:-}" in
	-h | --help)
		sed -n '2,/^set -euo/p' "${BASH_SOURCE[0]}" | sed -e '$d' -e 's/^# \{0,1\}//'
		exit 0
		;;
esac
if (($# == 2)); then
	repo="$1" want="$2"
elif (($# == 0)); then
	repo="${DEALPULSE_REPO:-}" want="${DEALPULSE_COMMIT:-}"
	[[ -n "$repo" && -n "$want" ]] ||
		die "set DEALPULSE_REPO and DEALPULSE_COMMIT, or pass DEALPULSE_REPO COMMIT"
else
	die "usage: scripts/build-dealpulse.sh [DEALPULSE_REPO COMMIT]"
fi
repo="${repo/#\~/$HOME}"
require_cmd git jq sha256sum tar
check_not_tmp "$VOS_BUILD_DIR" "$VOS_OUT_DIR"

git -C "$repo" rev-parse --git-dir >/dev/null 2>&1 || die "${repo} is not a git checkout"
commit="$(git -C "$repo" rev-parse --verify --quiet "${want}^{commit}")" ||
	die "${want} is not a commit in ${repo}"
git -C "$repo" cat-file -e "${commit}:Dockerfile" 2>/dev/null || die "commit ${commit} has no Dockerfile"
require_cmd docker

base_ref="vopenshell/dealpulse-base:${commit:0:12}"
ref="vopenshell/dealpulse:${commit:0:12}"
# BuildKit rewrites file times to the commit's time.
epoch="$(git -C "$repo" show -s --format=%ct "$commit")"
# vopenshell refuses an image over 1 GiB (MAX_IMAGE_BYTES in
# crates/protocol/src/deploy.rs).
max_tar_bytes=$((1024 * 1024 * 1024))
mkdir -p "$VOS_BUILD_DIR" "$VOS_OUT_DIR/images"

# The commit's tree only: uncommitted changes and untracked files stay out.
ctx="${VOS_BUILD_DIR}/dealpulse-src"
rm -rf "$ctx"
mkdir -p "$ctx"
git -C "$repo" archive --format=tar "$commit" | tar -x -C "$ctx"

built_tar="${VOS_BUILD_DIR}/dealpulse-vos1.buildx.tar"
rm -f "$built_tar"
log "building ${base_ref} from ${repo} at ${commit} (DealPulse's Dockerfile)"
docker buildx build \
	--platform linux/amd64 \
	--provenance=false \
	--build-arg "SOURCE_DATE_EPOCH=${epoch}" \
	--output "type=docker,dest=${built_tar},rewrite-timestamp=true" \
	-t "$base_ref" \
	"$ctx" >&2
docker load --quiet --input "$built_tar" >&2
rm -f "$built_tar"
log "building ${ref}: ${base_ref} plus examples/dealpulse/Dockerfile.vos"
docker buildx build \
	--platform linux/amd64 \
	--provenance=false \
	--build-arg "SOURCE_DATE_EPOCH=${epoch}" \
	--build-arg "BASE=${base_ref}" \
	--output "type=docker,dest=${built_tar},rewrite-timestamp=true" \
	-f "${VOS_REPO_ROOT}/examples/dealpulse/Dockerfile.vos" \
	-t "$ref" \
	"${VOS_REPO_ROOT}/examples/dealpulse" >&2
docker load --quiet --input "$built_tar" >&2
rm -f "$built_tar"

image_id="$(docker_image_id "$ref")"
tar="${VOS_OUT_DIR}/images/dealpulse-vos1.tar"
rm -f "$tar"
docker save --platform linux/amd64 -o "$tar" "$ref"
size="$(size_of "$tar")"
((size <= max_tar_bytes)) || die "${tar} is ${size} bytes, over vopenshell's 1 GiB image limit"
# The tar names exactly this one image and holds the manifest whose digest
# is the printed ID (what the appliance's Docker reports after the load).
p="$(image_tar_problem "$tar" "$ref" "$image_id")" || die "$p"

# Sanity: what the guest refuses or the example relies on.
arch="$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$ref")"
[[ "$arch" == "linux/amd64" ]] || die "image is ${arch}, not linux/amd64"
config="$(docker image inspect --format '{{json .Config}}' "$ref")"
# Docker would run a health check inside the container but outside the
# sandbox's confinement; the guest refuses one, also an inherited one.
jq -e '.Healthcheck == null or .Healthcheck.Test == ["NONE"]' <<<"$config" >/dev/null ||
	die "image declares a HEALTHCHECK: $(jq -c .Healthcheck <<<"$config")"
user="$(jq -r '.User // ""' <<<"$config")"
workdir="$(jq -r '.WorkingDir // ""' <<<"$config")"
[[ "$user" == "app" && "$workdir" == "/sandbox" ]] ||
	die "unexpected image config: user=${user} workdir=${workdir} (expected app, /sandbox)"
[[ "$(jq '(.Volumes // {}) | length' <<<"$config")" == 0 ]] || die "image declares volumes"
[[ "$(jq '[(.Labels // {}) | keys[] | select(startswith("openshell.ai/") or startswith("vopenshell.ai/"))] | length' <<<"$config")" == 0 ]] ||
	die "image carries reserved labels"
# The policy allows /usr/local/bin/python3.13, and the supervisor matches
# the kernel-resolved executable path, so that path must be the binary
# itself. The user `app` and its group must resolve to non-zero IDs (the
# guest refuses ID 0), the working directory must be the user's to write
# (OpenShell checks it), /app must not be, and the API must import from
# /app (uvicorn --app-dir /app) without a network.
docker run --rm --network none --user app --entrypoint /usr/local/bin/python3.13 "$ref" -c '
import grp, os, pwd, sys
exe = "/usr/local/bin/python3.13"
assert os.path.isfile(exe) and not os.path.islink(exe), exe + " is not a regular file"
pw = pwd.getpwnam("app")
gr = grp.getgrgid(pw.pw_gid)
assert pw.pw_uid != 0 and pw.pw_gid != 0, "app has uid or gid 0"
assert pw.pw_uid == 10001, "app has uid %d, policy.yaml run_as_user names 10001" % pw.pw_uid
assert gr.gr_name == "app", "the primary group of app is " + gr.gr_name
assert os.getcwd() == "/sandbox" and os.access("/sandbox", os.W_OK), "/sandbox is not the writable working directory"
assert not os.access("/app", os.W_OK), "/app is writable by app"
sys.path.insert(0, "/app")
import dealpulse.app, uvicorn, uvloop, httptools, google.cloud.storage
print("app uid=%d gid=%d; dealpulse.app imports" % (pw.pw_uid, pw.pw_gid), file=sys.stderr)
' >&2 || die "the image fails the checks above (user app, python3.13, imports)"

jq -n \
	--arg ref "$ref" \
	--arg id "$image_id" \
	--arg commit "$commit" \
	--arg tar "images/dealpulse-vos1.tar" \
	--arg sha "$(sha256_of "$tar")" \
	--argjson size "$size" \
	--arg base "$(git -C "$repo" show "${commit}:Dockerfile" | sed -n 's/^FROM //p' | head -n 1)" \
	--arg built_at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
	'{version: 1, image: $ref, image_id: $id, dealpulse_commit: $commit, base_image: $base,
	  tar: {path: $tar, sha256: $sha, size: $size}, built_at: $built_at}' \
	>"${VOS_OUT_DIR}/dealpulse-artifacts.json"

log "wrote ${VOS_OUT_DIR}/dealpulse-artifacts.json"
echo "$(sha256_of "$tar")  images/dealpulse-vos1.tar"
echo "${image_id}  ${ref}  (--expect-image ${image_id})"
