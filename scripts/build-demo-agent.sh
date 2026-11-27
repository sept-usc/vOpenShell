#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Builds the example agent image (examples/demo-agent) as
# vopenshell/demo-agent:vos1 and saves it for `vopenshell deploy`:
#
#   out/images/demo-agent-vos1.tar       docker save (the [agent.image] tar in deploy.toml)
#   out/demo-agent-artifacts.json        image ID and tar SHA-256
#
# The base image is pinned by digest and BuildKit rewrites file times to
# SOURCE_DATE_EPOCH, so rebuilding gives the same image ID.
#
# Usage: scripts/build-demo-agent.sh

set -euo pipefail

# shellcheck source=scripts/lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"

case "${1:-}" in
	-h | --help)
		sed -n '2,/^set -euo/p' "${BASH_SOURCE[0]}" | sed -e '$d' -e 's/^# \{0,1\}//'
		exit 0
		;;
	?*) die "unknown argument: $1" ;;
esac
require_cmd docker jq sha256sum
check_not_tmp "$VOS_BUILD_DIR" "$VOS_OUT_DIR"

ctx="${VOS_REPO_ROOT}/examples/demo-agent"
ref="vopenshell/demo-agent:vos1"
epoch="${SOURCE_DATE_EPOCH:-1790000000}"
# vopenshell refuses an image over 1 GiB (MAX_IMAGE_BYTES in
# crates/protocol/src/deploy.rs).
max_tar_bytes=$((1024 * 1024 * 1024))
mkdir -p "$VOS_BUILD_DIR" "$VOS_OUT_DIR/images"

built_tar="${VOS_BUILD_DIR}/demo-agent-vos1.buildx.tar"
rm -f "$built_tar"
log "building ${ref}"
docker buildx build \
	--platform linux/amd64 \
	--provenance=false \
	--build-arg "SOURCE_DATE_EPOCH=${epoch}" \
	--output "type=docker,dest=${built_tar},rewrite-timestamp=true" \
	-t "$ref" \
	"$ctx" >&2
docker load --quiet --input "$built_tar" >&2

image_id="$(docker_image_id "$ref")"
tar="${VOS_OUT_DIR}/images/demo-agent-vos1.tar"
rm -f "$tar"
docker save --platform linux/amd64 -o "$tar" "$ref"
size="$(size_of "$tar")"
((size <= max_tar_bytes)) || die "${tar} is ${size} bytes, over vopenshell's 1 GiB image limit"

# Sanity: the image runs as the non-root user with /sandbox as workdir.
user="$(docker image inspect --format '{{.Config.User}}' "$ref")"
workdir="$(docker image inspect --format '{{.Config.WorkingDir}}' "$ref")"
[[ "$user" == "1500:1500" && "$workdir" == "/sandbox" ]] ||
	die "unexpected image config: user=${user} workdir=${workdir}"

jq -n \
	--arg ref "$ref" \
	--arg id "$image_id" \
	--arg tar "images/demo-agent-vos1.tar" \
	--arg sha "$(sha256_of "$tar")" \
	--argjson size "$size" \
	--arg base "$(sed -n 's/^FROM //p' "${ctx}/Dockerfile")" \
	--arg built_at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
	'{version: 1, image: $ref, image_id: $id, base_image: $base,
	  tar: {path: $tar, sha256: $sha, size: $size}, built_at: $built_at}' \
	>"${VOS_OUT_DIR}/demo-agent-artifacts.json"

log "wrote ${VOS_OUT_DIR}/demo-agent-artifacts.json"
echo "$(sha256_of "$tar")  images/demo-agent-vos1.tar"
echo "${image_id}  ${ref}"
