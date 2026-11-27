#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Builds the Pi coding agent image (examples/pi-agent) as
# vopenshell/pi-agent:vos1 and saves it for `vopenshell deploy`:
#
#   out/images/pi-agent-vos1.tar       docker save (the [agent.image] tar in deploy.toml)
#   out/pi-agent-artifacts.json        image ID, tar SHA-256 and size, Pi version,
#                                      package-lock.json SHA-256
#
# The base image is pinned by digest, package-lock.json pins Pi and every
# dependency by version and integrity hash (npm ci), and BuildKit rewrites
# file times to SOURCE_DATE_EPOCH, so rebuilding gives the same image ID
# with the same BuildKit (see scripts/README.md). The build needs the npm
# registry; at run time Pi runs offline and the example policy allows only
# openrouter.ai.
#
# Before it writes the artifact record, it checks what the guest refuses
# or the example relies on (user, workdir, no volume or reserved label, the
# tar size, /usr/local/bin/node a regular file, the Pi version) and runs
# tests/e2e-local/pi_agent_test.mjs in the image without a network (no
# model is called: the service's settings and routes, and the checks of
# the fixed tasks against made-up results).
#
# Usage: scripts/build-pi-agent.sh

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

ctx="${VOS_REPO_ROOT}/examples/pi-agent"
# The fixed tasks both agent examples share (the Dockerfile's named build
# context `tasks`).
tasks_ctx="${VOS_REPO_ROOT}/examples/agent-tasks"
ref="vopenshell/pi-agent:vos1"
epoch="${SOURCE_DATE_EPOCH:-1790000000}"
# vopenshell refuses an image over 1 GiB (MAX_IMAGE_BYTES in
# crates/protocol/src/deploy.rs).
max_tar_bytes=$((1024 * 1024 * 1024))
mkdir -p "$VOS_BUILD_DIR" "$VOS_OUT_DIR/images"

pi_version="$(jq -r '.dependencies["@earendil-works/pi-coding-agent"]' "${ctx}/package.json")"
locked="$(jq -r '.packages["node_modules/@earendil-works/pi-coding-agent"].version' "${ctx}/package-lock.json")"
[[ "$pi_version" == "$locked" ]] ||
	die "package.json pins Pi ${pi_version}, package-lock.json has ${locked}; run npm install --package-lock-only"

built_tar="${VOS_BUILD_DIR}/pi-agent-vos1.buildx.tar"
rm -f "$built_tar"
log "building ${ref} (Pi ${pi_version})"
docker buildx build \
	--platform linux/amd64 \
	--provenance=false \
	--build-arg "SOURCE_DATE_EPOCH=${epoch}" \
	--output "type=docker,dest=${built_tar},rewrite-timestamp=true" \
	--build-context "tasks=${tasks_ctx}" \
	-t "$ref" \
	"$ctx" >&2
docker load --quiet --input "$built_tar" >&2
rm -f "$built_tar"

image_id="$(docker_image_id "$ref")"
tar="${VOS_OUT_DIR}/images/pi-agent-vos1.tar"
rm -f "$tar"
docker save --platform linux/amd64 -o "$tar" "$ref"
size="$(size_of "$tar")"
((size <= max_tar_bytes)) || die "${tar} is ${size} bytes, over vopenshell's 1 GiB image limit"

# Sanity: what the guest refuses or the Docker driver needs. The image runs
# as the non-root user with /sandbox as workdir, declares no volume and no
# label in OpenShell's or vopenshell's namespaces.
config="$(docker image inspect --format '{{json .Config}}' "$ref")"
user="$(jq -r '.User // ""' <<<"$config")"
workdir="$(jq -r '.WorkingDir // ""' <<<"$config")"
[[ "$user" == "1500:1500" && "$workdir" == "/sandbox" ]] ||
	die "unexpected image config: user=${user} workdir=${workdir}"
[[ "$(jq '(.Volumes // {}) | length' <<<"$config")" == 0 ]] || die "image declares volumes"
[[ "$(jq '[(.Labels // {}) | keys[] | select(startswith("openshell.ai/") or startswith("vopenshell.ai/"))] | length' <<<"$config")" == 0 ]] ||
	die "image carries reserved labels"
# The example policy allows /usr/local/bin/node, and the supervisor matches
# the kernel-resolved executable path, so that path must be the binary
# itself, not a symbolic link.
docker run --rm --network none --entrypoint /bin/sh "$ref" \
	-c 'test -f /usr/local/bin/node && test ! -L /usr/local/bin/node' ||
	die "/usr/local/bin/node in the image is not a regular file (examples/pi-agent/policy.yaml names it)"
reported="$(docker run --rm --network none --entrypoint /usr/local/bin/node "$ref" \
	/opt/pi/node_modules/@earendil-works/pi-coding-agent/dist/bundle/cli.js --version)"
[[ "$reported" == "$pi_version" ]] || die "Pi in the image reports version ${reported}, expected ${pi_version}"
# The service's own tests, in the image without a network (no model is
# called): settings refused at start, request refusals, Pi's failure and
# time limits, egress failure reports, the task routes and each task's
# check.
log "testing server.mjs in the image (tests/e2e-local/pi_agent_test.mjs, no network)"
docker run --rm --network none \
	-v "${VOS_REPO_ROOT}/tests/e2e-local/pi_agent_test.mjs:/test/pi_agent_test.mjs:ro" \
	--entrypoint /usr/local/bin/node "$ref" /test/pi_agent_test.mjs >&2 ||
	die "server.mjs failed its tests in the image (tests/e2e-local/pi_agent_test.mjs)"

jq -n \
	--arg ref "$ref" \
	--arg id "$image_id" \
	--arg tar "images/pi-agent-vos1.tar" \
	--arg sha "$(sha256_of "$tar")" \
	--argjson size "$size" \
	--arg base "$(sed -n 's/^FROM //p' "${ctx}/Dockerfile")" \
	--arg pi "$pi_version" \
	--arg lock "$(sha256_of "${ctx}/package-lock.json")" \
	--arg built_at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
	'{version: 1, image: $ref, image_id: $id, base_image: $base,
	  pi: {package: "@earendil-works/pi-coding-agent", version: $pi, package_lock_sha256: $lock},
	  tar: {path: $tar, sha256: $sha, size: $size}, built_at: $built_at}' \
	>"${VOS_OUT_DIR}/pi-agent-artifacts.json"

log "wrote ${VOS_OUT_DIR}/pi-agent-artifacts.json"
echo "$(sha256_of "$tar")  images/pi-agent-vos1.tar"
echo "${image_id}  ${ref}"
