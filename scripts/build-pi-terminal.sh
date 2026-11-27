#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Builds the pi-terminal example's image (examples/pi-terminal) as
# vopenshell/pi-terminal:vos1 and saves it for `vopenshell deploy`:
#
#   out/images/pi-terminal-vos1.tar      docker save (the [agent.image] tar in deploy.toml)
#   out/pi-terminal-artifacts.json       image ID, tar SHA-256 and size, the pi-agent
#                                        image it is built from, the SHA-256 of
#                                        terminal.mjs
#
# The image is the pi-agent image (examples/pi-agent) plus
# /app/terminal.mjs, the terminal server; nothing else changes but the
# documented command. It needs vopenshell/pi-agent:vos1 as
# out/pi-agent-artifacts.json records it, holding the current service and
# shared tasks (examples/pi-agent, examples/agent-tasks); otherwise it runs
# scripts/build-pi-agent.sh first, which needs the npm registry. The
# Dockerfile starts FROM that image by its ID (build argument
# PI_AGENT_IMAGE), and BuildKit rewrites file times to SOURCE_DATE_EPOCH, so
# rebuilding gives the same image ID with the same pi-agent image and
# BuildKit.
#
# Before it writes the artifact record, it checks what the guest refuses
# or the example relies on (user, workdir, environment, no volume or
# reserved label, the tar size, the pi-agent image's layers as the base,
# /app/terminal.mjs root's and read-only, /usr/bin/script and /usr/bin/stty
# regular files) and runs tests/e2e-local/pi_terminal_test.mjs in the image
# without a network, as user 1500 (no model is called: Pi's terminal UI
# starts and draws, the terminal protocol, resize, one session at a time,
# and how sessions end).
#
# Usage: scripts/build-pi-terminal.sh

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

ctx="${VOS_REPO_ROOT}/examples/pi-terminal"
ref="vopenshell/pi-terminal:vos1"
pi_ref="vopenshell/pi-agent:vos1"
pi_json="${VOS_OUT_DIR}/pi-agent-artifacts.json"
epoch="${SOURCE_DATE_EPOCH:-1790000000}"
# vopenshell refuses an image over 1 GiB (MAX_IMAGE_BYTES in
# crates/protocol/src/deploy.rs).
max_tar_bytes=$((1024 * 1024 * 1024))
mkdir -p "$VOS_BUILD_DIR" "$VOS_OUT_DIR/images"

# pi_image_current: the local pi-agent image is the one its artifact record
# names, and holds the service, Pi's settings and the shared tasks as they
# are now.
pi_image_current() {
	local id want
	[[ -f "$pi_json" ]] || return 1
	id="$(docker_image_id "$pi_ref" 2>/dev/null)" || return 1
	[[ "$id" == "$(jq -r .image_id "$pi_json")" ]] || return 1
	want="$(
		cd "$VOS_REPO_ROOT"
		{
			sha256sum examples/pi-agent/server.mjs examples/pi-agent/pi-settings.json examples/agent-tasks/tasks.mjs |
				awk '{print $1}'
			(cd examples/agent-tasks && find tasks -type f | LC_ALL=C sort | xargs sha256sum)
		}
	)"
	[[ "$(docker run --rm --network none --entrypoint /bin/sh "$id" -c \
		'sha256sum /app/server.mjs /app/pi-settings.json /app/tasks.mjs | cut -d" " -f1 &&
		 cd /app && find tasks -type f | LC_ALL=C sort | xargs sha256sum')" == "$want" ]]
}
if ! pi_image_current; then
	log "the pi-agent image is missing or does not hold the current examples/pi-agent and examples/agent-tasks files: building it"
	"${VOS_REPO_ROOT}/scripts/build-pi-agent.sh" >&2
	pi_image_current || die "scripts/build-pi-agent.sh did not give a current ${pi_ref}"
fi
pi_id="$(jq -r .image_id "$pi_json")"

built_tar="${VOS_BUILD_DIR}/pi-terminal-vos1.buildx.tar"
rm -f "$built_tar"
log "building ${ref} from ${pi_ref}@${pi_id}"
# The Dockerfile's FROM has no default on purpose (a build without the
# pinned base fails); BuildKit's check for that is turned off.
docker buildx build \
	--platform linux/amd64 \
	--provenance=false \
	--build-arg "SOURCE_DATE_EPOCH=${epoch}" \
	--build-arg "PI_AGENT_IMAGE=${pi_ref}@${pi_id}" \
	--build-arg "BUILDKIT_DOCKERFILE_CHECK=skip=InvalidDefaultArgInFrom" \
	--output "type=docker,dest=${built_tar},rewrite-timestamp=true" \
	-t "$ref" \
	"$ctx" >&2
docker load --quiet --input "$built_tar" >&2
rm -f "$built_tar"

image_id="$(docker_image_id "$ref")"
tar="${VOS_OUT_DIR}/images/pi-terminal-vos1.tar"
rm -f "$tar"
docker save --platform linux/amd64 -o "$tar" "$ref"
size="$(size_of "$tar")"
((size <= max_tar_bytes)) || die "${tar} is ${size} bytes, over vopenshell's 1 GiB image limit"

# Sanity: what the guest refuses or the Docker driver needs, and that only
# the terminal server was added to the pi-agent image: the same user,
# workdir and environment, and its layers first.
config="$(docker image inspect --format '{{json .Config}}' "$ref")"
pi_config="$(docker image inspect --format '{{json .Config}}' "$pi_id")"
user="$(jq -r '.User // ""' <<<"$config")"
workdir="$(jq -r '.WorkingDir // ""' <<<"$config")"
[[ "$user" == "1500:1500" && "$workdir" == "/sandbox" ]] ||
	die "unexpected image config: user=${user} workdir=${workdir}"
[[ "$(jq '(.Volumes // {}) | length' <<<"$config")" == 0 ]] || die "image declares volumes"
[[ "$(jq '[(.Labels // {}) | keys[] | select(startswith("openshell.ai/") or startswith("vopenshell.ai/"))] | length' <<<"$config")" == 0 ]] ||
	die "image carries reserved labels"
[[ "$(jq -c '[.Entrypoint, .Env]' <<<"$config")" == "$(jq -c '[.Entrypoint, .Env]' <<<"$pi_config")" ]] ||
	die "the image's entrypoint or environment differs from the pi-agent image's"
layers="$(docker image inspect --format '{{json .RootFS.Layers}}' "$ref")"
pi_layers="$(docker image inspect --format '{{json .RootFS.Layers}}' "$pi_id")"
jq -e --argjson base "$pi_layers" '.[0:($base | length)] == $base and length > ($base | length)' <<<"$layers" >/dev/null ||
	die "the image's layers do not start with the pi-agent image's"
# The terminal server as committed, root's and read-only; the programs it
# runs, regular files at the paths it names.
docker run --rm --network none --entrypoint /bin/sh "$ref" -c \
	'[ "$(stat -c "%u %a" /app/terminal.mjs)" = "0 444" ] &&
	 test -f /usr/bin/script && test ! -L /usr/bin/script &&
	 test -f /usr/bin/stty && test ! -L /usr/bin/stty' ||
	die "/app/terminal.mjs is not root's and read-only, or /usr/bin/script or /usr/bin/stty is missing"
cmp -s "${ctx}/terminal.mjs" <(docker run --rm --network none --entrypoint /bin/cat "$ref" /app/terminal.mjs) ||
	die "/app/terminal.mjs in the image differs from examples/pi-terminal/terminal.mjs"
log "testing the image (tests/e2e-local/pi_terminal_test.mjs, no network)"
docker run --rm --network none \
	-v "${VOS_REPO_ROOT}/tests/e2e-local/pi_terminal_test.mjs:/test/pi_terminal_test.mjs:ro" \
	--entrypoint /usr/local/bin/node "$ref" /test/pi_terminal_test.mjs >&2 ||
	die "the image failed its tests (tests/e2e-local/pi_terminal_test.mjs)"

jq -n \
	--arg ref "$ref" \
	--arg id "$image_id" \
	--arg tar "images/pi-terminal-vos1.tar" \
	--arg sha "$(sha256_of "$tar")" \
	--argjson size "$size" \
	--arg base_ref "$pi_ref" \
	--arg base_id "$pi_id" \
	--arg terminal "$(sha256_of "${ctx}/terminal.mjs")" \
	--arg built_at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
	'{version: 1, image: $ref, image_id: $id, base_image: {image: $base_ref, image_id: $base_id},
	  terminal_mjs_sha256: $terminal, tar: {path: $tar, sha256: $sha, size: $size}, built_at: $built_at}' \
	>"${VOS_OUT_DIR}/pi-terminal-artifacts.json"

log "wrote ${VOS_OUT_DIR}/pi-terminal-artifacts.json"
echo "$(sha256_of "$tar")  images/pi-terminal-vos1.tar"
echo "${image_id}  ${ref}"
