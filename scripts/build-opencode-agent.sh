#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Builds the opencode coding agent image (examples/opencode-agent) as
# vopenshell/opencode-agent:vos1 and saves it for `vopenshell deploy`:
#
#   out/images/opencode-agent-vos1.tar     docker save (the [agent.image] tar in deploy.toml)
#   out/opencode-agent-artifacts.json      image ID, tar SHA-256 and size, opencode
#                                          version and binary SHA-256,
#                                          package-lock.json SHA-256
#
# The base image is pinned by digest, package-lock.json pins opencode's
# Linux x86-64 baseline build by version and integrity hash (npm ci),
# ripgrep is a release download checked against its SHA-256, and BuildKit
# rewrites file times to SOURCE_DATE_EPOCH, so rebuilding gives the same
# image ID with the same BuildKit (see scripts/README.md). The build needs
# the npm registry and github.com; at run time the example policy allows
# only openrouter.ai, from opencode.
#
# Before it writes the artifact record, it checks what the guest refuses
# or the example relies on (user, workdir, no volume or reserved label, the
# tar size, /usr/local/bin/opencode a regular executable file of the pinned
# version, opencode's configuration not writable by the workload user) and
# runs tests/e2e-local/opencode_agent_test.mjs in the image without a
# network, against a fake OpenRouter (tests/e2e-local/opencode_test_tls.sh
# makes its throwaway certificate; this needs openssl).
#
# Usage: scripts/build-opencode-agent.sh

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
require_cmd docker jq sha256sum openssl
check_not_tmp "$VOS_BUILD_DIR" "$VOS_OUT_DIR"

ctx="${VOS_REPO_ROOT}/examples/opencode-agent"
# The fixed tasks both agent examples share (the Dockerfile's named build
# context `tasks`).
tasks_ctx="${VOS_REPO_ROOT}/examples/agent-tasks"
ref="vopenshell/opencode-agent:vos1"
epoch="${SOURCE_DATE_EPOCH:-1790000000}"
package="opencode-linux-x64-baseline"
# vopenshell refuses an image over 1 GiB (MAX_IMAGE_BYTES in
# crates/protocol/src/deploy.rs).
max_tar_bytes=$((1024 * 1024 * 1024))
mkdir -p "$VOS_BUILD_DIR" "$VOS_OUT_DIR/images"

oc_version="$(jq -r --arg p "$package" '.dependencies[$p]' "${ctx}/package.json")"
locked="$(jq -r --arg p "node_modules/$package" '.packages[$p].version' "${ctx}/package-lock.json")"
[[ "$oc_version" == "$locked" ]] ||
	die "package.json pins opencode ${oc_version}, package-lock.json has ${locked}; run npm install --package-lock-only"

built_tar="${VOS_BUILD_DIR}/opencode-agent-vos1.buildx.tar"
rm -f "$built_tar"
log "building ${ref} (opencode ${oc_version})"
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
tar="${VOS_OUT_DIR}/images/opencode-agent-vos1.tar"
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
# The openrouter provider profile's rule names /usr/local/bin/opencode, and
# the supervisor matches the kernel-resolved executable path, so that path
# must be the executable itself (an ELF file), not a link or a launcher.
# opencode's configuration must not be writable by the workload user, or
# opencode would install its plugin package from the npm registry there.
docker run --rm --network none --entrypoint /bin/sh "$ref" -c '
	test -f /usr/local/bin/opencode && test ! -L /usr/local/bin/opencode &&
	[ "$(head -c 4 /usr/local/bin/opencode | od -An -c | tr -d " ")" = "177ELF" ] &&
	! test -w /opt/opencode/config/opencode && ! test -w /opt/opencode/config/opencode/opencode.json &&
	test -f /opt/opencode/config/opencode/.gitignore' ||
	die "/usr/local/bin/opencode is not a regular ELF file, or opencode's configuration is writable, in the image"
reported="$(docker run --rm --network none -e HOME=/tmp/h -e XDG_CONFIG_HOME=/opt/opencode/config \
	--entrypoint /usr/local/bin/opencode "$ref" --version)"
[[ "$reported" == "$oc_version" ]] || die "opencode in the image reports version ${reported}, expected ${oc_version}"
binary_sha="$(docker run --rm --network none --entrypoint /usr/bin/sha256sum "$ref" /usr/local/bin/opencode | awk '{print $1}')"
# The service's own tests, in the image without a network, against a fake
# OpenRouter (no model is called): settings refused at start, request
# refusals, what opencode sends, failure and time limits, the task checks,
# egress failure reports.
log "testing server.mjs in the image (tests/e2e-local/opencode_agent_test.mjs, no network)"
tls="$(mktemp -d "${VOS_BUILD_DIR}/opencode-test-tls.XXXXXX")"
trap 'rm -rf "$tls"' EXIT
"${VOS_REPO_ROOT}/tests/e2e-local/opencode_test_tls.sh" "$tls"
docker run --rm --network none --add-host openrouter.ai:127.0.0.1 \
	-v "${tls}:/test/tls:ro" \
	-v "${VOS_REPO_ROOT}/tests/e2e-local/opencode_agent_test.mjs:/test/opencode_agent_test.mjs:ro" \
	--entrypoint /usr/local/bin/node "$ref" /test/opencode_agent_test.mjs >&2 ||
	die "server.mjs failed its tests in the image (tests/e2e-local/opencode_agent_test.mjs)"

jq -n \
	--arg ref "$ref" \
	--arg id "$image_id" \
	--arg tar "images/opencode-agent-vos1.tar" \
	--arg sha "$(sha256_of "$tar")" \
	--argjson size "$size" \
	--arg base "$(sed -n 's/^FROM \([^ ]*\)$/\1/p' "${ctx}/Dockerfile" | tail -1)" \
	--arg package "$package" \
	--arg version "$oc_version" \
	--arg lock "$(sha256_of "${ctx}/package-lock.json")" \
	--arg binary "$binary_sha" \
	--arg built_at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
	'{version: 1, image: $ref, image_id: $id, base_image: $base,
	  opencode: {package: $package, version: $version, package_lock_sha256: $lock,
	             path: "/usr/local/bin/opencode", sha256: $binary},
	  tar: {path: $tar, sha256: $sha, size: $size}, built_at: $built_at}' \
	>"${VOS_OUT_DIR}/opencode-agent-artifacts.json"

log "wrote ${VOS_OUT_DIR}/opencode-agent-artifacts.json"
echo "$(sha256_of "$tar")  images/opencode-agent-vos1.tar"
echo "${image_id}  ${ref}"
