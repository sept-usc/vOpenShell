#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Builds the upstream OpenShell artifacts the gcp-snp appliance runs, at the
# pinned commit, and records their SHA-256 in out/openshell-artifacts.json:
#
#   out/openshell/openshell-gateway      gateway + in-process Docker driver
#                                        (glibc, trixie; links libz3.so.4)
#   out/openshell/openshell              CLI (glibc, trixie)
#   out/openshell/openshell-supervisor   supervisor binary (glibc 2.28 floor)
#   out/openshell/openshell-sandbox      sandbox runtime (static musl)
#   out/images/openshell-supervisor-vos1.tar   docker save of openshell/supervisor:vos1
#   out/images/openshell-sandbox-vos1.tar      docker save of openshell/sandbox:vos1
#
# How (see scripts/README.md for the reasoning):
# 1. Clone the upstream source ($OPENSHELL_SOURCE if set, otherwise a clone
#    of github.com/NVIDIA/OpenShell made once under $VOS_BUILD_DIR) into
#    $VOS_BUILD_DIR/openshell-src and check out the pinned commit. The clone
#    keeps .git, so OpenShell's build script derives the same version string
#    as an upstream build. The source checkout itself is never written. Then
#    apply vOpenShell's patches to upstream, third_party/openshell-patches/
#    *.patch in name order (git apply; any that does not apply exactly
#    stops the build), and record their names and SHA-256.
# 2. Compile every binary in the trixie builder container
#    (scripts/lib/openshell-build-inner.sh): gateway and CLI natively, the
#    supervisor and sandbox with zig + cargo-zigbuild exactly as upstream's
#    stage-prebuilt-binaries.sh does, telemetry compiled out.
# 3. Stage the supervisor and sandbox binaries where upstream expects them
#    and build the images with upstream's own tasks/scripts/docker-build-image.sh
#    and Dockerfiles (IMAGE_TAG=vos1, PREBUILT_AUTO_STAGE=0) on the host's
#    BuildKit, with their Dockerfile frontend pinned by digest
#    (OPENSHELL_DOCKERFILE_FRONTEND in lib/common.sh, passed as
#    BUILDKIT_SYNTAX), then docker save.
# 4. Record their SHA-256 in out/openshell-artifacts.json. The old record is
#    removed before anything in out/ changes, so a failed run leaves no
#    record that names other files.
#
# Usage: scripts/build-openshell.sh [--skip-compile]
#   --skip-compile  reuse the binaries already in the target directory.

set -euo pipefail

# shellcheck source=scripts/lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"
# shellcheck source=scripts/lib/build-checks.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/build-checks.sh"

skip_compile=0
for arg in "$@"; do
	case "$arg" in
		--skip-compile) skip_compile=1 ;;
		-h | --help)
			sed -n '2,/^set -euo/p' "${BASH_SOURCE[0]}" | sed -e '$d' -e 's/^# \{0,1\}//'
			exit 0
			;;
		*) die "unknown argument: $arg" ;;
	esac
done

require_cmd docker git jq sha256sum
check_not_tmp "$VOS_BUILD_DIR" "$VOS_OUT_DIR"

src="${VOS_BUILD_DIR}/openshell-src"
target="${VOS_BUILD_DIR}/openshell-target"
mkdir -p "$VOS_BUILD_DIR" "$VOS_OUT_DIR/openshell" "$VOS_OUT_DIR/images"

# --- 1. pinned source -------------------------------------------------------
ensure_openshell_build_clone "$src"
patches_json="[]"
for patch in "${VOS_REPO_ROOT}"/third_party/openshell-patches/*.patch; do
	[[ -e "$patch" ]] || continue
	log "applying $(basename "$patch") to OpenShell ${OPENSHELL_COMMIT:0:12}"
	git -C "$src" apply --whitespace=error-all "$patch" || die "$(basename "$patch") does not apply to OpenShell ${OPENSHELL_COMMIT}"
	patches_json="$(jq -c --arg n "$(basename "$patch")" --arg h "$(sha256_of "$patch")" '. + [{name: $n, sha256: $h}]' <<<"$patches_json")"
done
commit_time="$(git -C "$src" log -1 --format=%ct HEAD)"
for component in supervisor sandbox; do
	p="$(dockerfile_syntax_problem "${src}/deploy/docker/Dockerfile.${component}")" || die "$p"
done

# --- 2. compile -----------------------------------------------------------------
if [[ "$skip_compile" == 0 ]]; then
	log "compiling OpenShell ${OPENSHELL_COMMIT:0:12} in the builder container (jobs: $(vos_jobs))"
	run_in_builder "$src" "$target" bash /vos-scripts/lib/openshell-build-inner.sh
fi

gateway_bin="${target}/gnu-native/release/openshell-gateway"
cli_bin="${target}/gnu-native/release/openshell"
supervisor_bin="${target}/zig-gnu/x86_64-unknown-linux-gnu/release/openshell-supervisor"
sandbox_bin="${target}/zig-musl/x86_64-unknown-linux-musl/release/openshell-sandbox"
for f in "$gateway_bin" "$cli_bin" "$supervisor_bin" "$sandbox_bin"; do
	[[ -x "$f" ]] || die "missing build output: $f"
done

# The record goes first: from here on, out/ holds files it does not
# describe until step 4 writes it again.
rm -f "$VOS_OUT_DIR/openshell-artifacts.json"
install -m 0755 "$gateway_bin" "$VOS_OUT_DIR/openshell/openshell-gateway"
install -m 0755 "$cli_bin" "$VOS_OUT_DIR/openshell/openshell"
install -m 0755 "$supervisor_bin" "$VOS_OUT_DIR/openshell/openshell-supervisor"
install -m 0755 "$sandbox_bin" "$VOS_OUT_DIR/openshell/openshell-sandbox"

# --- 3. runtime images, the upstream way ------------------------------------
stage="${src}/deploy/docker/.build/prebuilt-binaries/amd64"
mkdir -p "$stage"
install -m 0755 "$supervisor_bin" "${stage}/openshell-supervisor"
install -m 0755 "$sandbox_bin" "${stage}/openshell-sandbox"

for component in supervisor sandbox; do
	log "docker image openshell/${component}:vos1 (upstream docker-build-image.sh)"
	built_tar="${VOS_BUILD_DIR}/openshell-${component}-vos1.buildx.tar"
	rm -f "$built_tar"
	(
		cd "$src"
		# SOURCE_DATE_EPOCH pins the image config timestamp to the commit time;
		# rewrite-timestamp clamps file mtimes in the layers to it, so a
		# rebuild of the same binaries gives the same image ID. The docker
		# driver cannot rewrite timestamps while unpacking into the image
		# store, so buildx exports a tar that is then loaded. BUILDKIT_SYNTAX
		# replaces the Dockerfile's `# syntax=` tag with the pinned frontend.
		CONTAINER_ENGINE=docker IMAGE_TAG=vos1 PREBUILT_AUTO_STAGE=0 \
			DOCKER_PLATFORM=linux/amd64 \
			DOCKER_OUTPUT="type=docker,dest=${built_tar},rewrite-timestamp=true" \
			bash tasks/scripts/docker-build-image.sh "$component" \
			--build-arg "SOURCE_DATE_EPOCH=${commit_time}" \
			--build-arg "BUILDKIT_SYNTAX=${OPENSHELL_DOCKERFILE_FRONTEND}"
	) >&2
	docker load --quiet --input "$built_tar" >&2
done

declare -A image_ids
for component in supervisor sandbox; do
	ref="openshell/${component}:vos1"
	tar="$VOS_OUT_DIR/images/openshell-${component}-vos1.tar"
	image_ids[$component]="$(docker_image_id "$ref")"
	log "docker save ${ref} -> ${tar}"
	rm -f "$tar"
	docker save --platform linux/amd64 -o "$tar" "$ref"
done

# --- 4. record ---------------------------------------------------------------------
gateway_version="$("$VOS_OUT_DIR/openshell/openshell-gateway" --version 2>/dev/null || true)"
cli_version="$("$VOS_OUT_DIR/openshell/openshell" --version 2>/dev/null || true)"
# The host's Docker Engine and the BuildKit that built the images (the
# builder upstream's script used: DOCKER_BUILDER, else the current one) are
# not pinned; their versions are recorded.
docker_engine="$(docker version --format '{{.Server.Version}}' 2>/dev/null || echo unknown)"
buildkit="$(docker buildx inspect ${DOCKER_BUILDER:+"$DOCKER_BUILDER"} 2>/dev/null |
	sed -n 's/^BuildKit version: *//p' | head -n 1 || true)"

file_entry() {
	# file_entry <name> <path relative to out> <note>
	local p="$VOS_OUT_DIR/$2"
	jq -n --arg name "$1" --arg path "$2" --arg sha "$(sha256_of "$p")" \
		--argjson size "$(size_of "$p")" --arg note "$3" \
		'{($name): {path: $path, sha256: $sha, size: $size, note: $note}}'
}

{
	file_entry openshell-gateway openshell/openshell-gateway \
		"--no-default-features --features defaults-without-telemetry; glibc 2.41 (trixie); needs libz3-4"
	file_entry openshell openshell/openshell "CLI; glibc 2.41 (trixie)"
	file_entry openshell-supervisor openshell/openshell-supervisor \
		"--no-default-features --features defaults-without-telemetry; zigbuild glibc 2.28 floor"
	file_entry openshell-sandbox openshell/openshell-sandbox "zigbuild x86_64-unknown-linux-musl, static"
	file_entry openshell-supervisor-image images/openshell-supervisor-vos1.tar "docker save ${SUPERVISOR_IMAGE}"
	file_entry openshell-sandbox-image images/openshell-sandbox-vos1.tar "docker save ${SANDBOX_IMAGE}"
} | jq -s 'add' >"${VOS_BUILD_DIR}/openshell-files.json"

jq -n \
	--arg commit "$OPENSHELL_COMMIT" \
	--arg describe "$(git -C "$src" describe --tags --long --always HEAD)" \
	--arg gateway_version "$gateway_version" \
	--arg cli_version "$cli_version" \
	--arg builder "$(builder_image_tag)" \
	--arg builder_base "$(sed -n 's/^ARG BASE_IMAGE=//p' "${VOS_BUILDER_DIR}/Containerfile")" \
	--arg built_at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
	--arg frontend "$OPENSHELL_DOCKERFILE_FRONTEND" \
	--arg docker_engine "$docker_engine" \
	--arg buildkit "${buildkit:-unknown}" \
	--arg sup_ref "$SUPERVISOR_IMAGE" --arg sup_id "${image_ids[supervisor]}" \
	--arg sbx_ref "$SANDBOX_IMAGE" --arg sbx_id "${image_ids[sandbox]}" \
	--slurpfile files "${VOS_BUILD_DIR}/openshell-files.json" \
	--argjson patches "$patches_json" \
	'{
		version: 1,
		openshell_commit: $commit,
		openshell_patches: $patches,
		git_describe: $describe,
		gateway_version: $gateway_version,
		cli_version: $cli_version,
		builder_image: $builder,
		builder_base_image: $builder_base,
		built_at: $built_at,
		dockerfile_frontend: $frontend,
		docker_engine: $docker_engine,
		buildkit: $buildkit,
		files: $files[0],
		images: {
			($sup_ref): {image_id: $sup_id, tar: "images/openshell-supervisor-vos1.tar"},
			($sbx_ref): {image_id: $sbx_id, tar: "images/openshell-sandbox-vos1.tar"}
		}
	}' >"$VOS_OUT_DIR/openshell-artifacts.json"

log "wrote $VOS_OUT_DIR/openshell-artifacts.json"
jq -r '.files | to_entries[] | "\(.value.sha256)  \(.value.path)"' "$VOS_OUT_DIR/openshell-artifacts.json"
jq -r '.images | to_entries[] | "\(.value.image_id)  \(.key)"' "$VOS_OUT_DIR/openshell-artifacts.json"
