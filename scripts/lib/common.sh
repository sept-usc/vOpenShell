# SPDX-License-Identifier: Apache-2.0
#
# Shared helpers for the build scripts. Source it; do not execute it.
#
# Environment (all optional):
#   VOS_BUILD_DIR     work directory (default ~/.cache/vos-build; never /tmp)
#   VOS_OUT_DIR       artifact directory (default <repo>/out)
#   VOS_JOBS          cargo build jobs (default: half the CPUs, at least 2)
#   OPENSHELL_SOURCE  a local OpenShell git checkout that contains the pinned
#                     commit (only read); default: clone OPENSHELL_REMOTE
#   OPENSHELL_REMOTE  upstream URL (default https://github.com/NVIDIA/OpenShell.git)
#   VOS_PLATFORM      the platform an image is built or booted for, gcp-snp
#                     (default) or gcp-tdx; a script's --platform overrides it
#                     (scripts/build-image.sh, scripts/boot-test-qemu.sh)

# shellcheck shell=bash
# Settings defined here are used by the scripts that source this file.
# shellcheck disable=SC2034

VOS_REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VOS_BUILD_DIR="${VOS_BUILD_DIR:-${HOME}/.cache/vos-build}"
VOS_OUT_DIR="${VOS_OUT_DIR:-${VOS_REPO_ROOT}/out}"
VOS_STATE_DIR="${VOS_STATE_DIR:-${HOME}/.local/state/vopenshell}"

# Upstream OpenShell: the pinned commit (design section 0) and where its
# source comes from. OPENSHELL_SOURCE may name any local git checkout that
# contains the commit (it is only read); when it is unset, the scripts clone
# OPENSHELL_REMOTE into $VOS_BUILD_DIR/openshell-upstream on first use (see
# ensure_openshell_source).
OPENSHELL_COMMIT="8719fc9f37a93dd96435cf6753ae53c8ee8809e6"
OPENSHELL_REMOTE="${OPENSHELL_REMOTE:-https://github.com/NVIDIA/OpenShell.git}"
OPENSHELL_SOURCE="${OPENSHELL_SOURCE:-}"

# The Dockerfile frontend of upstream's runtime image Dockerfiles: their
# first line, `# syntax=docker/dockerfile:1.4`, names it by a tag, which
# BuildKit would resolve on Docker Hub. scripts/build-openshell.sh passes
# OPENSHELL_DOCKERFILE_FRONTEND, that tag pinned by the digest it had on
# 2026-10-12 (`docker buildx imagetools inspect docker/dockerfile:1.4`), as
# the build argument BUILDKIT_SYNTAX, which BuildKit uses instead of the
# line. It refuses Dockerfiles whose first line names another frontend.
OPENSHELL_DOCKERFILE_SYNTAX="docker/dockerfile:1.4"
OPENSHELL_DOCKERFILE_FRONTEND="${OPENSHELL_DOCKERFILE_SYNTAX}@sha256:9ba7531bd80fb0a858632727cf7a112fbfd19b17e94c4e84ced81e24ef1a0dbc"

# Immutable local tags for the runtime images (never :dev or :latest, which
# the Docker driver re-pulls).
SUPERVISOR_IMAGE="openshell/supervisor:vos1"
SANDBOX_IMAGE="openshell/sandbox:vos1"

VOS_BUILDER_DIR="${VOS_REPO_ROOT}/scripts/builder"

log() { printf '==> %s\n' "$*" >&2; }
warn() { printf 'warning: %s\n' "$*" >&2; }
die() {
	printf 'error: %s\n' "$*" >&2
	exit 1
}

require_cmd() {
	local c
	for c in "$@"; do
		command -v "$c" >/dev/null 2>&1 || die "required command not found: $c"
		[[ "$c" != docker ]] || check_docker
	done
}

# check_docker: once per script, a reachable Docker daemon, the buildx
# plugin and the containerd image store, and a warning below Engine 29, the
# version the builds are tested with (platform-specific image exports and
# timestamp rewriting); otherwise they fail later, and less clearly.
#
# The image store matters for image IDs: the appliance's dockerd uses the
# containerd store (features.containerd-snapshotter in its daemon.json),
# where an image ID is the manifest's digest. The classic store (overlay2)
# names the same image by its config digest, so IDs recorded on such a host
# match neither the appliance nor the local test's checks.
check_docker() {
	[[ -z "${VOS_DOCKER_CHECKED:-}" ]] || return 0
	VOS_DOCKER_CHECKED=1
	local v major store
	v="$(docker version --format '{{.Server.Version}}' 2>/dev/null)" ||
		die "cannot reach the Docker daemon: is it running, and may your user use it (the docker group)?"
	major="${v%%.*}"
	if [[ "$major" =~ ^[0-9]+$ ]] && ((major < 29)); then
		warn "Docker Engine $v is older than 29, the version these scripts are tested with; a build may fail or give other image IDs"
	fi
	docker buildx version >/dev/null 2>&1 ||
		die "the docker buildx plugin is missing (the builds use docker buildx build)"
	store="$(docker info --format '{{.Driver}} {{json .DriverStatus}}' 2>/dev/null || true)"
	[[ "$store" == *io.containerd.snapshotter* ]] ||
		die "Docker uses the classic image store (${store%% *}), which gives other image IDs than the appliance; enable the containerd image store: add {\"features\": {\"containerd-snapshotter\": true}} to /etc/docker/daemon.json and restart Docker (images of the classic store are then hidden; https://docs.docker.com/engine/storage/containerd/)"
}

# require_python_311 WHAT: Python 3.11 or newer, for the steps that read
# TOML with the standard library's tomllib.
require_python_311() {
	python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null ||
		die "$1 needs Python 3.11 or newer (tomllib); found $(python3 --version 2>&1)"
}

# Refuses work directories on /tmp (a small tmpfs on the build host).
check_not_tmp() {
	local p
	for p in "$@"; do
		case "$(realpath -m "$p")" in
			/tmp | /tmp/*) die "refusing to use $p: build and output directories must not be on /tmp" ;;
		esac
	done
}

sha256_of() {
	sha256sum "$1" | awk '{print $1}'
}

# ensure_openshell_source: sets OPENSHELL_SOURCE to a git checkout that
# contains OPENSHELL_COMMIT. A caller-provided OPENSHELL_SOURCE must already
# contain it (it is never fetched into or written). Otherwise the upstream
# repository is cloned once into $VOS_BUILD_DIR/openshell-upstream and its
# working tree is checked out at the pinned commit, so files such as
# providers/ are the pinned ones.
ensure_openshell_source() {
	if [[ -n "${OPENSHELL_SOURCE:-}" ]]; then
		[[ -d "${OPENSHELL_SOURCE}/.git" ]] || die "OPENSHELL_SOURCE=${OPENSHELL_SOURCE} is not a git checkout"
		git -C "$OPENSHELL_SOURCE" cat-file -e "${OPENSHELL_COMMIT}^{commit}" 2>/dev/null ||
			die "commit ${OPENSHELL_COMMIT} is not in OPENSHELL_SOURCE=${OPENSHELL_SOURCE}; fetch it there or unset OPENSHELL_SOURCE"
		return
	fi
	require_cmd git
	local dir="${VOS_BUILD_DIR}/openshell-upstream"
	if [[ ! -d "${dir}/.git" ]]; then
		log "cloning ${OPENSHELL_REMOTE} -> ${dir} (once)"
		mkdir -p "$VOS_BUILD_DIR"
		git clone --quiet --no-checkout "$OPENSHELL_REMOTE" "$dir"
	fi
	if ! git -C "$dir" cat-file -e "${OPENSHELL_COMMIT}^{commit}" 2>/dev/null; then
		log "fetching ${OPENSHELL_COMMIT:0:12} from ${OPENSHELL_REMOTE}"
		git -C "$dir" fetch --quiet origin "$OPENSHELL_COMMIT" 2>/dev/null ||
			git -C "$dir" fetch --quiet origin
	fi
	git -C "$dir" cat-file -e "${OPENSHELL_COMMIT}^{commit}" 2>/dev/null ||
		die "commit ${OPENSHELL_COMMIT} not found in ${OPENSHELL_REMOTE}"
	git -C "$dir" -c advice.detachedHead=false checkout --quiet --force --detach "$OPENSHELL_COMMIT"
	OPENSHELL_SOURCE="$dir"
}

# ensure_openshell_build_clone <dir>: a private clone of OPENSHELL_SOURCE at
# OPENSHELL_COMMIT for building (the source checkout itself is never
# written). The clone keeps .git, so OpenShell's build script derives the
# same version string as an upstream build. Fails on local changes to
# tracked files; untracked build outputs under deploy/docker/.build and
# .cache are allowed.
ensure_openshell_build_clone() {
	local src="$1"
	# A clone that already has the commit needs no source checkout.
	if ! git -C "$src" cat-file -e "${OPENSHELL_COMMIT}^{commit}" 2>/dev/null; then
		ensure_openshell_source
		if [[ ! -d "${src}/.git" ]]; then
			log "cloning ${OPENSHELL_SOURCE} -> ${src}"
			git clone --quiet --no-hardlinks --no-checkout "$OPENSHELL_SOURCE" "$src"
		fi
		if ! git -C "$src" cat-file -e "${OPENSHELL_COMMIT}^{commit}" 2>/dev/null; then
			git -C "$src" fetch --quiet "$OPENSHELL_SOURCE" "$OPENSHELL_COMMIT" 2>/dev/null ||
				git -C "$src" fetch --quiet "$OPENSHELL_SOURCE" "+refs/heads/*:refs/remotes/origin/*"
		fi
	fi
	# Always force the checkout: it also repopulates a --no-checkout clone
	# and undoes any edit to tracked files. Untracked build outputs are kept.
	git -C "$src" -c advice.detachedHead=false checkout --quiet --force --detach "$OPENSHELL_COMMIT"
	[[ "$(git -C "$src" rev-parse HEAD)" == "$OPENSHELL_COMMIT" ]] || die "clone is not at ${OPENSHELL_COMMIT}"
	local dirty
	dirty="$(git -C "$src" status --porcelain --untracked-files=all -- . ':(exclude)deploy/docker/.build' ':(exclude).cache')"
	[[ -z "$dirty" ]] || die "build clone ${src} has local changes:
${dirty}"
}

size_of() {
	stat -c %s "$1"
}

vos_jobs() {
	if [[ -n "${VOS_JOBS:-}" ]]; then
		echo "$VOS_JOBS"
		return
	fi
	local n
	n="$(nproc)"
	n=$((n / 2))
	((n < 2)) && n=2
	echo "$n"
}

# Tag of the builder image: content-addressed by its Containerfile, so a pin
# bump produces a new tag and never reuses a stale image.
builder_image_tag() {
	local h
	h="$(sha256_of "${VOS_BUILDER_DIR}/Containerfile")"
	echo "vopenshell/builder:${h:0:16}"
}

ensure_builder_image() {
	local tag
	tag="$(builder_image_tag)"
	if ! docker image inspect "$tag" >/dev/null 2>&1; then
		log "building builder image $tag"
		docker build --pull=false -t "$tag" -f "${VOS_BUILDER_DIR}/Containerfile" "${VOS_BUILDER_DIR}" >&2
	fi
	echo "$tag"
}

# run_in_builder <src-dir> <target-dir> <command...>
# Runs a command in the builder image as the invoking user, with the source
# at /src, the cargo target directory at /target, a persistent cargo home and
# this repository's scripts/ read-only at /vos-scripts. VOS_SRC_MODE=ro mounts
# the source read-only. VOS_BUILDER_ENV, a space-separated list of NAME=VALUE
# pairs (values without spaces), sets extra environment variables in the
# container.
run_in_builder() {
	local src="$1" target="$2"
	shift 2
	local tag kv
	local env_args=() kvs=()
	read -r -a kvs <<<"${VOS_BUILDER_ENV:-}"
	for kv in "${kvs[@]}"; do
		[[ "$kv" =~ ^[A-Z_][A-Z0-9_]*=[^[:space:]]*$ ]] || die "bad VOS_BUILDER_ENV entry: $kv"
		env_args+=(-e "$kv")
	done
	tag="$(ensure_builder_image)"
	mkdir -p "${VOS_BUILD_DIR}/cargo-home" "${VOS_BUILD_DIR}/home" "$target"
	docker run --rm \
		"${env_args[@]}" \
		--user "$(id -u):$(id -g)" \
		--network host \
		-e HOME=/home/builder \
		-e CARGO_HOME=/cargo-home \
		-e CARGO_TARGET_DIR=/target \
		-e CARGO_INCREMENTAL=0 \
		-e CARGO_BUILD_JOBS="$(vos_jobs)" \
		-e RUSTUP_TOOLCHAIN=1.95.0 \
		-e ZIG=/usr/local/bin/zig \
		-e ZIG_GLOBAL_CACHE_DIR=/home/builder/.cache/zig \
		-v "${src}:/src${VOS_SRC_MODE:+:${VOS_SRC_MODE}}" \
		-v "${target}:/target" \
		-v "${VOS_BUILD_DIR}/cargo-home:/cargo-home" \
		-v "${VOS_BUILD_DIR}/home:/home/builder" \
		-v "${VOS_REPO_ROOT}/scripts:/vos-scripts:ro" \
		-w /src \
		"$tag" "$@"
}

# docker_image_id <ref>: the local immutable image ID.
docker_image_id() {
	docker image inspect --format '{{.Id}}' "$1"
}

# The appliance's shared base: the mkosi configuration, the root file
# system, the mkosi container and pins.env. It serves every platform and
# stays at platforms/gcp-snp/appliance, where scripts/test-nftables.sh reads
# its firewall. Another platform adds an overlay,
# platforms/<platform>/appliance/rootfs, that scripts/build-image.sh copies
# over the base (vos_platform_overlay).
VOS_APPLIANCE_DIR="${VOS_REPO_ROOT}/platforms/gcp-snp/appliance"

# vos_platform_short PLATFORM: the short name of a platform (snp, tdx), used
# in image names (vos-<short>-<variant>-<12 hex>); dies for an unknown one.
vos_platform_short() {
	case "$1" in
		gcp-snp) echo snp ;;
		gcp-tdx) echo tdx ;;
		*) die "unknown platform '$1' (gcp-snp or gcp-tdx)" ;;
	esac
}

# vos_platform_overlay PLATFORM: the platform's rootfs overlay directory, or
# nothing for gcp-snp, whose files are the base itself.
vos_platform_overlay() {
	vos_platform_short "$1" >/dev/null
	[[ "$1" == gcp-snp ]] || echo "${VOS_REPO_ROOT}/platforms/$1/appliance/rootfs"
}

# Tag of the pinned mkosi container, content-addressed like the builder.
mkosi_image_tag() {
	local h
	h="$(sha256_of "${VOS_APPLIANCE_DIR}/container/Containerfile")"
	echo "vopenshell/mkosi:${h:0:16}"
}

ensure_mkosi_image() {
	local tag
	tag="$(mkosi_image_tag)"
	if ! docker image inspect "$tag" >/dev/null 2>&1; then
		log "building mkosi container $tag"
		docker build --pull=false -t "$tag" -f "${VOS_APPLIANCE_DIR}/container/Containerfile" \
			"${VOS_APPLIANCE_DIR}/container" >&2
	fi
	echo "$tag"
}
