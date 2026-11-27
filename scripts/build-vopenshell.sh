#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Builds the vopenshell binaries in the trixie builder container (glibc
# 2.41, libtss2 4.1, matching the appliance) and records their SHA-256 in
# out/vopenshell-artifacts.json. The CLI embeds the source digest (and the
# git commit when the sources are committed) as its producer identity:
#
#   out/vopenshell/vopenshell-attestd   features tpm,snp,tdx (shipped in the
#                                       gcp-snp and the gcp-tdx image)
#   out/vopenshell/vopenshell-guest     endpoint + controller (shipped in the image)
#   out/vopenshell/vopenshell           CLI (runs off-CVM; not shipped)
#
# The repository is mounted read-only; the cargo target directory is
# $VOS_TARGET_DIR/trixie (default ~/.cache/vos-target/image/trixie).
#
# Usage: scripts/build-vopenshell.sh [--allow-partial] [--debug]
#   --allow-partial  keep going when a binary fails to build, copy what
#                    built, and exit 1 at the end (useful while crates are
#                    still being written).
#   --debug          debug profile instead of release (faster; not for images:
#                    scripts/build-image.sh refuses it, and with
#                    --allow-missing-vopenshell marks the image incomplete).

set -euo pipefail

# shellcheck source=scripts/lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"

allow_partial=0
profile=release
for arg in "$@"; do
	case "$arg" in
		--allow-partial) allow_partial=1 ;;
		--debug) profile=debug ;;
		-h | --help)
			sed -n '2,/^set -euo/p' "${BASH_SOURCE[0]}" | sed -e '$d' -e 's/^# \{0,1\}//'
			exit 0
			;;
		*) die "unknown argument: $arg" ;;
	esac
done

require_cmd docker jq sha256sum
VOS_TARGET_DIR="${VOS_TARGET_DIR:-${HOME}/.cache/vos-target/image}"
check_not_tmp "$VOS_BUILD_DIR" "$VOS_OUT_DIR" "$VOS_TARGET_DIR"
target="${VOS_TARGET_DIR}/trixie"
mkdir -p "$VOS_OUT_DIR/vopenshell"

profile_flag=(--release)
[[ "$profile" == debug ]] && profile_flag=()

# Source digest: a hash of the source inputs (the workspace manifests, the
# toolchain pin, the crates and the vendored third-party sources), so it is
# meaningful with or without a git commit. The builder image and attestd's
# features, which also shape the binaries, are recorded in their own fields.
# Computed before the build: the CLI embeds it with the commit (producer
# identity of attestation reports, docs/reference/attestation-report.md).
source_digest="$(
	cd "$VOS_REPO_ROOT" &&
		find Cargo.toml Cargo.lock rust-toolchain.toml crates third_party -type f \
			-not -path '*/target/*' -print0 |
		LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | awk '{print $1}'
)"
git_head="$(git -C "$VOS_REPO_ROOT" rev-parse --verify --quiet HEAD || echo none)"
# The CLI records the commit only if the working tree has no changes to the
# sources the digest covers; otherwise only the digest identifies them.
cli_env="VOS_SOURCE_DIGEST=${source_digest}"
if [[ "$git_head" =~ ^[0-9a-f]{40}$ ]] &&
	git -C "$VOS_REPO_ROOT" diff --quiet HEAD -- Cargo.toml Cargo.lock rust-toolchain.toml crates third_party 2>/dev/null &&
	[[ -z "$(git -C "$VOS_REPO_ROOT" ls-files --others --exclude-standard -- crates third_party)" ]]; then
	cli_env+=" VOS_GIT_HEAD=${git_head}"
else
	warn "uncommitted source changes: the CLI records no commit, only the source digest"
fi

# attestd's cargo features: one binary for both platforms (gcp-snp: tpm and
# snp; gcp-tdx: tpm and tdx). out/vopenshell-artifacts.json records them.
attestd_features="tpm,snp,tdx"

# name|cargo args|environment of the build (VOS_BUILDER_ENV)
builds=(
	"vopenshell-attestd|-p vopenshell-attestd --bin vopenshell-attestd --features ${attestd_features}|"
	"vopenshell-guest|-p vopenshell-guest --bin vopenshell-guest|"
	"vopenshell|-p vopenshell-cli --bin vopenshell|${cli_env}"
)

built=()
failed=()
for entry in "${builds[@]}"; do
	name="${entry%%|*}"
	rest="${entry#*|}"
	read -r -a cargo_args <<<"${rest%%|*}"
	build_env="${rest#*|}"
	log "building ${name} (${profile})"
	if VOS_SRC_MODE=ro VOS_BUILDER_ENV="$build_env" run_in_builder "$VOS_REPO_ROOT" "$target" \
		cargo build --locked "${profile_flag[@]}" "${cargo_args[@]}" >&2; then
		install -m 0755 "${target}/${profile}/${name}" "$VOS_OUT_DIR/vopenshell/${name}"
		built+=("$name")
	else
		failed+=("$name")
		# Never leave a stale binary from an earlier build next to fresh ones.
		rm -f "$VOS_OUT_DIR/vopenshell/${name}"
		[[ "$allow_partial" == 1 ]] || die "${name} failed to build (use --allow-partial to continue)"
		warn "${name} failed to build; continuing"
	fi
done

if ((${#built[@]} > 0)); then
	log "checking glibc floor and shared libraries"
	elfs=()
	for name in "${built[@]}"; do elfs+=("/target/${profile}/${name}"); done
	VOS_SRC_MODE=ro run_in_builder "$VOS_REPO_ROOT" "$target" bash /vos-scripts/lib/check-elf.sh 2.41 "${elfs[@]}" >&2
fi

files_json="{}"
for name in "${built[@]}"; do
	p="$VOS_OUT_DIR/vopenshell/${name}"
	files_json="$(jq --arg n "$name" --arg path "vopenshell/${name}" \
		--arg sha "$(sha256_of "$p")" --argjson size "$(size_of "$p")" \
		'. + {($n): {path: $path, sha256: $sha, size: $size}}' <<<"$files_json")"
done

jq -n \
	--arg profile "$profile" \
	--arg git_head "$git_head" \
	--arg source_digest "$source_digest" \
	--arg builder "$(builder_image_tag)" \
	--arg built_at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
	--arg attestd_features "$attestd_features" \
	--argjson files "$files_json" \
	--argjson failed "$(printf '%s\n' "${failed[@]}" | jq -R 'select(length > 0)' | jq -s .)" \
	'{
		version: 1,
		profile: $profile,
		git_head: $git_head,
		source_digest: $source_digest,
		attestd_features: ($attestd_features | split(",")),
		builder_image: $builder,
		built_at: $built_at,
		files: $files,
		failed: $failed
	}' >"$VOS_OUT_DIR/vopenshell-artifacts.json"

log "wrote $VOS_OUT_DIR/vopenshell-artifacts.json"
jq -r '.files | to_entries[] | "\(.value.sha256)  \(.value.path)"' "$VOS_OUT_DIR/vopenshell-artifacts.json"
if ((${#failed[@]} > 0)); then
	warn "failed: ${failed[*]}"
	exit 1
fi
