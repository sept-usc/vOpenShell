#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Builds the measured appliance image for one platform, gcp-snp (default)
# or gcp-tdx, with mkosi in a privileged Docker container
# (platforms/gcp-snp/appliance/container/Containerfile), the same approach as
# AgentLockbox's containerized mkosi.
#
# Both platforms share the appliance in platforms/gcp-snp/appliance (mkosi
# configuration, root file system, pins). gcp-tdx copies its overlay,
# platforms/gcp-tdx/appliance/rootfs (attestd's --platform gce-tdx and the
# configfs mount), over the shared root. /etc/vopenshell/platform names the
# platform in the image; mkosi.postinst.chroot reads it to check the
# kernel options the platform needs.
#
# Inputs (build them first):
#   out/openshell/{openshell-gateway,openshell}, out/images/openshell-*-vos1.tar,
#   out/openshell-artifacts.json          scripts/build-openshell.sh (for the
#                                         pinned commit and Dockerfile
#                                         frontend, with exactly the patches
#                                         of third_party/openshell-patches)
#   out/vopenshell/{vopenshell-attestd,vopenshell-guest},
#   out/vopenshell-artifacts.json         scripts/build-vopenshell.sh (a
#                                         release build; attestd with the
#                                         features tpm and snp, or tpm and
#                                         tdx for gcp-tdx)
#   Each of these files is hashed once staged and must be the file its
#   artifacts file records, and each image tar must hold the image ID
#   recorded for it (scripts/lib/build-checks.sh); build-info.json records
#   the hashes of the staged files.
#   providers/*.yaml at the pinned OpenShell commit (upstream's provider
#   profiles), read from the git objects of the build clone
#   ~/.cache/vos-build/openshell-src that build-openshell.sh makes
#   the static Docker bundle pinned in platforms/gcp-snp/appliance/pins.env
#   (downloaded to ~/.cache/vos-build/downloads and checked by SHA-256).
#   gcp-tdx only, for release.json (not in the image):
#   platforms/gcp-tdx/pins.env            TDX_FIRMWARE_SHA384, the Google
#                                         TDVF binary the release targets
#   platforms/gcp-tdx/firmware.json       the reviewed MRTD and CFV digest
#                                         of the pinned binary, its one
#                                         entry
#   platforms/gcp-tdx/rtmr0-hosts.json    reviewed host inputs of RTMR0
#                                         per machine type
#   (scripts/lib/build-checks.sh tdx_firmware_problem and tdx_hosts_problem
#   check them before anything is built).
# No key: nothing is signed. The UKI is admitted by its Authenticode hash in
# the Secure Boot db (platforms/gcp-snp/appliance/secureboot/README.md), and
# the root hash is not signed.
#
# Output: out/<platform>/<variant>/
#   disk.raw        GPT disk (ESP with the UKI, the erofs root and its verity
#                   hash tree), padded to a whole GiB as GCE requires
#   uki.efi         the unsigned UKI, byte for byte the ESP's
#                   EFI/BOOT/BOOTX64.EFI (what the firmware verifies and
#                   measures)
#   secure-boot-db.bin
#                   the Secure Boot db file for this UKI, as GCE takes it: an
#                   authenticated variable holding one EFI_CERT_SHA256
#                   signature list with the UKI's Authenticode SHA-256
#   roothash        dm-verity root hash = release_id (GENESIS)
#   release.json    release manifest draft: golden_pcrs is empty, and the
#                   hardware reference that only a boot shows is a
#                   placeholder (gcp-snp: tcb_floor zero; gcp-tdx:
#                   tdx.min_tcb_evaluation_data_number 0) until
#                   platforms/gcp-snp/deploy/record-golden.sh fills them from
#                   a TOFU boot. The rest of gcp-tdx's tdx reference is
#                   complete: mrtd, rtmr0.cfv and firmware_sha384 from the
#                   pinned firmware's firmware.json entry; rtmr1, rtmr2,
#                   rtmr0.secure_boot and rtmr0.db_authority predicted from
#                   this build (secureboot.py rtmr); rtmr0.hosts from
#                   rtmr0-hosts.json without the review notes (observed)
#   build-info.json every input and output hash, the platform, the variant,
#                   and predicted_pcrs: the PCRs GCE's firmware extends with
#                   this UKI, GPT and Secure Boot databases (secureboot.py
#                   predict; record-golden.sh checks them); on gcp-tdx also
#                   predicted_rtmrs, what the build determines of the TD's
#                   registers (secureboot.py rtmr: RTMR1, RTMR2, the UKI's
#                   Authenticode SHA-384, the release's RTMR0 events). The
#                   copy inside the image is written before the image
#                   exists, so it holds neither prediction
#   manifest.json   mkosi package manifest
#   SHA256SUMS
#
# Usage: scripts/build-image.sh [--platform gcp-snp|gcp-tdx] [--variant prod|debug]
#                               [--summary | --stage-only] [--allow-missing-vopenshell]
#   --platform       the platform (default: $VOS_PLATFORM, else gcp-snp); the
#                    image name is vos-snp-<variant>-<12 hex> or
#                    vos-tdx-<variant>-<12 hex>
#   --summary        stage, then run `mkosi summary` only (parses the config
#                    and builds nothing, but staging needs the outputs of
#                    scripts/build-openshell.sh)
#   --stage-only     stage the mkosi workspace and stop
#   --allow-missing-vopenshell
#                    stage failing placeholders for vopenshell binaries that do
#                    not exist yet, and accept vopenshell binaries that
#                    out/vopenshell-artifacts.json does not vouch for (another
#                    SHA-256, a debug build, attestd without the platform's
#                    features; config testing only: the result is marked
#                    incomplete and no release.json is written)
#
# The work directory is ~/.cache/vos-build/appliance/<variant> for gcp-snp
# and ~/.cache/vos-build/appliance/gcp-tdx-<variant> for gcp-tdx (never
# /tmp), made afresh by every run; the package cache is shared.

set -euo pipefail

# shellcheck source=scripts/lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"
# shellcheck source=scripts/lib/build-checks.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/build-checks.sh"
# shellcheck source=platforms/gcp-snp/appliance/pins.env
source "${VOS_APPLIANCE_DIR}/pins.env"

platform="${VOS_PLATFORM:-gcp-snp}"
variant=prod
mode=build
allow_missing=0
while [[ $# -gt 0 ]]; do
	case "$1" in
		--platform)
			platform="${2:-}"
			shift 2
			;;
		--platform=*)
			platform="${1#*=}"
			shift
			;;
		--variant)
			variant="${2:-}"
			shift 2
			;;
		--variant=*)
			variant="${1#*=}"
			shift
			;;
		--summary)
			mode=summary
			shift
			;;
		--stage-only)
			mode=stage
			shift
			;;
		--allow-missing-vopenshell)
			allow_missing=1
			shift
			;;
		-h | --help)
			sed -n '2,/^set -euo/p' "${BASH_SOURCE[0]}" | sed -e '$d' -e 's/^# \{0,1\}//'
			exit 0
			;;
		*) die "unknown argument: $1" ;;
	esac
done
case "$variant" in prod | debug) ;; *) die "--variant must be prod or debug" ;; esac
case "$platform" in gcp-snp | gcp-tdx) ;; *) die "--platform must be gcp-snp or gcp-tdx" ;; esac
short="$(vos_platform_short "$platform")"
overlay="$(vos_platform_overlay "$platform")"
[[ -z "$overlay" || -d "$overlay" ]] || die "missing the ${platform} overlay ${overlay}"

require_cmd docker git jq sha256sum tar curl python3
secureboot=(python3 -I "${VOS_REPO_ROOT}/scripts/lib/secureboot.py")
"${secureboot[@]}" check-dependencies || die "install scripts/requirements.txt in the selected Python environment"
# gcp-snp keeps its historic work directory; another platform gets its own,
# so builds of two platforms never share a workspace.
ws_name="$variant"
[[ "$platform" == gcp-snp ]] || ws_name="${platform}-${variant}"
ws="${VOS_BUILD_DIR}/appliance/${ws_name}"
# mkosi refuses a workspace inside the build sources (/work). The package
# cache is shared by both variants and both platforms.
wsp="${VOS_BUILD_DIR}/appliance/${ws_name}.workspace"
cache="${VOS_BUILD_DIR}/appliance/mkosi.cache"
final="${VOS_OUT_DIR}/${platform}/${variant}"
check_not_tmp "$VOS_BUILD_DIR" "$VOS_OUT_DIR" "$ws" "$wsp" "$cache"

image_id="vopenshell-${platform}-${variant}"
image_version="vos1"

# --- inputs -------------------------------------------------------------------------------
openshell_json="${VOS_OUT_DIR}/openshell-artifacts.json"
for f in "$openshell_json" "${VOS_OUT_DIR}/openshell/openshell-gateway" "${VOS_OUT_DIR}/openshell/openshell" \
	"${VOS_OUT_DIR}/images/openshell-supervisor-vos1.tar" "${VOS_OUT_DIR}/images/openshell-sandbox-vos1.tar"; do
	[[ -f "$f" ]] || die "missing $f (run scripts/build-openshell.sh)"
done
p="$(openshell_artifacts_problem "$openshell_json")" || die "$p (run scripts/build-openshell.sh)"
# The OpenShell build must carry exactly the patches of this tree
# (third_party/openshell-patches), as build-openshell.sh recorded them.
p="$(openshell_patches_problem "$openshell_json" "${VOS_REPO_ROOT}/third_party/openshell-patches")" ||
	die "$p (run scripts/build-openshell.sh)"
# Upstream git objects (provider profiles) come from the pinned build clone
# that scripts/build-openshell.sh made; it is created here if missing.
openshell_git="${VOS_BUILD_DIR}/openshell-src"
ensure_openshell_build_clone "$openshell_git"

incomplete=0
for b in vopenshell-attestd vopenshell-guest; do
	if [[ ! -x "${VOS_OUT_DIR}/vopenshell/${b}" ]]; then
		[[ "$allow_missing" == 1 ]] || die "missing out/vopenshell/${b} (run scripts/build-vopenshell.sh)"
		warn "out/vopenshell/${b} missing: staging a failing placeholder (image is incomplete)"
		incomplete=1
	fi
done
# The vopenshell binaries must be a release build that
# out/vopenshell-artifacts.json records (their SHA-256 is checked once
# staged), with attestd built with the platform's cargo features (tpm and
# snp, or tpm and tdx): without them it stops at boot (FAULT, power-off)
# instead of failing the build. With --allow-missing-vopenshell a mismatch
# only marks the image incomplete.
vopenshell_json="${VOS_OUT_DIR}/vopenshell-artifacts.json"
unvouched() {
	[[ "$allow_missing" == 1 ]] || die "$1 (run scripts/build-vopenshell.sh)"
	warn "$1: the image is incomplete (--allow-missing-vopenshell)"
	incomplete=1
}
# build-info.json records the cargo profile, "missing" without the file.
vopenshell_profile=missing
if [[ -x "${VOS_OUT_DIR}/vopenshell/vopenshell-attestd" || -x "${VOS_OUT_DIR}/vopenshell/vopenshell-guest" ]]; then
	if [[ ! -f "$vopenshell_json" ]]; then
		unvouched "missing ${vopenshell_json}, which records the vopenshell binaries' SHA-256, cargo profile and attestd's features"
	else
		vopenshell_profile="$(jq -r '.profile // "none" | tostring' "$vopenshell_json" 2>/dev/null)" || vopenshell_profile=unreadable
		p="$(vopenshell_artifacts_problem "$vopenshell_json" "$short")" || unvouched "$p"
	fi
fi

docker_tgz="${VOS_BUILD_DIR}/downloads/docker-${DOCKER_VERSION}.tgz"
mkdir -p "${VOS_BUILD_DIR}/downloads"
if [[ ! -f "$docker_tgz" ]]; then
	log "downloading ${DOCKER_URL}"
	curl -fsSL -o "${docker_tgz}.part" "$DOCKER_URL"
	mv "${docker_tgz}.part" "$docker_tgz"
fi
[[ "$(sha256_of "$docker_tgz")" == "$DOCKER_SHA256" ]] || die "${docker_tgz}: SHA-256 mismatch with pins.env"

# gcp-tdx: the firmware and the host inputs of RTMR0 that release.json
# carries next to the registers predicted from this build (below). The pin
# names the firmware the release targets, so no firmware is taken by
# default; firmware.json must hold its entry and no other, and both files
# must hold only entries that release.json can carry. They are checked
# before the build, so a bad reference file costs no image build. They are
# not in the image.
tdx_firmware=null
tdx_hosts=null
if [[ "$platform" == gcp-tdx ]]; then
	tdx_dir="${VOS_REPO_ROOT}/platforms/gcp-tdx"
	# shellcheck source=platforms/gcp-tdx/pins.env
	source "${tdx_dir}/pins.env"
	p="$(tdx_firmware_problem "${tdx_dir}/firmware.json" "${TDX_FIRMWARE_SHA384:-}")" || die "$p"
	p="$(tdx_hosts_problem "${tdx_dir}/rtmr0-hosts.json")" || die "$p"
	tdx_firmware="$(jq -c --arg s "$TDX_FIRMWARE_SHA384" '.[] | select(.sha384 == $s) | {sha384, mrtd, cfv}' \
		"${tdx_dir}/firmware.json")"
	# The review notes (observed) stay in the repository: a manifest host
	# entry has exactly these members.
	tdx_hosts="$(jq -c '[.[] | {label, td_hob, acpi, boot_variables, td_attributes, xfam}]' "${tdx_dir}/rtmr0-hosts.json")"
	log "TDX firmware ${TDX_FIRMWARE_SHA384:0:16}... (MRTD $(jq -r '.mrtd[:16]' <<<"$tdx_firmware")...); RTMR0 hosts: $(jq -r 'map(.label) | join(", ")' <<<"$tdx_hosts")"
fi

# --- stage ------------------------------------------------------------------------------------
tag="$(ensure_mkosi_image)"

# Files mkosi writes as root inside the container are handed back to the
# invoking user on exit, so the cache directory stays removable.
reown() {
	local d
	for d in "$ws" "$wsp" "$cache"; do
		if [[ -d "$d" ]]; then
			docker run --rm -v "${d}:/target" --entrypoint chown "$tag" -R "$(id -u):$(id -g)" /target || true
		fi
	done
}
trap reown EXIT

log "staging ${ws}"
# A fresh work directory every time: mkosi reads the mkosi.* files there by
# itself (a mkosi.key and mkosi.crt would sign the image and put the
# certificate into its root), so nothing from an earlier run may remain.
# The container removes it, as mkosi leaves files owned by root after a
# failed run.
if [[ -e "$ws" ]]; then
	docker run --rm -v "$(dirname "$ws"):/parent" --entrypoint rm "$tag" -rf "/parent/$(basename "$ws")"
fi
mkdir -p "$ws"
cp -a "${VOS_APPLIANCE_DIR}/mkosi.conf" "${VOS_APPLIANCE_DIR}/mkosi.postinst.chroot" "$ws/"
cp -a "${VOS_APPLIANCE_DIR}/mkosi.profiles" "${VOS_APPLIANCE_DIR}/mkosi.repart" "$ws/"
mkdir -p "$wsp" "$cache"

root="${ws}/stage/root"
mkdir -p "$root"
cp -a "${VOS_APPLIANCE_DIR}/rootfs/." "$root/"
# The platform's overlay (gcp-tdx: attestd's drop-in), over the shared root.
if [[ -n "$overlay" ]]; then
	cp -a "${overlay}/." "$root/"
fi
if [[ "$variant" == debug ]]; then
	cp -a "${VOS_APPLIANCE_DIR}/rootfs-debug/." "$root/"
fi

# Static Docker 29.
mkdir -p "${ws}/stage/docker" "${root}/usr/bin"
tar -xzf "$docker_tgz" -C "${ws}/stage/docker"
for b in containerd containerd-shim-runc-v2 ctr docker docker-init docker-proxy dockerd runc; do
	install -m 0755 "${ws}/stage/docker/docker/${b}" "${root}/usr/bin/${b}"
done

# OpenShell gateway and CLI (the controller's default paths are /usr/bin),
# each the file out/openshell-artifacts.json records (hashed once staged).
for entry in "openshell-gateway openshell-gateway" "openshell openshell"; do
	read -r key name <<<"$entry"
	install -m 0755 "${VOS_OUT_DIR}/openshell/${name}" "${root}/usr/bin/${name}"
	p="$(artifact_file_problem "$openshell_json" "$key" "${root}/usr/bin/${name}")" ||
		die "$p (run scripts/build-openshell.sh)"
done

# vopenshell services, each the binary out/vopenshell-artifacts.json
# records (hashed once staged). build-info.json records the staged files'
# SHA-256, "missing" for a placeholder.
declare -A vopenshell_sha=([vopenshell-attestd]=missing [vopenshell-guest]=missing)
for b in vopenshell-attestd vopenshell-guest; do
	if [[ -x "${VOS_OUT_DIR}/vopenshell/${b}" ]]; then
		install -m 0755 "${VOS_OUT_DIR}/vopenshell/${b}" "${root}/usr/bin/${b}"
		if [[ -f "$vopenshell_json" ]]; then
			p="$(artifact_file_problem "$vopenshell_json" "$b" "${root}/usr/bin/${b}")" || unvouched "$p"
		fi
		vopenshell_sha[$b]="$(sha256_of "${root}/usr/bin/${b}")"
	else
		printf '#!/bin/sh\necho "%s: placeholder in an incomplete image" >&2\nexit 1\n' "$b" >"${root}/usr/bin/${b}"
		chmod 0755 "${root}/usr/bin/${b}"
	fi
done

# Runtime images, verified again at boot by vopenshell-images.service.
# images.tsv has one `<tar> <tar sha256> <image ref> <image id>` line per
# image. attestd reads it too, before GENESIS: the supervisor image's ID is
# its pin for classifying supervisor containers in `live`
# (crates/attestd/src/live.rs image_id_from_list, which requires exactly
# four fields per line, the reference exactly once and a sha256: ID;
# anything else stops attestd). Keep the format; it is checked here so a
# bad list fails the build rather than the boot. Each staged tar must be the
# one out/openshell-artifacts.json records and hold the image ID it records.
imgdir="${root}/usr/share/vopenshell/images"
mkdir -p "$imgdir"
: >"${imgdir}/images.tsv"
declare -A tar_sha
for component in supervisor sandbox; do
	ref="openshell/${component}:vos1"
	tar_name="openshell-${component}-vos1.tar"
	install -m 0644 "${VOS_OUT_DIR}/images/${tar_name}" "${imgdir}/${tar_name}"
	p="$(artifact_file_problem "$openshell_json" "openshell-${component}-image" "${imgdir}/${tar_name}")" ||
		die "$p (run scripts/build-openshell.sh)"
	id="$(jq -r --arg r "$ref" '.images[$r].image_id // empty | strings' "$openshell_json")"
	p="$(image_tar_problem "${imgdir}/${tar_name}" "$ref" "$id")" || die "$p (run scripts/build-openshell.sh)"
	tar_sha[$component]="$(sha256_of "${imgdir}/${tar_name}")"
	printf '%s %s %s %s\n' "$tar_name" "${tar_sha[$component]}" "$ref" "$id" >>"${imgdir}/images.tsv"
done
awk -v sup="$SUPERVISOR_IMAGE" '
	NF != 4 || length($4) != 71 || $4 !~ /^sha256:[0-9a-f]+$/ { bad = 1 }
	$3 == sup { n++ }
	END { exit (bad || n != 1) }
' "${imgdir}/images.tsv" ||
	die "images.tsv is not in the format attestd reads, or does not list ${SUPERVISOR_IMAGE} exactly once"

# Provider profiles: upstream's providers/*.yaml at the pinned commit, byte
# for byte from the git objects (never from a working tree). The controller
# imports them at boot (`openshell provider profile import --global --from`),
# because upstream compiles no profile into the gateway and a deploy that
# names a provider type needs its profile. They are upstream's examples,
# unchanged: a profile's `binaries` decide which processes in the sandbox may
# use the credential, so the workload image must match them.
profdir="${root}/usr/share/vopenshell/provider-profiles"
mkdir -p "$profdir"
profiles_json='{}'
while IFS=$'\t' read -r meta path; do
	read -r obj_mode obj_type _ <<<"$meta"
	name="${path#providers/}"
	[[ "$obj_type" == blob && "$obj_mode" == 100644 && "$name" =~ ^[a-z0-9][a-z0-9._-]*\.yaml$ ]] || continue
	git -C "$openshell_git" cat-file blob "${OPENSHELL_COMMIT}:${path}" >"${profdir}/${name}"
	chmod 0644 "${profdir}/${name}"
	profiles_json="$(jq -c --arg n "$name" --arg s "$(sha256_of "${profdir}/${name}")" '. + {($n): $s}' <<<"$profiles_json")"
done < <(git -C "$openshell_git" ls-tree "$OPENSHELL_COMMIT" -- providers/)
[[ "$(jq 'length' <<<"$profiles_json")" -gt 0 ]] || die "no providers/*.yaml at OpenShell ${OPENSHELL_COMMIT}"
# One digest for the set: the SHA-256 of `sha256sum` lines sorted by file
# name, which `LC_ALL=C sha256sum *.yaml | sha256sum` in that directory
# reproduces.
profiles_sha="$(jq -r 'to_entries | sort_by(.key)[] | "\(.value)  \(.key)"' <<<"$profiles_json" | sha256sum | cut -d' ' -f1)"
log "provider profiles: $(jq -r 'keys | join(" ")' <<<"$profiles_json") (set ${profiles_sha})"
# The controller's unit tests run its provider model on a vendored copy of
# these files, whose SHA256SUMS has the same form: it must be this set.
vendored_profiles_sha="$(sha256_of "${VOS_REPO_ROOT}/third_party/openshell-providers/SHA256SUMS")"
[[ "$vendored_profiles_sha" == "$profiles_sha" ]] ||
	die "third_party/openshell-providers (set ${vendored_profiles_sha}) is not OpenShell ${OPENSHELL_COMMIT}'s providers/*.yaml (set ${profiles_sha}); update it as its README says"

# Platform and variant settings. mkosi.postinst.chroot reads the platform.
mkdir -p "${root}/etc/vopenshell"
echo "$platform" >"${root}/etc/vopenshell/platform"
echo "$variant" >"${root}/etc/vopenshell/variant"
if [[ "$variant" == debug ]]; then
	echo "POWEROFF_DELAY=120" >"${root}/etc/vopenshell/fault.conf"
else
	echo "POWEROFF_DELAY=0" >"${root}/etc/vopenshell/fault.conf"
fi

# No login or rescue path: mask every getty, the emergency and rescue
# shells, the debug shell and the interactive first-boot prompts.
for u in getty@.service serial-getty@.service console-getty.service container-getty@.service \
	autovt@.service emergency.service rescue.service debug-shell.service systemd-firstboot.service; do
	ln -sf /dev/null "${root}/etc/systemd/system/${u}"
done

# Build information inside the measured root (and next to the image): the
# SHA-256 of the staged files.
mkdir -p "${root}/usr/lib/vopenshell"
jq -n \
	--arg platform "$platform" \
	--arg variant "$variant" \
	--arg image_id "$image_id" \
	--arg image_version "$image_version" \
	--argjson incomplete "$incomplete" \
	--arg openshell_commit "$OPENSHELL_COMMIT" \
	--arg docker_version "$DOCKER_VERSION" \
	--arg docker_sha "$DOCKER_SHA256" \
	--arg gateway "$(sha256_of "${root}/usr/bin/openshell-gateway")" \
	--arg cli "$(sha256_of "${root}/usr/bin/openshell")" \
	--arg supervisor_tar "${tar_sha[supervisor]}" \
	--arg sandbox_tar "${tar_sha[sandbox]}" \
	--arg attestd "${vopenshell_sha[vopenshell-attestd]}" \
	--arg guest "${vopenshell_sha[vopenshell-guest]}" \
	--arg vopenshell_profile "$vopenshell_profile" \
	--arg profiles_sha "$profiles_sha" \
	--argjson profiles "$profiles_json" \
	--slurpfile os "$openshell_json" \
	'{
		version: 1,
		platform: $platform,
		variant: $variant,
		debug: ($variant == "debug"),
		incomplete: ($incomplete == 1),
		mkosi_image_id: $image_id,
		mkosi_image_version: $image_version,
		openshell_commit: $openshell_commit,
		openshell_version: $os[0].gateway_version,
		openshell_dockerfile_frontend: $os[0].dockerfile_frontend,
		vopenshell_profile: $vopenshell_profile,
		docker_version: $docker_version,
		artifacts: {
			"docker-static-tgz": $docker_sha,
			"openshell-gateway": $gateway,
			"openshell-cli": $cli,
			"openshell-supervisor-image-tar": $supervisor_tar,
			"openshell-sandbox-image-tar": $sandbox_tar,
			"vopenshell-attestd": $attestd,
			"vopenshell-guest": $guest,
			"openshell-provider-profiles": $profiles_sha
		},
		provider_profiles: $profiles,
		images: ($os[0].images | with_entries(.value = .value.image_id))
	}' >"${root}/usr/lib/vopenshell/build-info.json"

# One tar with root ownership, normalized modes and the fixed epoch.
tar --sort=name --format=gnu --numeric-owner --owner=0 --group=0 \
	--mtime="@${SOURCE_DATE_EPOCH}" --mode='u+rwX,go+rX,go-w' \
	-C "$root" -cf "${ws}/mkosi.extra.tar" .
log "mkosi.extra.tar: $(sha256_of "${ws}/mkosi.extra.tar")"

if [[ "$mode" == stage ]]; then
	log "staged ${ws} (stopping: --stage-only)"
	exit 0
fi

# --- mkosi -----------------------------------------------------------------------------------
mkosi_args=(
	--profile "$variant"
	--image-id "$image_id"
	--image-version "$image_version"
	--source-date-epoch "$SOURCE_DATE_EPOCH"
	--workspace-directory /workspace
	--cache-directory /cache
)

run_mkosi() {
	docker run --rm --privileged --security-opt label=disable --network host \
		-v "${ws}:/work" -w /work -v "${wsp}:/workspace" -v "${cache}:/cache" \
		"$tag" "${mkosi_args[@]}" "$@"
}

if [[ "$mode" == summary ]]; then
	run_mkosi summary
	exit 0
fi

log "mkosi build (${platform} ${variant}); the first run downloads the Debian snapshot and is slow"
run_mkosi --force build

# --- outputs ---------------------------------------------------------------------------------
reown
out_dir="${ws}/mkosi.output"
raw="$(find "$out_dir" -maxdepth 1 -name "${image_id}*.raw" -type f | head -n1)"
uki="$(find "$out_dir" -maxdepth 1 -name "${image_id}*.efi" -type f | head -n1)"
[[ -n "$raw" && -f "$raw" ]] || die "mkosi produced no .raw in ${out_dir}"
[[ -n "$uki" && -f "$uki" ]] || die "mkosi produced no .efi in ${out_dir}"
# The release ID is the dm-verity root hash on the UKI's measured command
# line (roothash=), the value attestd reads at boot. secureboot.py reads the
# .cmdline section with LIEF, so the host needs the pinned scripts
# requirements but no binutils. The pinned mkosi writes no .roothash
# file; if one appears, it must hold the same hash.
roothash_file="$(find "$out_dir" -maxdepth 1 -name "${image_id}*.roothash" -type f | head -n1)"
roothash_check=()
[[ -z "$roothash_file" ]] || roothash_check=(--roothash-file "$roothash_file")
roothash="$("${secureboot[@]}" roothash "$uki" "${roothash_check[@]}")" ||
	die "could not determine the dm-verity root hash of ${uki} (see above)"
[[ "$roothash" =~ ^[0-9a-f]{64}$ ]] || die "secureboot.py roothash printed '${roothash}', not 64 lowercase hex digits"

mkdir -p "$final"
# Files of an earlier build of this variant (record-golden.sh writes the
# tofu-* files and release.json.bak) describe another release.
rm -f "${final}/disk.raw" "${final}/release.json.bak" "${final}/tofu-evidence.json" "${final}/tofu-report.md"
cp --sparse=always "$raw" "${final}/disk.raw"
# GCE imports need a whole number of GiB; move the backup GPT to the new end.
# Always with the container's sfdisk, never a host tool: the firmware
# measures the GPT header (gcp-tdx: into PCR 2), and sgdisk writes other
# values into it than sfdisk does.
size="$(size_of "${final}/disk.raw")"
gib=$((1024 * 1024 * 1024))
if ((size % gib != 0)); then
	truncate -s "%${gib}" "${final}/disk.raw"
	docker run --rm -v "${final}:/d" --entrypoint sfdisk "$tag" --relocate gpt-bak-std /d/disk.raw
	docker run --rm -v "${final}:/d" --entrypoint chown "$tag" "$(id -u):$(id -g)" /d/disk.raw
fi
install -m 0644 "$uki" "${final}/uki.efi"
echo "$roothash" >"${final}/roothash"
manifest="$(find "$out_dir" -maxdepth 1 -name "${image_id}*.manifest" -type f | head -n1)"
[[ -n "$manifest" ]] && install -m 0644 "$manifest" "${final}/manifest.json"
install -m 0644 "${root}/usr/lib/vopenshell/build-info.json" "${final}/build-info.json"

# The UKI is unsigned (no certificate table) and is exactly the file the ESP
# boots. The Secure Boot db holds its Authenticode SHA-256, the digest the
# firmware looks up in db and measures.
uki_sha="$(sha256_of "${final}/uki.efi")"
uki_auth="$("${secureboot[@]}" authenticode "${final}/uki.efi")" || die "uki.efi is not the unsigned UKI expected"
esp_offset="$("${secureboot[@]}" check-disk "${final}/disk.raw")" || die "disk.raw does not have the expected partitions"
esp_uki_sha="$(docker run --rm -v "${final}:/d:ro" --entrypoint sh "$tag" -c \
	"mcopy -n -i /d/disk.raw@@${esp_offset} ::/EFI/BOOT/BOOTX64.EFI /tmp/boot.efi && sha256sum /tmp/boot.efi" |
	cut -d' ' -f1)"
[[ "$esp_uki_sha" == "$uki_sha" ]] || die "the ESP's EFI/BOOT/BOOTX64.EFI (${esp_uki_sha:-unreadable}) is not uki.efi"
"${secureboot[@]}" db "$uki_auth" "${final}/secure-boot-db.bin"
# uki-authenticode and the SHA-256 of what GCE enrolls (db, PK, KEK, dbx).
sb_artifacts="$("${secureboot[@]}" artifacts "${final}/uki.efi")" || die "could not hash the Secure Boot setup"
# The predictions below are computed from uki.efi, which must carry the
# release ID on its command line: its Authenticode hash (PCR 4 or 2, and
# RTMR1) and its measured .cmdline section (RTMR2) then pin the dm-verity
# root that release.json names.
[[ "$("${secureboot[@]}" roothash "${final}/uki.efi")" == "$roothash" ]] ||
	die "uki.efi does not carry the release ID ${roothash} on its command line"
predicted_pcrs="$("${secureboot[@]}" predict --platform "$platform" --uki "${final}/uki.efi" --disk "${final}/disk.raw")" ||
	die "could not predict the boot PCRs"
# gcp-tdx: what the build determines of the TD's registers (RTMR1, RTMR2
# and the release's events in RTMR0), and with the firmware and host
# entries checked above the tdx reference of release.json. Only
# min_tcb_evaluation_data_number is left for record-golden.sh, as before.
predicted_rtmrs=null
tdx_ref=null
if [[ "$platform" == gcp-tdx ]]; then
	predicted_rtmrs="$("${secureboot[@]}" rtmr --uki "${final}/uki.efi" --disk "${final}/disk.raw")" ||
		die "could not predict the TD's RTMRs"
	jq -e 'def h: type == "string" and test("\\A[0-9a-f]{96}\\z");
		(.rtmr1 | h) and (.rtmr2 | h) and (.uki_authenticode_sha384 | h) and (.rtmr0.db_authority | h)
		and (.rtmr0.secure_boot | type == "array" and length == 5 and all(.[]; h))' <<<"$predicted_rtmrs" >/dev/null ||
		die "secureboot.py rtmr printed no RTMR prediction: ${predicted_rtmrs}"
	tdx_ref="$(jq -n --argjson f "$tdx_firmware" --argjson r "$predicted_rtmrs" --argjson hosts "$tdx_hosts" '{
		mrtd: $f.mrtd,
		min_tcb_evaluation_data_number: 0,
		firmware_sha384: $f.sha384,
		rtmr1: $r.rtmr1,
		rtmr2: $r.rtmr2,
		rtmr0: {cfv: $f.cfv, secure_boot: $r.rtmr0.secure_boot, db_authority: $r.rtmr0.db_authority, hosts: $hosts}
	}')"
fi
disk_sha="$(sha256_of "${final}/disk.raw")"
image_name="vos-${short}-${variant}-${roothash:0:12}"

jq --arg uki "$uki_sha" --arg disk "$disk_sha" --argjson sb "$sb_artifacts" \
	--arg roothash "$roothash" --arg name "$image_name" --arg extra "$(sha256_of "${ws}/mkosi.extra.tar")" \
	--argjson pcrs "$predicted_pcrs" --argjson rtmrs "$predicted_rtmrs" \
	'. + {release_id: $roothash, image_name: $name,
	      outputs: {uki: $uki, "uki-authenticode": $sb["uki-authenticode"], "disk-raw": $disk,
	                "secure-boot-db": $sb["secure-boot-db"], "mkosi-extra-tar": $extra},
	      predicted_pcrs: $pcrs}
	 + if $rtmrs == null then {} else {predicted_rtmrs: $rtmrs} end' \
	"${final}/build-info.json" >"${final}/build-info.json.new"
mv "${final}/build-info.json.new" "${final}/build-info.json"

if [[ "$incomplete" == 1 ]]; then
	rm -f "${final}/release.json"
	warn "incomplete image (placeholder or unvouched vopenshell binaries): no release.json written"
else
	# The release manifest (vopenshell_protocol::ReleaseManifest). Artifact
	# digests are lowercase hex without a prefix. golden_pcrs and what only
	# a boot shows of the hardware reference are filled by record-golden.sh
	# after a TOFU boot of this exact image: gcp-snp's tcb_floor (the SNP
	# TCB), or gcp-tdx's tdx.min_tcb_evaluation_data_number (the minimum
	# Intel tcbEvaluationDataNumber; no tcb_floor). gcp-tdx's tdx reference
	# is otherwise complete (tdx_ref above): MRTD, firmware and CFV from the
	# pinned firmware, the predicted RTMRs, the recorded host entries.
	# gateway-toml is the SHA-256 of the gateway.toml the controller writes
	# with the appliance's defaults (fixed paths and settings, no keys); the
	# verifier compares it with GATEWAY_READY.
	# Run in the builder container: the binary is built for trixie's glibc,
	# which the build host need not have.
	gateway_toml_sha="$(VOS_SRC_MODE=ro run_in_builder "${VOS_OUT_DIR}/vopenshell" "${VOS_BUILD_DIR}/gateway-toml-target" \
		/src/vopenshell-guest gateway-toml | sha256sum | cut -d' ' -f1)" ||
		die "vopenshell-guest gateway-toml failed"
	jq -n \
		--arg platform "$platform" \
		--arg release_id "$roothash" \
		--arg image_name "$image_name" \
		--arg commit "$OPENSHELL_COMMIT" \
		--arg uki "$uki_sha" --argjson sb "$sb_artifacts" \
		--arg gwtoml "$gateway_toml_sha" \
		--argjson tdx "$tdx_ref" \
		--slurpfile bi "${final}/build-info.json" \
		'{
			version: 1,
			platform: $platform,
			release_id: $release_id,
			image_name: $image_name,
			openshell_commit: $commit,
			golden_pcrs: {},
			artifacts: ($bi[0].artifacts + $sb + {
				uki: $uki,
				"gateway-toml": $gwtoml,
				"openshell-supervisor-image": ($bi[0].images["openshell/supervisor:vos1"] | sub("^sha256:"; "")),
				"openshell-sandbox-image": ($bi[0].images["openshell/sandbox:vos1"] | sub("^sha256:"; ""))
			})
		} + if $platform == "gcp-tdx" then
			{tdx: $tdx}
		else
			{tcb_floor: {bootloader: 0, tee: 0, snp: 0, microcode: 0}}
		end' >"${final}/release.json"
fi

# SHA256SUMS covers the immutable build outputs only; release.json changes
# when record-golden.sh fills in the golden PCRs.
(cd "$final" && sha256sum disk.raw uki.efi secure-boot-db.bin roothash build-info.json >SHA256SUMS)
log "image ${image_name} (${platform} ${variant}) in ${final}"
cat "${final}/SHA256SUMS"
