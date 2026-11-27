#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Boots a built appliance image under QEMU/KVM with OVMF and a software TPM
# (swtpm), in a container (scripts/qemu/Containerfile), and saves the serial
# console to ~/.cache/vos-build/qemu/<variant>-serial.log (gcp-tdx:
# gcp-tdx-<variant>-serial.log).
#
# It checks the boot chain and the units: UKI, dm-verity root, nftables,
# Docker, the runtime image load, and the expected vopenshell FAULT path.
# There is no SEV-SNP, no TDX and no GCE metadata server here, so attestd is
# expected to fail, which records FAULT and powers off: that path is tested
# too. Use the `debug` variant; `prod` prints nothing to the console.
#
# --platform picks the image, out/<platform>/<variant>/disk.raw. A gcp-tdx
# image boots here as an ordinary (non-TDX) guest: this QEMU emulates no TDX
# module and the host is no TDX host, so there is no tdx_guest provider in
# configfs-tsm and attestd --platform gce-tdx fails closed the same way. The
# test therefore covers what the two images share (firmware, UKI, verity
# root, units, Docker) and that a gcp-tdx image fails closed without TDX,
# never TDX itself; that needs a C3 confidential VM (tests/gcp/run.sh
# --platform gcp-tdx).
#
# With --secure-boot, OVMF runs with Secure Boot enforced and the Secure
# Boot databases GCE enrolls from the image's shieldedInstanceInitialState:
# the committed PK and KEK certificates and dbx
# (platforms/gcp-snp/appliance/secureboot) and a db holding only the UKI's
# Authenticode hash (which must equal release.json's uki-authenticode), so the
# firmware must admit the unsigned UKI by its hash. With
# --secure-boot-wrong-hash, db holds that hash with its last byte changed:
# the firmware must refuse the UKI (Access Denied) and the kernel must never
# start (use the debug variant, whose kernel logs to the console). The disk
# is attached with snapshot=on, so the image is never modified.
#
# Usage: scripts/boot-test-qemu.sh [--platform gcp-snp|gcp-tdx] [--variant debug|prod]
#                                  [--secure-boot | --secure-boot-wrong-hash]
#                                  [--timeout SECONDS]
#   --platform  default: $VOS_PLATFORM, else gcp-snp
#   --timeout   default: 300 (120 with --secure-boot-wrong-hash)

set -euo pipefail

# shellcheck source=scripts/lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"

platform="${VOS_PLATFORM:-gcp-snp}"
variant=debug
timeout_s=""
# 0: Secure Boot off; 1: db holds the UKI's hash; 2: db holds another hash.
secure_boot=0
while [[ $# -gt 0 ]]; do
	case "$1" in
		--platform) platform="${2:-}"; shift 2 ;;
		--variant) variant="${2:-}"; shift 2 ;;
		--timeout) timeout_s="${2:-}"; shift 2 ;;
		--secure-boot) secure_boot=1; shift ;;
		--secure-boot-wrong-hash) secure_boot=2; shift ;;
		-h | --help)
			sed -n '2,/^set -euo/p' "${BASH_SOURCE[0]}" | sed -e '$d' -e 's/^# \{0,1\}//'
			exit 0
			;;
		*) die "unknown argument: $1" ;;
	esac
done
case "$variant" in prod | debug) ;; *) die "--variant must be prod or debug" ;; esac
case "$platform" in gcp-snp | gcp-tdx) ;; *) die "--platform must be gcp-snp or gcp-tdx" ;; esac
[[ -n "$timeout_s" ]] || timeout_s="$([[ "$secure_boot" == 2 ]] && echo 120 || echo 300)"
[[ "$timeout_s" =~ ^[0-9]+$ ]] || die "--timeout must be a number of seconds"

require_cmd docker
[[ -r /dev/kvm ]] || die "/dev/kvm is not accessible"
img_dir="${VOS_OUT_DIR}/${platform}/${variant}"
[[ -f "${img_dir}/disk.raw" ]] || die "missing ${img_dir}/disk.raw (run scripts/build-image.sh --platform ${platform} --variant ${variant})"
log_dir="${VOS_BUILD_DIR}/qemu"
check_not_tmp "$log_dir"
mkdir -p "$log_dir"
# gcp-snp keeps its historic log names.
log_prefix="$variant"
[[ "$platform" == gcp-snp ]] || log_prefix="${platform}-${variant}"
serial="${log_dir}/${log_prefix}-serial.log"
rm -f "$serial"

qdir="${VOS_REPO_ROOT}/scripts/qemu"
tag="vopenshell/qemu:$(sha256_of "${qdir}/Containerfile" | cut -c1-16)"
if ! docker image inspect "$tag" >/dev/null 2>&1; then
	log "building $tag"
	docker build -q -t "$tag" -f "${qdir}/Containerfile" "$qdir" >&2
fi

sb_mounts=()
code=/usr/share/OVMF/OVMF_CODE_4M.fd
vars_cmd="cp /usr/share/OVMF/OVMF_VARS_4M.fd /tmp/vars.fd"
if [[ "$secure_boot" != 0 ]]; then
	require_cmd python3 jq
	sb="${VOS_APPLIANCE_DIR}/secureboot"
	secureboot_py="${VOS_REPO_ROOT}/scripts/lib/secureboot.py"
	uki_auth="$(python3 -I "$secureboot_py" authenticode "${img_dir}/uki.efi")" ||
		die "${img_dir}/uki.efi is not an unsigned UKI (built before keyless Secure Boot? rebuild it)"
	if [[ -f "${img_dir}/release.json" ]]; then
		[[ "$(jq -r '.artifacts["uki-authenticode"]' "${img_dir}/release.json")" == "$uki_auth" ]] ||
			die "release.json's uki-authenticode is not the Authenticode hash of uki.efi (${uki_auth})"
	fi
	db_hash="$uki_auth"
	if [[ "$secure_boot" == 2 ]]; then
		db_hash="${uki_auth:0:62}$(printf '%02x' $((16#${uki_auth:62:2} ^ 1)))"
	fi
	owner="$(python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import secureboot; print(secureboot.VOPENSHELL_OWNER)' \
		"$(dirname "$secureboot_py")")"
	sb_mounts+=(-v "${sb}/PK.der:/sb/PK.der:ro" -v "${sb}/KEK.der:/sb/KEK.der:ro" -v "${sb}/dbx.bin:/sb/dbx.bin:ro")
	code=/usr/share/OVMF/OVMF_CODE_4M.secboot.fd
	vars_cmd="virt-fw-vars --input /usr/share/OVMF/OVMF_VARS_4M.fd --output /tmp/vars.fd"
	vars_cmd+=" --set-pk ${owner} /sb/PK.der --add-kek ${owner} /sb/KEK.der --add-db-hash ${owner} ${db_hash}"
	vars_cmd+=" --set-dbx /sb/dbx.bin --secure-boot"
	serial="${log_dir}/${log_prefix}-sb-serial.log"
	[[ "$secure_boot" == 1 ]] || serial="${log_dir}/${log_prefix}-sb-wrong-hash-serial.log"
	rm -f "$serial"
	log "Secure Boot db: SHA-256 ${db_hash}$([[ "$secure_boot" == 2 ]] && echo " (not the UKI's ${uki_auth})")"
fi

log "booting ${platform} ${variant} image (secure boot: ${secure_boot}, timeout ${timeout_s}s); serial log: ${serial}"
set +e
docker run --rm --device /dev/kvm \
	-v "${img_dir}:/img:ro" -v "${log_dir}:/out" "${sb_mounts[@]}" \
	--entrypoint bash "$tag" -c '
set -e
mkdir -p /tmp/tpm
swtpm socket --tpm2 --tpmstate dir=/tmp/tpm --ctrl type=unixio,path=/tmp/swtpm.sock \
	--flags startup-clear --daemon
'"$vars_cmd"' >/dev/null
exec timeout '"$timeout_s"' qemu-system-x86_64 \
	-machine q35,smm=on -accel kvm -cpu host -m 4096 -smp 2 \
	-global driver=cfi.pflash01,property=secure,value=on \
	-drive if=pflash,format=raw,unit=0,readonly=on,file='"$code"' \
	-drive if=pflash,format=raw,unit=1,file=/tmp/vars.fd \
	-chardev socket,id=chrtpm,path=/tmp/swtpm.sock \
	-tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-crb,tpmdev=tpm0 \
	-drive file=/img/disk.raw,format=raw,if=virtio,snapshot=on \
	-nic user,model=virtio-net-pci \
	-display none -serial file:/out/'"$(basename "$serial")"' -no-reboot
'
rc=$?
set -e
docker run --rm -v "${log_dir}:/out" --entrypoint chown "$tag" "$(id -u):$(id -g)" "/out/$(basename "$serial")" >/dev/null 2>&1 || true

case "$rc" in
	0) log "the VM powered off by itself" ;;
	124) warn "timeout after ${timeout_s}s (the VM was still running)" ;;
	*) warn "qemu exited with code ${rc}" ;;
esac
[[ -s "$serial" ]] || die "no serial output"
log "summary of ${serial}:"
sed 's/\x1b\[[0-9;]*[a-zA-Z]//g' "$serial" | grep -aE \
	'Access Denied|Secure Boot|Reached target|Failed|FAILED|vopenshell|openshell|docker|containerd|nftables|verity|FAULT|Power|pcrphase|TPM' |
	cut -c1-200 | tail -n 80 || true
if [[ "$secure_boot" == 2 ]]; then
	case "$rc" in 0 | 124) ;; *) die "QEMU failed before the refusal check completed (exit ${rc})" ;; esac
	grep -aq 'Access Denied' "$serial" || die "the firmware did not refuse the UKI, whose hash is not in db"
	! grep -aq 'Linux version' "$serial" || die "the kernel started although db does not hold the UKI's hash"
	log "the firmware refused the UKI (its hash is not in db) and the kernel never started"
	exit 0
fi
if grep -aq 'Access Denied' "$serial"; then
	die "the firmware refused to load the UKI (Secure Boot)"
fi
if [[ "$variant" == debug ]] && ! grep -aq 'Linux version' "$serial"; then
	die "the kernel never started"
fi

# A kernel banner alone is not a successful appliance boot: timeout(1), a
# crashed emulator, or a guest stuck before FAULT must fail this test.
[[ "$rc" == 0 ]] || die "the VM did not power off normally (QEMU exit ${rc})"
if [[ "$variant" == debug ]]; then
	# Each marker is in systemd's journal line or its console status line;
	# kernel messages can split the one and colour codes the other, so the
	# markers are matched without colour codes.
	plain="$(sed 's/\x1b\[[0-9;]*[a-zA-Z]//g' "$serial")"
	for marker in \
		'Finished systemd-veritysetup@root.service' \
		'Finished nftables.service' \
		'Started docker.service' \
		'Finished vopenshell-images.service' \
		'storage check: / is the verity root, no swap, no other block device mounted' \
		'FAULT for vopenshell-attestd.service:' \
		'reboot: Power down'; do
		grep -aqF "$marker" <<<"$plain" || die "missing expected boot evidence: ${marker}"
	done
	case "$platform" in
		gcp-snp) no_tee='not an SEV-SNP guest' ;;
		gcp-tdx) no_tee='cannot produce TDX quotes' ;;
	esac
	grep -aqF "$no_tee" "$serial" || die "attestd did not report the expected ${platform} no-TEE failure"
	if [[ "$secure_boot" == 1 ]]; then
		grep -aqF 'secureboot: Secure boot enabled' "$serial" || die "the kernel did not confirm Secure Boot"
		grep -aqF 'Kernel is locked down from EFI Secure Boot' "$serial" || die "Secure Boot did not lock down the kernel"
	fi
	log "verified verity, firewall, Docker, image load, the storage check, and the expected no-TEE FAULT power-off"
fi
