#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# check-elf.sh <max-glibc> <binary>...
#
# Prints each binary's DT_NEEDED libraries and highest GLIBC symbol version,
# and fails if a binary needs a newer glibc than <max-glibc> (for example
# 2.41, Debian trixie) or a library outside the set the appliance ships.

set -euo pipefail

[[ $# -ge 2 ]] || {
	echo "usage: $0 <max-glibc> <binary>..." >&2
	exit 2
}
max="$1"
shift

# Libraries present in the appliance image (glibc, libgcc, libstdc++, libz3
# from libz3-4, tpm2-tss from tpm2-tools' dependencies).
allowed_re='^(libc\.so\.6|libm\.so\.6|libdl\.so\.2|libpthread\.so\.0|librt\.so\.1|ld-linux-x86-64\.so\.2|libgcc_s\.so\.1|libstdc\+\+\.so\.6|libz3\.so\.4|libtss2-[a-z0-9-]+\.so\.[0-9]+)$'

ver_gt() {
	local a_major="${1%%.*}" a_minor="${1#*.}" b_major="${2%%.*}" b_minor="${2#*.}"
	((a_major > b_major)) && return 0
	((a_major < b_major)) && return 1
	((a_minor > b_minor))
}

failed=0
for bin in "$@"; do
	if [[ ! -f "$bin" ]]; then
		echo "missing: $bin" >&2
		failed=1
		continue
	fi
	needed="$(readelf -d "$bin" 2>/dev/null | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p')"
	highest=""
	while IFS= read -r v; do
		[[ -z "$v" ]] && continue
		if [[ -z "$highest" ]] || ver_gt "$v" "$highest"; then
			highest="$v"
		fi
	done < <(readelf --version-info "$bin" 2>/dev/null | grep -oE 'GLIBC_[0-9]+\.[0-9]+' | sed 's/GLIBC_//' | sort -u)
	echo "$(basename "$bin"): glibc ${highest:-none}; needs: $(echo "$needed" | tr '\n' ' ')"
	if [[ -n "$highest" ]] && ver_gt "$highest" "$max"; then
		echo "error: $bin needs GLIBC_$highest > $max" >&2
		failed=1
	fi
	while IFS= read -r lib; do
		[[ -z "$lib" ]] && continue
		if ! [[ "$lib" =~ $allowed_re ]]; then
			echo "error: $bin needs $lib, which the appliance does not ship" >&2
			failed=1
		fi
	done <<<"$needed"
done
exit "$failed"
