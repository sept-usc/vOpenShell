#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# storage-check.sh: run by vopenshell-storage-check.service before attestd.
#
# The appliance writes nothing to disk: / is the dm-verity device
# /dev/mapper/root (erofs, read-only), and everything that changes is in
# tmpfs, in the confidential VM's encrypted memory. The host controls the
# disks, so swap, or a file system on another block device, would put guest
# memory or files where the host reads and writes them. Exits non-zero (the
# boot fails closed) if swap is active, / is not the verity root, or another
# block device is mounted.

set -eu

swaps="$(tail -n +2 /proc/swaps)"
if [ -n "$swaps" ]; then
	printf 'storage check: swap is active: %s\n' "$(printf '%s' "$swaps" | tr '\n' ';')" >&2
	exit 1
fi
root="$(awk '$2 == "/" { print $1, $3 }' /proc/self/mounts)"
if [ "$root" != "/dev/mapper/root erofs" ]; then
	printf 'storage check: / is "%s", not the verity root /dev/mapper/root (erofs)\n' "$(printf '%s' "$root" | tr '\n' ';')" >&2
	exit 1
fi
other="$(awk '$1 ~ /^\/dev\// && $1 != "/dev/mapper/root" { print $1, "on", $2 }' /proc/self/mounts)"
if [ -n "$other" ]; then
	printf 'storage check: block devices other than the verity root are mounted: %s\n' "$(printf '%s' "$other" | tr '\n' ';')" >&2
	exit 1
fi
echo "storage check: / is the verity root, no swap, no other block device mounted"
