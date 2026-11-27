#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# load-images.sh <dir>
#
# Loads the runtime image tars baked into the measured root and checks that
# Docker reports the image IDs recorded at build time. <dir>/images.tsv has
# one line per image: <tar file> <tar sha256> <image ref> <image id>.
# Any mismatch fails the unit, which records FAULT and powers off.

set -eu

dir="${1:?usage: load-images.sh <dir>}"
list="$dir/images.tsv"
[ -r "$list" ] || { echo "missing $list" >&2; exit 1; }

n=0
while read -r tar sha ref id; do
	case "$tar" in '' | '#'*) continue ;; esac
	path="$dir/$tar"
	got_sha="$(sha256sum "$path" | cut -d' ' -f1)"
	if [ "$got_sha" != "$sha" ]; then
		echo "image tar $tar: sha256 $got_sha, want $sha" >&2
		exit 1
	fi
	docker load --quiet --input "$path" >/dev/null
	got_id="$(docker image inspect --format '{{.Id}}' "$ref")"
	if [ "$got_id" != "$id" ]; then
		echo "image $ref: id $got_id, want $id" >&2
		exit 1
	fi
	echo "loaded $ref ($id)"
	n=$((n + 1))
done <"$list"

[ "$n" -gt 0 ] || { echo "no images listed in $list" >&2; exit 1; }
