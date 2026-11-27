#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Packs what a caller of the DealPulse API (a shopping agent such as Muse)
# needs to verify the deployment before every request, into one tar the
# owner sends or publishes (examples/dealpulse/caller/README.md):
#
#   dealpulse-caller/README.md         how to integrate (caller/README.md)
#   dealpulse-caller/DEALPULSE.md      the example's README: trust model, tests
#   dealpulse-caller/run-proxy.sh      starts `vopenshell proxy` from inputs/
#   dealpulse-caller/bin/vopenshell    the client (if --cli is given)
#   dealpulse-caller/inputs/           endpoint, owner.pub, release.json,
#                                      policy.yaml, image-id, request-digest
#   dealpulse-caller/extra/            optional review material (--extra)
#   dealpulse-caller/SOURCE            vOpenShell commit of this script
#   dealpulse-caller/SHA256SUMS
#
# The inputs are the published values of ONE deployment: after a new
# deployment (a reboot, a new image, policy or command) the request digest
# changes and the caller needs a new package; the old one then fails
# verification and the proxy sends nothing.
#
# Usage: scripts/pack-dealpulse-caller.sh \
#     --endpoint HOST[:PORT] --owner-pub FILE --manifest release.json \
#     --policy policy.yaml --image sha256:HEX --request HEX \
#     [--cli PATH] [--extra FILE]... [--out FILE]
#
#   --policy   the deployed policy, byte for byte (bucket filled in)
#   --cli      the vopenshell client to ship (state its platform when you
#              send it; the caller may build their own instead). Ship a
#              static build, which runs on any x86-64 Linux (glibc or musl;
#              measured: Ubuntu 20.04-24.04, Debian 11-12, CentOS 7,
#              Fedora 41, Alpine 3.20). The default glibc build needs glibc
#              2.34+. In the builder (scripts/lib/common.sh, run_in_builder):
#                cargo zigbuild --locked --release \
#                  --target x86_64-unknown-linux-musl -p vopenshell-cli --bin vopenshell
#   --extra    files for review, e.g. out/dealpulse-artifacts.json,
#              build-info.json, firmware.json
#   --out      default out/dealpulse-caller.tar.gz

set -euo pipefail

die() {
	echo "pack-dealpulse-caller.sh: $*" >&2
	exit 1
}

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
endpoint="" owner_pub="" manifest="" policy="" image="" request="" cli="" out="$repo/out/dealpulse-caller.tar.gz"
extras=()
while (($#)); do
	case $1 in
	--endpoint) endpoint=${2-} ;;
	--owner-pub) owner_pub=${2-} ;;
	--manifest) manifest=${2-} ;;
	--policy) policy=${2-} ;;
	--image) image=${2-} ;;
	--request) request=${2-} ;;
	--cli) cli=${2-} ;;
	--extra) extras+=("${2-}") ;;
	--out) out=${2-} ;;
	-h | --help)
		sed -n '3,/^$/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
		exit 0
		;;
	*) die "unknown argument $1" ;;
	esac
	shift 2 || die "$1 needs a value"
done

[[ -n $endpoint ]] || die "--endpoint is required"
[[ $endpoint =~ ^(https://)?[A-Za-z0-9.-]+(:[0-9]+)?$ ]] || die "--endpoint must be HOST[:PORT] (got $endpoint)"
for v in owner_pub manifest policy; do
	f=${!v}
	[[ -n $f ]] || die "--${v//_/-} is required"
	[[ -s $f ]] || die "$f: missing or empty"
done
[[ $image =~ ^sha256:[0-9a-f]{64}$ ]] || die "--image must be sha256:<64 hex> (got ${image:-nothing})"
request=${request#sha256:}
[[ $request =~ ^[0-9a-f]{64}$ ]] || die "--request must be 64 hex digits (got ${request:-nothing})"
! grep -q REPLACE_ME "$policy" || die "$policy still has REPLACE_ME_BUCKET: pass the deployed policy"
python3 -I - "$owner_pub" "$manifest" <<'PY' || die "owner key or manifest check failed"
import base64, json, sys
key = open(sys.argv[1]).read().strip()
assert len(base64.b64decode(key, validate=True)) == 32, "owner key: not a base64 Ed25519 public key"
m = json.load(open(sys.argv[2]))
assert isinstance(m, dict) and m.get("platform") in ("gcp-tdx", "gcp-snp"), "manifest: not a gcp-tdx or gcp-snp release manifest"
PY
if [[ -n $cli ]]; then
	[[ -x $cli ]] || die "$cli is not executable"
	"$cli" proxy --help >/dev/null 2>&1 || die "$cli has no proxy subcommand (build this branch's client)"
fi
for e in "${extras[@]}"; do
	[[ -f $e ]] || die "--extra $e: not a file"
done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
p=$work/dealpulse-caller
mkdir -p "$p/inputs"
install -m 0644 "$repo/examples/dealpulse/caller/README.md" "$p/README.md"
install -m 0644 "$repo/examples/dealpulse/README.md" "$p/DEALPULSE.md"
install -m 0755 "$repo/examples/dealpulse/caller/run-proxy.sh" "$p/run-proxy.sh"
endpoint=${endpoint#https://}
[[ $endpoint == *:* ]] || endpoint="$endpoint:443"
printf '%s\n' "$endpoint" >"$p/inputs/endpoint"
tr -d ' \n' <"$owner_pub" >"$p/inputs/owner.pub"
echo >>"$p/inputs/owner.pub"
install -m 0644 "$manifest" "$p/inputs/release.json"
install -m 0644 "$policy" "$p/inputs/policy.yaml"
printf '%s\n' "$image" >"$p/inputs/image-id"
printf '%s\n' "$request" >"$p/inputs/request-digest"
if [[ -n $cli ]]; then
	mkdir -p "$p/bin"
	install -m 0755 "$cli" "$p/bin/vopenshell"
fi
if ((${#extras[@]})); then
	mkdir -p "$p/extra"
	for e in "${extras[@]}"; do install -m 0644 "$e" "$p/extra/"; done
fi
git -C "$repo" rev-parse HEAD >"$p/SOURCE" 2>/dev/null || echo unknown >"$p/SOURCE"
(cd "$p" && find . -type f ! -name SHA256SUMS -printf '%P\n' | LC_ALL=C sort | xargs -d '\n' sha256sum >SHA256SUMS)

mkdir -p "$(dirname "$out")"
tar -C "$work" --owner=0 --group=0 --numeric-owner --sort=name -czf "$out" dealpulse-caller
echo "$(sha256sum "$out" | cut -d' ' -f1)  $out"
echo "policy sha256 $(sha256sum "$policy" | cut -d' ' -f1), image $image, request $request, endpoint $endpoint"
