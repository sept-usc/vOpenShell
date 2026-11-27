#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Starts the verifying proxy for the DealPulse API from this package's
# published inputs (inputs/). Point your program at the printed address:
#
#   ./run-proxy.sh                         # every request verified
#   ./run-proxy.sh --reverify-after 300    # reuse a verified connection for 5 min
#   ./run-proxy.sh --tdx-anchor td         # gcp-tdx: do not rely on Google's vTPM
#
# Extra arguments go to `vopenshell proxy` (see `vopenshell proxy --help`),
# e.g. --listen 127.0.0.1:9000 (default 127.0.0.1:8480).
# Environment: VOPENSHELL (the client, default ./bin/vopenshell),
# VOPENSHELL_HOME (local state, default
# ~/.vopenshell: collateral cache and the last verification's record).
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
in=$here/inputs
cli=${VOPENSHELL:-$here/bin/vopenshell}
for f in endpoint owner.pub release.json policy.yaml image-id request-digest; do
	[[ -s $in/$f ]] || {
		echo "run-proxy.sh: missing $in/$f" >&2
		exit 2
	}
done
[[ -x $cli ]] || {
	echo "run-proxy.sh: no client at $cli (set VOPENSHELL, or build it: README)" >&2
	exit 2
}

exec "$cli" proxy \
	--endpoint "$(<"$in/endpoint")" \
	--owner-pub "$(<"$in/owner.pub")" \
	--manifest "$in/release.json" \
	--access public \
	--expect-policy "$in/policy.yaml" \
	--expect-image "$(<"$in/image-id")" \
	--expect-deploy "$(<"$in/request-digest")" \
	--route /agent/dealpulse \
	"$@"
