#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Live Q&A demo in a terminal: each line you type is one signed call to the
# Pi agent that start.sh deployed, reusing the saved verification (at most
# 1 hour old, re-checked locally, the endpoint key pinned). The answer is
# printed as Pi writes it.
# Usage: examples/live-qa/ask.sh [--dir DIR]
set -uo pipefail
DEMO_DIR="${HOME}/.vopenshell-live-qa"
[[ "${1:-}" == --dir ]] && DEMO_DIR="$2"
# shellcheck source=/dev/null
. "$DEMO_DIR/demo.env"
export VOPENSHELL_HOME
echo "agent at $ENDPOINT; empty line or Ctrl-D quits"
while IFS= read -r -e -p "> " q && [[ -n "$q" ]]; do
	t0=$(date +%s.%N)
	"$CLI" call --endpoint "$ENDPOINT" --owner-key "$OWNER_KEY" --manifest "$MANIFEST" \
		--access restricted --expect-policy "$POLICY" --reuse-verification 3600 \
		-H 'Content-Type: application/json' -d "$(jq -cn --arg p "$q" '{prompt: $p}')" \
		POST /agent/pi/stream 2>"$DEMO_DIR/last-call.err" |
		while IFS= read -r line; do
			case "$line" in
			data:*\"text_delta\"*) printf '%s' "$(jq -rj '.assistantMessageEvent.delta // empty' <<<"${line#data: }")" ;;
			esac
		done
	printf '\n'
	grep -q "verification reused" "$DEMO_DIR/last-call.err" && v="verification reused" || v="verified afresh"
	printf '  [%s, %.1f s]\n' "$v" "$(echo "$(date +%s.%N) - $t0" | bc)"
done
