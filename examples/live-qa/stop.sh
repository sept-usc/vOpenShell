#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Live Q&A demo: deletes the demo VM that start.sh created.
# Usage: examples/live-qa/stop.sh [--dir DIR]
set -euo pipefail
DEMO_DIR="${HOME}/.vopenshell-live-qa"
[[ "${1:-}" == --dir ]] && DEMO_DIR="$2"
# shellcheck source=/dev/null
. "$DEMO_DIR/demo.env"
${VOS_GCLOUD:-gcloud} compute instances delete "$VM" --zone "${VOS_ZONE:-us-central1-a}" \
	${VOS_GCP_PROJECT:+--project "$VOS_GCP_PROJECT"} --quiet
rm -f "$DEMO_DIR/demo.env"
