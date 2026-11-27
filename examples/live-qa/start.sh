#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Live Q&A demo, step 1: one SEV-SNP VM in restricted access, the Pi agent
# (examples/pi-agent/deploy.toml: a model on OpenRouter, no tools) deployed
# on it, and one verification at stage deployed saved for reuse. Writes
# $DEMO_DIR/demo.env for web.py and ask.sh. stop.sh deletes the VM.
#
# Usage: examples/live-qa/start.sh --openrouter-key-file FILE [--image NAME]
#                                  [--dir DIR] [--yes]
#   --openrouter-key-file  a file holding the OpenRouter API key (read into
#                          the deploy's environment only, never an argument)
#   --image                appliance image (default: out/gcp-snp/prod/release.json)
#   --dir                  demo state (default: ~/.vopenshell-live-qa)
# Needs the same environment as platforms/gcp-snp/deploy/create-vm.sh, the
# built CLI (out/vopenshell/vopenshell) and out/images/pi-agent-vos1.tar.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
KEY_FILE="" IMAGE="" DEMO_DIR="${HOME}/.vopenshell-live-qa" YES=()
while (($#)); do
	case "$1" in
	--openrouter-key-file) KEY_FILE="$2"; shift 2 ;;
	--image) IMAGE="$2"; shift 2 ;;
	--dir) DEMO_DIR="$2"; shift 2 ;;
	--yes) YES=(--yes); shift ;;
	*) echo "unknown argument $1" >&2; exit 3 ;;
	esac
done
[[ -r "$KEY_FILE" ]] || { echo "--openrouter-key-file FILE is required" >&2; exit 3; }
CLI="$ROOT/out/vopenshell/vopenshell"
M="$ROOT/out/gcp-snp/prod/release.json"
EX="$ROOT/examples/pi-agent"
[[ -x "$CLI" && -r "$M" && -r out/images/pi-agent-vos1.tar ]] ||
	{ echo "build first: scripts/build-vopenshell.sh, the image (release.json), scripts/build-pi-agent.sh" >&2; exit 3; }
IMAGE="${IMAGE:-$(jq -r .image_name "$M")}"
mkdir -p "$DEMO_DIR"; chmod 700 "$DEMO_DIR"
export VOPENSHELL_HOME="$DEMO_DIR/state"
[[ -r "$DEMO_DIR/owner.key" ]] || "$CLI" keygen --out "$DEMO_DIR/owner.key" >/dev/null
PUB="$(tr -d '[:space:]' <"$DEMO_DIR/owner.key.pub")"
VM="vos-live-qa-$(date -u +%Y%m%d-%H%M)"

echo "==> creating $VM from $IMAGE (restricted access; only the owner's public key goes in)"
platforms/gcp-snp/deploy/create-vm.sh --platform gcp-snp --owner-pub "$PUB" --access restricted \
	--image "$IMAGE" --name "$VM" "${YES[@]}" | grep '==>' || true
IP="$(${VOS_GCLOUD:-gcloud} compute instances describe "$VM" --zone "${VOS_ZONE:-us-central1-a}" \
	${VOS_GCP_PROJECT:+--project "$VOS_GCP_PROJECT"} --format='value(networkInterfaces[0].accessConfigs[0].natIP)')"
E="$IP:443"
t0=$SECONDS
until "$CLI" verify --endpoint "$E" --owner-pub "$PUB" --manifest "$M" --access restricted \
	--stage pre-deploy >/dev/null 2>&1; do
	((SECONDS - t0 > 600)) && { echo "the VM was not ready after 600 s" >&2; exit 1; }
	sleep 10
done
echo "==> booted, verified at stage pre-deploy after $((SECONDS - t0)) s"

echo "==> deploying the Pi agent (verifies first, sends the key only after that, waits for CLOSED, verifies again)"
OPENROUTER_API_KEY="$(<"$KEY_FILE")" "$CLI" deploy --endpoint "$E" --owner-key "$DEMO_DIR/owner.key" \
	--manifest "$M" --deploy "$EX/deploy.toml" | grep -E '^deploy:|^Verdict' || true

echo "==> verifying at stage deployed against the promised policy, saved for reuse"
"$CLI" call --endpoint "$E" --owner-key "$DEMO_DIR/owner.key" --manifest "$M" --access restricted \
	--expect-policy "$EX/policy.yaml" --reuse-verification 3600 GET /agent/pi/ | jq -c '{model, tools, uid}'
cat >"$DEMO_DIR/demo.env" <<EOF
VM=$VM
ENDPOINT=$E
OWNER_KEY=$DEMO_DIR/owner.key
MANIFEST=$M
POLICY=$EX/policy.yaml
CLI=$CLI
VOPENSHELL_HOME=$VOPENSHELL_HOME
EOF
echo "==> ready: $E. Next: python3 examples/live-qa/web.py --dir $DEMO_DIR (or examples/live-qa/ask.sh)"
