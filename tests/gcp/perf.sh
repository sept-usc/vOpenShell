#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Timings on one real confidential VM, a new boot per sample: boot to
# GATEWAY_READY, pre-deploy verification, deployment to CLOSED, verification of
# the deployment, and unsigned calls with a new TLS connection each. Images are
# the demo agent, and the demo agent plus incompressible padding, because work
# that reads the image grows with its size.
#
# Usage: VOS_GCP_PROJECT=... tests/gcp/perf.sh --label NAME [--reps N] [--pad-mib M]... --yes
# Run it from the tree whose out/ and release.json should be measured. It writes
# $VOS_PERF_DIR/<label>.csv and deletes its VM at the end.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=platforms/gcp-snp/deploy/lib.sh
source "${VOS_REPO_FOR_LIB:-$here/../..}/platforms/gcp-snp/deploy/lib.sh"
REPO="$(pwd)"
OUT="$REPO/out"
label="" reps=3 pads=() yes=0
while (($#)); do
	case "$1" in
		--label) label="$2"; shift 2 ;;
		--reps) reps="$2"; shift 2 ;;
		--pad-mib) pads+=("$2"); shift 2 ;;
		--yes) yes=1; shift ;;
		*) echo "unknown argument $1" >&2; exit 2 ;;
	esac
done
[[ -n "$label" && -n "${VOS_GCP_PROJECT:-}" ]] || { echo "--label and VOS_GCP_PROJECT are required" >&2; exit 2; }
((${#pads[@]})) || pads=(0 400)
((yes)) || { printf 'would measure %s: pads %s MiB, %s reps, one VM\n' "$label" "${pads[*]}" "$reps"; exit 0; }
BIN="$OUT/vopenshell/vopenshell"
M="$OUT/gcp-snp/prod/release.json"
TAR="$OUT/images/demo-agent-vos1.tar"
POLICY="$REPO/examples/private-agent/policy.yaml"
STAMP="$(date -u +%Y%m%d%H%M%S)"
NAME="vos-test-perf-$STAMP"
DIR="${VOS_PERF_DIR:-$HOME/perf}"
RUN="$DIR/$label-$STAMP"
mkdir -p "$RUN"
chmod 0700 "$RUN"
CSV="$DIR/$label.csv"
[[ -s "$CSV" ]] || echo "label,pad_mib,rep,tar_bytes,boot_s,verify_pre_s,deploy_s,verify_post_s,call_p50_ms,call_p95_ms,call_ok,deploy_rc" >"$CSV"
"$BIN" keygen --out "$RUN/owner.key" >/dev/null
TRUST=(--manifest "$M")
CLI=("$BIN" --state-dir "$RUN/client")
IP=""
gc() { "$GCLOUD" "$@" --project "$VOS_GCP_PROJECT" --zone "$VOS_ZONE"; }
cleanup() { gc compute instances delete "$NAME" --quiet >/dev/null 2>&1 || true; }
trap cleanup EXIT
now() { date +%s.%N; }
since() { python3 -c "import sys; print(round($(now)-$1,2))"; }

fresh_boot() {
	if ! gc compute instances describe "$NAME" --format='value(name)' >/dev/null 2>&1; then
		"$REPO/platforms/gcp-snp/deploy/create-vm.sh" --platform gcp-snp --variant prod --owner-pub "$RUN/owner.key.pub" \
			--access public --name "$NAME" --ttl "$(date -u -d '+2 days' +%Y%m%d)" --yes >"$RUN/create-vm.log" 2>&1
	else
		[[ "$(gc compute instances describe "$NAME" --format='value(status)')" == TERMINATED ]] ||
			gc compute instances stop "$NAME" --quiet >/dev/null 2>&1 || true
		gc compute instances start "$NAME" --quiet >/dev/null 2>&1
	fi
	IP="$(gc compute instances describe "$NAME" --format='value(networkInterfaces[0].accessConfigs[0].natIP)')"
	local i
	for i in $(seq 1 180); do
		[[ "$(curl -sk --max-time 3 "https://${IP}/v1/status" | jq -r '.phase // empty' 2>/dev/null)" == gateway_ready ]] && return 0
		sleep 2
	done
	return 1
}

# pad_tar MIB: the demo agent's image plus MIB of random bytes in one layer.
pad_tar() {
	local mib="$1" tar="$RUN/pad-$1.tar" tag="vos-perf-pad-$1:$STAMP"
	if [[ "$mib" == 0 ]]; then
		printf '%s' "$TAR"
		return
	fi
	if [[ ! -f "$tar" ]]; then
		docker load -q -i "$TAR" >/dev/null
		docker build -q -t "$tag" - >/dev/null <<<"FROM vopenshell/demo-agent:vos1
USER 0
RUN dd if=/dev/urandom of=/opt/pad bs=1M count=$mib status=none
USER 1500:1500"
		docker save -o "$tar" "$tag"
		docker image rm "$tag" >/dev/null
	fi
	printf '%s' "$tar"
}

percentile() { python3 -c "
import sys
v = sorted(float(x) for x in open(sys.argv[1]) if x.strip())
print(round(v[min(len(v) - 1, int(len(v) * float(sys.argv[2])))] * 1000, 1) if v else '')" "$1" "$2"; }

for pad in "${pads[@]}"; do
	tar="$(pad_tar "$pad")"
	size="$(stat -c %s "$tar")"
	for rep in $(seq 1 "$reps"); do
		t="$(now)"
		fresh_boot
		boot="$(since "$t")"
		pub="$(cat "$RUN/owner.key.pub")"
		t="$(now)"
		"${CLI[@]}" verify --endpoint "$IP" --owner-pub "$pub" "${TRUST[@]}" --access public --stage pre-deploy >/dev/null 2>&1 || true
		vpre="$(since "$t")"
		cat >"$RUN/deploy.toml" <<-EOF
			format = 5

			[agent]
			name = "perf"
			command = ["/usr/local/bin/python3", "/app/server.py", "--host", "127.0.0.1", "--port", "8080"]
			env = { DEMO_SANDBOX = "perf", DEMO_GREETING = "perf" }

			[agent.image]
			tar = "$tar"

			[policy]
			access = "public"

			[[policy.routes]]
			name = ""
			port = 8080

			[policy.openshell]
			file = "$POLICY"
		EOF
		rc=0
		t="$(now)"
		timeout -k 5 1200 "${CLI[@]}" deploy --endpoint "$IP" --owner-key "$RUN/owner.key" "${TRUST[@]}" --deploy "$RUN/deploy.toml" >"$RUN/deploy-$pad-$rep.txt" 2>&1 || rc=$?
		dep="$(since "$t")"
		t="$(now)"
		"${CLI[@]}" verify --endpoint "$IP" --owner-pub "$pub" "${TRUST[@]}" --access public >/dev/null 2>&1 || true
		vpost="$(since "$t")"
		: >"$RUN/calls.txt"
		ok=0
		for _ in $(seq 1 100); do
			line="$(curl -sk --max-time 10 -o /dev/null -w '%{http_code} %{time_total}' "https://${IP}/agent/perf/" || true)"
			if [[ "$line" == 200\ * ]]; then
				ok=$((ok + 1))
				echo "${line#200 }" >>"$RUN/calls.txt"
			fi
		done
		printf '%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s\n' "$label" "$pad" "$rep" "$size" "$boot" "$vpre" "$dep" "$vpost" \
			"$(percentile "$RUN/calls.txt" 0.5)" "$(percentile "$RUN/calls.txt" 0.95)" "$ok" "$rc" >>"$CSV"
		tail -n 1 "$CSV"
	done
done
