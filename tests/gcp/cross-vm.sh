#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Cross-VM counterexamples on real evidence, offline. Two VMs of one run
# (tests/gcp/run.sh) each produced genuine evidence of a closed deployment.
# Splicing their parts, or presenting one VM's evidence on the other's TLS
# connection or for the other's challenge, must fail:
#
#   1. VM 1's hardware report (gcp-snp: the SNP report; gcp-tdx: the TD
#      quote) in VM 2's bundle;
#   2. VM 1's vTPM quote and AK in VM 2's bundle;
#   3. VM 1's hardware report, quote and AK with VM 2's ledger and live
#      record;
#   4. VM 1's whole bundle over VM 2's TLS connection (a relay that answers a
#      connection to VM 2 with VM 1's evidence);
#   5. VM 1's whole bundle as the answer to VM 2's challenge (nonce).
#
# The hardware report and the vTPM quote are linked by measured guest code
# (rd in the report data, qd = H(rd, H(report)) in the quote), not by
# hardware; these checks show that genuine parts of two real machines do
# not combine into a passing result. They do not test a compromised guest.
#
# With a gcp-tdx MANIFEST that carries RTMR references (tdx.firmware_sha384,
# rtmr1, rtmr2 and rtmr0), the five run again in td mode (--tdx-anchor td,
# where the TD quote's REPORTDATA alone binds the ledger and the vTPM only
# corroborates; so check 1 expects no particular platform.tpm.quote
# status), after both bundles' own evidence passes in td mode, and then:
#
#   6. VM 1's CC event log in VM 2's bundle (td mode): FAIL on
#      boot.tdx_ccel when the two quotes' RTMRs differ; when they are equal
#      (the same image on the same kind of host), PASS: the log is bound to
#      the registers it replays to, not to a VM, and explains them only.
#
# Usage: tests/gcp/cross-vm.sh [--platform gcp-snp|gcp-tdx] RUN_DIR MANIFEST
#                              [NAME1:ACCESS1 NAME2:ACCESS2]
#   --platform   the VMs' platform (default: MANIFEST's platform); it picks
#                the evidence's hardware report (snp, tdx) and its claim
#                (platform.snp.report_data, platform.tdx.report_data)
#   NAME:ACCESS  a VM's file prefix in RUN_DIR and the access mode it booted
#                with (default: pv:private pb:public, the private and public
#                VMs of run.sh). RUN_DIR holds, per VM, NAME-deployed.json
#                (the saved bundle), NAME-binding ("NONCE SPKI" of that bundle)
#                and NAME.pub (the owner public key), plus the state-*/
#                collateral directories of the run (VCEKs or Intel TCB
#                collateral, AK intermediates).
# Prints one PASS/FAIL line per check (7, and 8 more with RTMR references,
# their descriptions starting "td mode: "); exit 0 if every check passed, 3
# if an input is missing.
# Conditions passed to expect are single-quoted and evaluated there, so the
# linter sees neither their expansions nor what they use.
# shellcheck disable=SC2016,SC2034,SC2329

set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
usage="usage: cross-vm.sh [--platform gcp-snp|gcp-tdx] RUN_DIR MANIFEST [NAME1:ACCESS1 NAME2:ACCESS2]"
PLATFORM=""
if [[ "${1:-}" == --platform ]]; then
	PLATFORM="${2:?$usage}"
	shift 2
fi
RUN="${1:?$usage}"
M="${2:?$usage}"
A="${3:-pv:private}"
B="${4:-pb:public}"
CLI="${VOS_CLI:-${here}/../../out/vopenshell/vopenshell}"
V1="${A%%:*}"
A1="${A#*:}"
V2="${B%%:*}"
A2="${B#*:}"
for acc in "$A1" "$A2"; do
	case "$acc" in restricted | public) ;; *) echo "error: bad access mode '$acc' ($usage)" >&2; exit 3 ;; esac
done
[[ "$V1" != "$V2" ]] || { echo "error: give two different VMs" >&2; exit 3; }
for v in "$V1" "$V2"; do
	for f in "$v-deployed.json" "$v-binding" "$v.pub"; do
		[[ -f "$RUN/$f" ]] || { echo "error: missing $RUN/$f" >&2; exit 3; }
	done
done
[[ -x "$CLI" ]] || { echo "error: missing $CLI (set VOS_CLI)" >&2; exit 3; }
MP="$(jq -r '.platform // empty' "$M" 2>/dev/null || true)"
[[ -n "$PLATFORM" ]] || PLATFORM="$MP"
[[ "$PLATFORM" == "$MP" ]] || { echo "error: --platform $PLATFORM, but $M is for '${MP:-no platform}'" >&2; exit 3; }
# HW: the bundle's hardware report; BIND: the claim binding it to rd.
case "$PLATFORM" in
	gcp-snp) HW=snp WHAT="SNP report" ;;
	gcp-tdx) HW=tdx WHAT="TD quote" ;;
	*) echo "error: unknown platform '$PLATFORM' ($usage)" >&2; exit 3 ;;
esac
BIND="platform.${HW}.report_data"
# TD: 1 for a gcp-tdx manifest with RTMR references (the td variant runs).
TD=0
if [[ "$PLATFORM" == gcp-tdx ]]; then
	case "$(jq -r '[.tdx.firmware_sha384, .tdx.rtmr1, .tdx.rtmr2, .tdx.rtmr0] | map(. != null)
		| if all then "all" elif any then "some" else "none" end' "$M")" in
		all) TD=1 ;;
		none) ;;
		*) echo "error: $M has some of the tdx RTMR references but not all" >&2; exit 3 ;;
	esac
fi

read -r N1 K1 <"$RUN/$V1-binding"
read -r N2 K2 <"$RUN/$V2-binding"
P1="$(tr -d '[:space:]' <"$RUN/$V1.pub")"
P2="$(tr -d '[:space:]' <"$RUN/$V2.pub")"
E1="$RUN/$V1-deployed.json"
E2="$RUN/$V2-deployed.json"

# One state directory with both machines' collateral (VCEKs or Intel TCB
# collateral, AK intermediates), so only the evidence decides.
STATE="$RUN/state-cross"
mkdir -p "$STATE/collateral"
for d in "$RUN"/state-*/collateral; do
	[[ -d "$d" && "$d" != "$STATE/collateral" ]] || continue
	cp -r "$d/." "$STATE/collateral/"
done

FAILED=0
# ANCHOR: the TDX anchor mode's argument (none: the CLI's default); TAG:
# what the descriptions of the td variant start with.
ANCHOR=()
TAG=""
# appraise <bundle> <nonce> <peer spki> <owner pub> <access>
appraise() {
	set +e
	OUT="$("$CLI" --state-dir "$STATE" inspect-evidence "$1" --nonce "$2" --peer-spki "$3" \
		--owner-pub "$4" --manifest "$M" --access "$5" "${ANCHOR[@]}" 2>&1)"
	RC=$?
	set -e
}
# expect <description> <condition>
expect() {
	if eval "$2"; then
		printf 'PASS  cross-vm: %s%s\n' "$TAG" "$1"
	else
		printf 'FAIL  cross-vm: %s%s\n' "$TAG" "$1"
		printf '%s\n' "$OUT" | sed 's/^/    /'
		FAILED=1
	fi
}
# has_claim STATUS ID: the last output lists claim ID with STATUS.
has_claim() { grep -qE "^ *$1 .*\[$2\]" <<<"$OUT"; }
failed_ids() { grep -E '^ *failed:' <<<"$OUT" | sed 's/^ *failed: //' | tr '\n' ' ' | sed 's/ $//'; }

# combinations: the baselines and checks 1 to 5 with ANCHOR.
combinations() {
	appraise "$E2" "$N2" "$K2" "$P2" "$A2"
	expect "VM 2's own evidence: PASS (baseline)" '[[ $RC == 0 ]]'
	appraise "$E1" "$N1" "$K1" "$P1" "$A1"
	expect "VM 1's own evidence: PASS (baseline)" '[[ $RC == 0 ]]'

	jq --arg hw "$HW" --slurpfile a "$E1" '.[$hw] = $a[0][$hw]' "$E2" >"$RUN/x-report.json"
	appraise "$RUN/x-report.json" "$N2" "$K2" "$P2" "$A2"
	if [[ -z "$TAG" ]]; then
		expect "VM 1's ${WHAT} in VM 2's bundle: FAIL on the report data and the quote binding ($(failed_ids))" \
			'[[ $RC == 1 ]] && has_claim FAIL "$BIND" && has_claim FAIL "platform.tpm.quote"'
	else
		# The vTPM quote only corroborates in td mode.
		expect "VM 1's ${WHAT} in VM 2's bundle: FAIL on the report data ($(failed_ids))" \
			'[[ $RC == 1 ]] && has_claim FAIL "$BIND"'
	fi

	jq --slurpfile a "$E1" '.tpm = $a[0].tpm' "$E2" >"$RUN/x-quote.json"
	appraise "$RUN/x-quote.json" "$N2" "$K2" "$P2" "$A2"
	expect "VM 1's vTPM quote and AK in VM 2's bundle: FAIL ($(failed_ids))" \
		'[[ $RC == 1 ]] && has_claim FAIL "$BIND"'

	jq --arg hw "$HW" --slurpfile a "$E1" '.[$hw] = $a[0][$hw] | .tpm = $a[0].tpm' "$E2" >"$RUN/x-platform.json"
	appraise "$RUN/x-platform.json" "$N2" "$K2" "$P2" "$A2"
	expect "VM 1's report, quote and AK with VM 2's ledger: FAIL ($(failed_ids))" \
		'[[ $RC == 1 ]] && has_claim FAIL "$BIND"'

	appraise "$E1" "$N1" "$K2" "$P1" "$A1"
	expect "VM 1's evidence over VM 2's TLS connection (relay): FAIL on the channel binding ($(failed_ids))" \
		'[[ $RC == 1 ]] && has_claim FAIL "channel.endpoint_key"'

	appraise "$E1" "$N2" "$K1" "$P1" "$A1"
	expect "VM 1's evidence as the answer to VM 2's challenge: FAIL on freshness ($(failed_ids))" \
		'[[ $RC == 1 ]] && has_claim FAIL "freshness.nonce"'
}

echo "VM 1: $V1 ($A1 access), VM 2: $V2 ($A2 access), platform $PLATFORM"
combinations
if ((TD)); then
	ANCHOR=(--tdx-anchor td)
	TAG="td mode: "
	combinations
	# 6. A CC event log moved between the bundles.
	rtmrs="$(python3 -I - "$E1" "$E2" <<-'EOF'
		import base64, json, sys
		b = [json.load(open(p))["tdx"] for p in sys.argv[1:3]]
		if not all(isinstance(t.get("ccel_b64"), str) for t in b):
		    print("missing")
		else:
		    r = [base64.b64decode(t["quote_b64"], validate=True)[376:568] for t in b]
		    print("equal" if r[0] == r[1] else "differ")
	EOF
	)" || rtmrs="unreadable"
	jq --slurpfile a "$E1" '.tdx.ccel_b64 = $a[0].tdx.ccel_b64' "$E2" >"$RUN/x-ccel.json"
	appraise "$RUN/x-ccel.json" "$N2" "$K2" "$P2" "$A2"
	case "$rtmrs" in
		differ)
			expect "VM 1's CC event log in VM 2's bundle, whose RTMRs differ from VM 1's: FAIL on boot.tdx_ccel ($(failed_ids))" \
				'[[ $RC == 1 ]] && has_claim FAIL "boot.tdx_ccel"'
			;;
		equal)
			expect "VM 1's CC event log in VM 2's bundle, whose RTMRs are VM 1's: PASS, the log is bound to the registers it replays to, not to a VM" \
				'[[ $RC == 0 ]] && has_claim PASS "boot.tdx_ccel"'
			;;
		*)
			expect "VM 1's CC event log in VM 2's bundle: both deployed bundles carry a CC event log and a TD quote (${rtmrs})" 'false'
			;;
	esac
fi

exit "$FAILED"
