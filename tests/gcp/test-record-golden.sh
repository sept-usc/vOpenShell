#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Checks platforms/gcp-snp/deploy/record-golden.sh without a cloud project,
# a VM or a build: what it records, what it keeps and what it refuses.
#
# The build is a fake out/<platform>/prod/ (release.json, tiny uki.efi and
# disk.raw, their SHA256SUMS) and the VM a generated evidence file, both
# from tests/gcp/tdx_fake.py: on gcp-tdx a TD quote (version 4) whose RTMRs
# are the replay of a CC event log that follows the RTMR0 template, with the
# firmware of platforms/gcp-tdx/firmware.json, a release whose Secure Boot
# events are made up, and an AK certificate whose GCE instance identity
# names the instance. A `python3` first in PATH answers `secureboot.py
# predict` and `secureboot.py rtmr` from tdx_fake.py's files (the fake build
# has no real UKI) and runs everything else, `secureboot.py ccel` included,
# on the real Python. A stub vopenshell CLI appraises the evidence
# against the manifest it is given as the verifier would for the claims the
# script reads (golden PCRs, MRTD, RTMR0 to RTMR3 with the hosts' TD
# attributes and XFAM, the CC event log's replay, MROWNER against
# --expect-gce-instance and the AK certificate's instance), refuses
# --tdx-anchor and --expect-gce-instance without RTMR references (exit 2),
# saves the evidence and caches Intel collateral in its state directory; STUB_FAIL,
# STUB_PASS and STUB_INFO set a claim's status (CLAIM or CLAIM@MODE), and
# STUB_OMIT leaves a claim out. VOS_GCLOUD is a gcloud stub (an instance's
# ID, address and machine type, the project's number); a `gcloud` first in
# PATH fails if it is ever called, and CLOUDSDK_CONFIG is an empty
# directory.
#
#   1. A gcp-tdx release with RTMR references, from a VM on a host it lists:
#      with --instance, the golden PCRs and the minimum
#      tcbEvaluationDataNumber are written and every other member of
#      release.json is kept; the appraisals are td+vtpm (the TOFU one) and
#      both td+vtpm and td (the final ones, of the completed manifest in the
#      work directory, which then replaces release.json, the previous one
#      kept as release.json.bak), each with --expect-gce-instance
#      PROJECT_NUMBER/ZONE/ID, and MROWNER is checked. With --endpoint alone,
#      no instance is expected and the project is not read.
#   2. RTMR0 of a host the release does not list: only the ACPI tables
#      differ (the entry's label is the host with the same other slots), the
#      TD HOB differs (the label is the instance's machine type, or without
#      --instance the default machine type made unique), or the TD
#      attributes differ: the host entry is printed and nothing is recorded;
#      --add-host adds it (the ACPI triple to the host of that label, or a
#      new host with its TD attributes and XFAM), with a warning, and the
#      final appraisals pass; --add-host with the label of a host whose
#      other slots differ is refused. On a release that already has golden
#      PCRs (and one added by hand), only --add-host proceeds without
#      --force: it keeps them and the minimum and adds the ACPI triple, and
#      refuses a VM whose PCR 0 differs, and --tdx-min-tcb-eval. An entry
#      that would make 65 RTMR0 candidates is refused.
#   3. Refused outright, release.json unchanged: RTMR0's CFV or a Secure
#      Boot slot differs (also with --add-host); the quote's MRTD is not
#      the firmware's (with the firmware hint); release.json's CFV is not
#      its firmware's in firmware.json; RTMR1 or RTMR2 differs from what
#      the build gives (in the quote and release.json), or the quote's
#      RTMR2 from release.json's (by the CLI's claim, and by the script's
#      own check when the CLI passes it); release.json's Secure Boot or db
#      authority events of RTMR0 (which the VM's are) are not the build's;
#      MROWNER names another instance (by the CLI's claim, and by the
#      script's own check when the CLI passes it); an event in RTMR3; no CC
#      event log; a claim that must pass (platform.tdx,
#      platform.tdx.report_data, platform.tdx.mrowner, boot.tdx_mrtd,
#      boot.tdx_rtmr1 to boot.tdx_rtmr3) given INFO, or left out;
#      --add-host when RTMR0 matches, with a malformed label, or for a
#      release without RTMR references; a release with some of the RTMR
#      references only; a final appraisal that does not pass in td mode
#      (release.json is unchanged then); and, should the CLI's
#      boot.tdx_rtmr0 disagree with the CC event log (a failure for a host
#      release.json lists, a pass with another db) or its boot.tdx_mrtd
#      with firmware.json (a pass with another MRTD), the script's own
#      comparison.
#   4. A gcp-tdx release without RTMR references and a gcp-snp release are
#      recorded as before: no --tdx-anchor or --expect-gce-instance, an
#      all-zero MRTD in the TOFU manifest and .tdx = {mrtd, min} written on
#      gcp-tdx, the TCB floor on gcp-snp, and one final appraisal; a
#      release.json with golden PCRs is refused without --force, as before.
#
# Usage: tests/gcp/test-record-golden.sh

# The bash -c scripts are single-quoted on purpose: they expand in the
# child shell.
# shellcheck disable=SC2016
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
case "${1:-}" in
	"") ;;
	-h | --help)
		sed -n '2,/^$/p' "${BASH_SOURCE[0]}" | sed -e '$d' -e 's/^# \{0,1\}//'
		exit 0
		;;
	*)
		echo "unknown argument: $1" >&2
		exit 2
		;;
esac
repo="$(cd "${here}/../.." && pwd)"
script="${repo}/platforms/gcp-snp/deploy/record-golden.sh"
for c in jq sha256sum timeout; do
	command -v "$c" >/dev/null || { echo "$c is required" >&2; exit 2; }
done
py="$(command -v python3)" || { echo "python3 is required" >&2; exit 2; }
export PYTHONDONTWRITEBYTECODE=1

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/guard" "$tmp/bin" "$tmp/cloudsdk"
cat >"$tmp/guard/gcloud" <<'EOF'
#!/bin/sh
echo "the real gcloud was called: $*" >>"${GUARD_LOG:?}"
exit 97
EOF
# secureboot.py predict and rtmr need the build's UKI and disk: the stub
# files answer them. Everything else runs on the real Python.
cat >"$tmp/bin/python3" <<EOF
#!/bin/sh
if [ "\$1" = -I ] && [ "\${2##*/}" = secureboot.py ]; then
	case "\$3" in
		predict) cat "\${STUB_PREDICT:?}"; exit ;;
		rtmr) cat "\${STUB_RTMR:?}"; exit ;;
	esac
fi
exec "$py" "\$@"
EOF
chmod 0755 "$tmp/guard/gcloud" "$tmp/bin/python3"

# The gcloud stub (on the real Python).
{
	printf '#!%s\n' "$py"
	cat <<'EOF'
import os, sys

a = sys.argv[1:]
with open(os.environ["STUB_LOG"], "a") as f:
    f.write("gcloud " + " ".join(a) + "\n")
fmt = next((x for x in a if x.startswith("--format=")), "")
if a[:3] == ["compute", "instances", "describe"]:
    print({"--format=value(id)": os.environ.get("STUB_INSTANCE_ID", "5112158352635638038"),
           "--format=value(networkInterfaces[0].accessConfigs[0].natIP)": "127.0.0.1",
           "--format=value(machineType.basename())": "c3-standard-8"}[fmt])
    sys.exit(0)
if a[:2] == ["projects", "describe"] and fmt == "--format=value(projectNumber)":
    print("472298266701")
    sys.exit(0)
sys.stderr.write("stub: unexpected call: %s\n" % " ".join(a))
sys.exit(2)
EOF
} >"$tmp/gcloud"

# The stub CLI (on the real Python): `[--state-dir D] --json verify ...`.
{
	printf '#!%s\n' "$py"
	cat <<'EOF'
import base64, hashlib, json, os, shutil, sys
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.environ["TRG_REPO"], "scripts", "lib"))
import secureboot as sb

a = sys.argv[1:]
with open(os.environ["STUB_LOG"], "a") as f:
    f.write("cli " + " ".join(a) + "\n")
state = None
if a[:1] == ["--state-dir"]:
    state, a = a[1], a[2:]
if a[:2] != ["--json", "verify"]:
    sys.exit("stub CLI: unexpected call %r" % a)
o = dict(zip(a[2::2], a[3::2]))
m = json.load(open(o["--manifest"]))
ev = json.load(open(os.environ["STUB_EVIDENCE"]))
tdx = m.get("tdx") or {}
refs = all(tdx.get(k) is not None for k in ("firmware_sha384", "rtmr1", "rtmr2", "rtmr0"))
for flag in ("--tdx-anchor", "--expect-gce-instance"):
    if flag in o and not refs:
        sys.stderr.write("error: %s needs a gcp-tdx manifest with RTMR references\n" % flag)
        sys.exit(2)
mode = o.get("--tdx-anchor", "td+vtpm" if refs else "")
st = lambda ok: "pass" if ok else "fail"
hw = m["platform"][4:]
c = {k: "pass" for k in ("platform.%s" % hw, "platform.%s.report_data" % hw, "platform.tpm.ak_cert",
                         "platform.tpm.quote", "freshness.nonce", "ledger.replay", "ledger.owner_key", "access.mode",
                         "channel.endpoint_key", "boot.release_id")}
pcrs = ev["tpm"]["pcrs"]
c["boot.golden_pcrs"] = st(m["golden_pcrs"] and all(pcrs.get(k) == v for k, v in m["golden_pcrs"].items()))
c["boot.firmware"] = st(m["golden_pcrs"].get("0") == pcrs["0"])
if hw == "tdx":
    q = sb.tdx_quote_fields(base64.b64decode(ev["tdx"]["quote_b64"]))
    c["boot.tdx_mrtd"] = st(tdx["mrtd"] == q["mrtd"].hex() and any(q["mrtd"]))
if refs:
    c["boot.tdx_rtmr1"] = st(tdx["rtmr1"] == q["rtmrs"][1].hex())
    c["boot.tdx_rtmr2"] = st(tdx["rtmr2"] == q["rtmrs"][2].hex())
    c["boot.tdx_rtmr3"] = st(not any(q["rtmrs"][3]))
    r0, x = tdx["rtmr0"], bytes.fromhex
    release = {"secure_boot": [x(d) for d in r0["secure_boot"]], "db_authority": x(r0["db_authority"])}
    c["boot.tdx_rtmr0"] = st(any(
        sb.rtmr0_tdx(x(h["td_hob"]), x(r0["cfv"]), release, [x(d) for d in acpi], [x(d) for d in h["boot_variables"]])
        == q["rtmrs"][0] and int(h["td_attributes"], 16) == q["td_attributes"] and int(h["xfam"], 16) == q["xfam"]
        for h in r0["hosts"] for acpi in h["acpi"]))
    if "ccel_b64" in ev["tdx"]:
        events, _ = sb.parse_ccel(base64.b64decode(ev["tdx"]["ccel_b64"]))
        c["boot.tdx_ccel"] = st(sb.replay_ccel(events) == q["rtmrs"])
    else:
        c["boot.tdx_ccel"] = "info"
    # Every expectation: the local one and the AK certificate's instance.
    want = [i for i in (o.get("--expect-gce-instance"), "472298266701/us-central1-a/5112158352635638038") if i]
    def mrowner(i):
        p, z, n = i.split("/")
        return hashlib.sha384(json.dumps({"instanceId": int(n), "numericalProjectId": int(p), "zone": z},
                                         separators=(",", ":"), sort_keys=True).encode()).digest()
    c["platform.tdx.mrowner"] = st(os.environ.get("STUB_MROWNER_UNCHECKED") or all(mrowner(i) == q["mrowner"] for i in want))
for status, var in (("fail", "STUB_FAIL"), ("pass", "STUB_PASS"), ("info", "STUB_INFO"), (None, "STUB_OMIT")):
    for f in os.environ.get(var, "").split():
        claim, _, only = f.partition("@")
        if not only or only == mode:
            c[claim] = status
c = {k: v for k, v in c.items() if v is not None}
groups = {"S1": ["boot.golden_pcrs", "boot.release_id", "boot.tdx_rtmr1", "boot.tdx_rtmr2", "boot.tdx_rtmr3"],
          "P4": ["boot.firmware", "boot.tdx_mrtd", "boot.tdx_rtmr0", "boot.tdx_ccel"]}
claims, grouped = [], set()
for g, ids in groups.items():
    kids = [{"id": i, "status": c[i]} for i in ids if i in c]
    grouped.update(k["id"] for k in kids)
    status = "fail" if any(k["status"] == "fail" for k in kids) else "pass"
    claims.append({"id": g, "status": status, "children": kids})
claims += [{"id": i, "status": s} for i, s in c.items() if i not in grouped]
bad = any(x["status"] == "fail" for x in claims)
print(json.dumps({"verdict": "FAIL" if bad else "PASS", "tree": {"claims": claims}}))
if "--save-evidence" in o:
    shutil.copy(os.environ["STUB_EVIDENCE"], o["--save-evidence"])
if hw == "tdx" and state is not None:
    # The Intel collateral the client caches (state/collateral/tdx): the
    # raw PCS bodies, the form record-golden.sh reads.
    d = os.path.join(state, "collateral", "tdx")
    os.makedirs(d, exist_ok=True)
    for name, k, ident, n in (("tcb-info.json", "tcbInfo", "TDX", 20), ("qe-identity.json", "enclaveIdentity", "TD_QE", 19)):
        body = json.dumps({k: {"id": ident, "tcbEvaluationDataNumber": n, "issueDate": "2026-10-01", "nextUpdate": "2026-11-01"}})
        with open(os.path.join(d, name), "w") as f:
            json.dump({"body_b64": base64.b64encode(body.encode()).decode(), "chain_der_b64": []}, f)
sys.exit(1 if bad else 0)
EOF
} >"$tmp/cli"
chmod 0755 "$tmp/gcloud" "$tmp/cli"

export VOS_GCLOUD="$tmp/gcloud" STUB_LOG="$tmp/calls.log" GUARD_LOG="$tmp/guard.log" TRG_REPO="$repo"
export PATH="$tmp/bin:$tmp/guard:$PATH" CLOUDSDK_CONFIG="$tmp/cloudsdk"
export STUB_EVIDENCE="$tmp/s/evidence.json" STUB_PREDICT="$tmp/s/predict.json" STUB_RTMR="$tmp/s/rtmr.json"
KEY="cmVjb3JkLWdvbGRlbiB0ZXN0IGtleSwgbm90IHVzZWQ="
INSTANCE=vos-test-tdx-pv-1
EXPECT=472298266701/us-central1-a/5112158352635638038

fails=0
# report <ok|FAIL> <description>
report() {
	echo "$1   $2"
	[[ "$1" == ok ]] || fails=$((fails + 1))
}
# check <description> <command...>: ok if the command succeeds.
check() {
	local what="$1"
	shift
	if "$@"; then report ok "$what"; else report FAIL "$what"; fi
}
# scenario NAME: a fresh fake build and VM (tests/gcp/tdx_fake.py); REL is
# its release.json.
scenario() {
	rm -rf "$tmp/s"
	mkdir -p "$tmp/s"
	"$py" "$here/tdx_fake.py" "$tmp/s" "$1"
	REL="$(echo "$tmp"/s/out/*/prod/release.json)"
	cp "$REL" "$tmp/release.orig"
}
# run [VAR=VALUE...] [ARGS...]: record-golden.sh on the scenario's build
# with only those settings (gcp-tdx unless --platform says otherwise);
# sets rc and out, clears the call log and the work directory first.
run() {
	local envs=()
	while [[ $# -gt 0 && "$1" == *=* ]]; do
		envs+=("$1")
		shift
	done
	: >"$STUB_LOG"
	rm -rf "$tmp/build"
	rc=0
	out="$(env -u VOS_PLATFORM -u VOS_MACHINE_TYPE -u VOPENSHELL_HOME -u STUB_FAIL -u STUB_PASS -u STUB_INFO -u STUB_OMIT \
		-u STUB_MROWNER_UNCHECKED VOS_GCP_PROJECT=vos-test VOS_OUT_DIR="$tmp/s/out" VOS_BUILD_DIR="$tmp/build" "${envs[@]}" \
		timeout 120 bash "$script" --owner-pub "$KEY" --access restricted --cli "$tmp/cli" "$@" </dev/null 2>&1)" || rc=$?
}
# Expectations on the last run.
jq_true() { jq -e "$@" >/dev/null; }
says() { [[ "$out" == *"$1"* ]]; }
exit_is() { [[ "$rc" == "$1" ]]; }
unchanged() { cmp -s "$REL" "$tmp/release.orig" && [[ ! -e "${REL}.bak" ]]; }
cli_calls() { grep -c '^cli ' "$STUB_LOG" || true; }
calls_are() { [[ "$(cli_calls)" == "$1" ]]; }
# cli_call N: the arguments of the CLI's Nth call.
cli_call() { grep '^cli ' "$STUB_LOG" | sed -n "${1}p"; }
# cli_call_has N TEXT: the CLI's Nth call holds TEXT.
cli_call_has() { [[ "$(cli_call "$1")" == *"$2"* ]]; }
# recorded: golden PCRs 0, 2, 4, 7, 11, 12 and 13 are the evidence's, and
# the minimum tcbEvaluationDataNumber the collateral's smaller one (19).
recorded() {
	jq -e --slurpfile e "$tmp/s/evidence.json" \
		'.golden_pcrs == ($e[0].tpm.pcrs | {"0", "2", "4", "7", "11", "12", "13"}) and .tdx.min_tcb_evaluation_data_number == 19' \
		"$REL" >/dev/null
}
# kept_refs [JQ]: release.json's tdx is the original's but for the minimum
# and the change JQ makes to it ($h: the host entry the run took).
kept_refs() {
	local h=null f
	for f in "$tmp"/build/golden/*/host-entry.json; do
		[[ ! -s "$f" ]] || h="$(cat "$f")"
	done
	jq -e --slurpfile o "$tmp/release.orig" --argjson h "$h" \
		"(.tdx | del(.min_tcb_evaluation_data_number)) == (\$o[0].tdx | del(.min_tcb_evaluation_data_number) | ${1:-.})" \
		"$REL" >/dev/null
}
# host_entry_is JQ: the host entry the last run took satisfies JQ.
host_entry_is() { jq -e "$1" "$tmp"/build/golden/*/host-entry.json >/dev/null 2>&1; }
# work_dir: the last run's work directory, which holds the manifest it
# recorded (release.json) before that replaces REL.
work_dir() { echo "$tmp"/build/golden/*; }
# backed_up: REL.bak is the release.json the run started from.
backed_up() { cmp -s "${REL}.bak" "$tmp/release.orig"; }
# recorded_release N [JQ]: REL as a recording on another VM left it (the
# evidence's golden PCRs and the minimum N), changed by JQ; it is then the
# original that `unchanged` and `kept_refs` compare with.
recorded_release() {
	jq --slurpfile e "$tmp/s/evidence.json" --argjson n "$1" \
		'.golden_pcrs = ($e[0].tpm.pcrs | {"0", "2", "4", "7", "11", "12", "13"}) | .tdx.min_tcb_evaluation_data_number = $n | '"${2:-.}" \
		"$REL" >"${REL}.new"
	mv "${REL}.new" "$REL"
	cp "$REL" "$tmp/release.orig"
}
show() { printf '%s\n' "$out" | sed -e 's/^/    /'; }

echo "==> 1. a gcp-tdx release with RTMR references, from a VM on a host it lists"
scenario ok
run --platform gcp-tdx --instance "$INSTANCE"
show
check "--instance: exit 0" exit_is 0
check "  ... golden PCRs 0, 2, 4, 7, 11, 12 and 13 are the evidence's, the minimum the collateral's (19)" recorded
check "  ... every other member of tdx is kept (MRTD, firmware, RTMR1, RTMR2, RTMR0 and its hosts)" kept_refs
check "  ... three appraisals" calls_are 3
check "  ... the TOFU appraisal is td+vtpm with the instance expected" \
	cli_call_has 1 " --stage pre-deploy --tdx-anchor td+vtpm --expect-gce-instance ${EXPECT} --save-evidence "
check "  ... then a td+vtpm appraisal of the completed manifest (in the work directory), with the instance expected" \
	cli_call_has 2 " --manifest $(work_dir)/release.json --stage pre-deploy --tdx-anchor td+vtpm --expect-gce-instance ${EXPECT}"
check "  ... and a td one" \
	cli_call_has 3 " --manifest $(work_dir)/release.json --stage pre-deploy --tdx-anchor td --expect-gce-instance ${EXPECT}"
check "  ... which then replaced release.json (the previous one in release.json.bak)" \
	bash -c 'cmp -s "$1" "$2"' _ "$(work_dir)/release.json" "$REL"
check "  ... (release.json.bak)" backed_up
check "  ... MROWNER was compared with the instance's identity" \
	says 'MROWNER is SHA-384 of {"instanceId":5112158352635638038,"numericalProjectId":472298266701,"zone":"us-central1-a"}'
check "  ... the MRTD with firmware.json, RTMR1 and RTMR2 with the build" \
	bash -c '[[ "$1" == *"is the firmware'"'"'s in "* && "$1" == *"RTMR1 and RTMR2 equal the values computed from the build"* ]]' _ "$out"
check "  ... RTMR0's events with the release's (secureboot.py ccel)" \
	says "the CC event log's RTMR0 events are the template's with the release's CFV and Secure Boot events"
check "  ... both final appraisals passed" says "PASS in td+vtpm and td modes"
check "  ... the project's number was read" grep -qx 'gcloud projects describe vos-test --format=value(projectNumber)' "$STUB_LOG"
scenario ok
run --platform gcp-tdx --endpoint 127.0.0.1:443
check "--endpoint alone: exit 0, three appraisals" bash -c '[[ $1 == 0 && $2 == 3 ]]' _ "$rc" "$(cli_calls)"
check "  ... recorded" recorded
check "  ... every other member of tdx kept" kept_refs
check "  ... no instance expected, and gcloud not called" \
	bash -c '! grep -q -- "--expect-gce-instance" "$1" && ! grep -q "^gcloud " "$1"' _ "$STUB_LOG"

echo "==> 2. RTMR0 of a host the release does not list"
scenario acpi-b
run --platform gcp-tdx --instance "$INSTANCE"
show
check "another ACPI triple: exit 1 after one appraisal" bash -c '[[ $1 == 1 && $2 == 1 ]]' _ "$rc" "$(cli_calls)"
check "  ... release.json unchanged" unchanged
check "  ... the entry is labelled as the host with the same other slots, whose ACPI triple it lacks" \
	host_entry_is '.label == "c3-standard-4" and (.acpi | length) == 1 and .td_attributes == "0000000010000000" and .xfam == "00000000000602e7"'
check "  ... it is printed, and the script says how to add it" \
	bash -c '[[ "$1" == *"\"label\": \"c3-standard-4\","* && "$1" == *"TOFU stopped: RTMR0 matches no host of "* &&
		"$1" == *"run again with --add-host c3-standard-4 to add it to release.json (its ACPI triple joins the host c3-standard-4, whose other slots are the same)"* ]]' _ "$out"
run --platform gcp-tdx --instance "$INSTANCE" --add-host c3-standard-4
check "  ... --add-host c3-standard-4: exit 0, three appraisals" bash -c '[[ $1 == 0 && $2 == 3 ]]' _ "$rc" "$(cli_calls)"
check "  ... after a warning that names the host's slots as first-use recordings" \
	says "warning: --add-host c3-standard-4: adding this VM's host entry, taken on first use from its CC event log and quote"
check "  ... recorded" recorded
check "  ... the ACPI triple joins host c3-standard-4, nothing else of tdx changes" \
	kept_refs '.rtmr0.hosts[0].acpi += $h.acpi'
scenario hob
run --platform gcp-tdx --instance "$INSTANCE"
check "another TD HOB, --instance: exit 1, release.json unchanged" bash -c '[[ $1 == 1 ]]' _ "$rc"
check "  ... (unchanged)" unchanged
check "  ... the entry is labelled with the instance's machine type (gcloud)" host_entry_is '.label == "c3-standard-8"'
check "  ... and the script suggests it" says "run again with --add-host c3-standard-8 to add it to release.json, and add it"
run --platform gcp-tdx --endpoint 127.0.0.1:443
check "another TD HOB, --endpoint: the default machine type made unique, c3-standard-4-2" \
	bash -c '[[ $1 == 1 && "$2" == *"--add-host c3-standard-4-2 to add it"* ]]' _ "$rc" "$out"
check "  ... (the entry's label)" host_entry_is '.label == "c3-standard-4-2"'
run --platform gcp-tdx --instance "$INSTANCE" --add-host c3-standard-4
check "  ... --add-host with the label of a host whose other slots differ: refused" \
	bash -c '[[ $1 == 1 && "$2" == *"has a host c3-standard-4 with another TD HOB, boot variables, TD attributes or XFAM than this VM"* ]]' \
	_ "$rc" "$out"
check "  ... (unchanged)" unchanged
run --platform gcp-tdx --instance "$INSTANCE" --add-host c3-standard-8
check "  ... --add-host c3-standard-8: exit 0, three appraisals" bash -c '[[ $1 == 0 && $2 == 3 ]]' _ "$rc" "$(cli_calls)"
check "  ... a second host: this VM's TD HOB, TD attributes and XFAM; nothing else of tdx changes" \
	bash -c 'jq -e ".label == \"c3-standard-8\" and .td_attributes == \"0000000010000000\" and .xfam == \"00000000000602e7\"" "$1"/build/golden/*/host-entry.json >/dev/null' _ "$tmp"
check "  ... (release.json's hosts)" kept_refs '.rtmr0.hosts += [$h]'
scenario acpi-b
# Golden PCRs as a recording left them, and PCR 8 added by hand.
recorded_release 17 '.golden_pcrs["8"] = ("a8" * 32)'
run --platform gcp-tdx --instance "$INSTANCE"
check "a release with golden PCRs, without --add-host or --force: refused before anything is fetched" \
	bash -c '[[ $1 == 1 && $2 == 0 && "$3" == *"already has golden PCRs; pass --force to re-record, or --add-host LABEL to add this VM'"'"'s host and keep them"* ]]' \
	_ "$rc" "$(cli_calls)" "$out"
check "  ... (unchanged)" unchanged
run --platform gcp-tdx --instance "$INSTANCE" --add-host c3-standard-4
check "  ... --add-host c3-standard-4 (no --force): exit 0, three appraisals" bash -c '[[ $1 == 0 && $2 == 3 ]]' _ "$rc" "$(cli_calls)"
check "  ... this VM's PCRs are release.json's golden PCRs, which are kept" \
	says "equal the golden PCRs of ${REL}, which --add-host keeps"
check "  ... golden PCRs (PCR 8 too) and the minimum (17) kept; only the ACPI triple joins host c3-standard-4" \
	bash -c 'jq -e --slurpfile o "$1" ".golden_pcrs == \$o[0].golden_pcrs and .tdx.min_tcb_evaluation_data_number == 17" "$2" >/dev/null' \
	_ "$tmp/release.orig" "$REL"
check "  ... (the hosts)" kept_refs '.rtmr0.hosts[0].acpi += $h.acpi'
check "  ... said so" says "wrote the host entry c3-standard-4 to ${REL}, keeping its golden PCRs, its minimum tcbEvaluationDataNumber 17"
scenario acpi-b
recorded_release 17 '.golden_pcrs["0"] = ("b0" * 32)'
run --platform gcp-tdx --instance "$INSTANCE" --add-host c3-standard-4
check "--add-host on a release whose golden PCR 0 another VM gave: refused, release.json unchanged" \
	bash -c '[[ $1 == 1 && "$2" == *"TOFU refused: --add-host keeps the golden PCRs of "*"and this VM'"'"'s differ: PCR 0 is $3, release.json has $4 ("* ]]' \
	_ "$rc" "$out" "$(printf 'a0%.0s' {1..32})" "$(printf 'b0%.0s' {1..32})"
check "  ... (unchanged)" unchanged
run --platform gcp-tdx --instance "$INSTANCE" --add-host c3-standard-4 --tdx-min-tcb-eval 21
check "--add-host with --tdx-min-tcb-eval on a release with golden PCRs: refused before anything is fetched" \
	bash -c '[[ $1 == 1 && $2 == 0 && "$3" == *"--tdx-min-tcb-eval with --add-host: "*", which --add-host keeps"* ]]' _ "$rc" "$(cli_calls)" "$out"
check "  ... (unchanged)" unchanged
scenario acpi-b
# Host c3-standard-4 with 64 ACPI triples: this VM's would be the 65th.
jq '.tdx.rtmr0.hosts[0].acpi += [range(63) as $i | [range(3) as $j | ($i * 3 + $j + 16 | tostring) as $k | ("a" * (96 - ($k | length))) + $k]]' \
	"$REL" >"${REL}.new"
mv "${REL}.new" "$REL"
cp "$REL" "$tmp/release.orig"
run --platform gcp-tdx --instance "$INSTANCE" --add-host c3-standard-4
check "--add-host that would make 65 RTMR0 candidates: refused, release.json unchanged" \
	bash -c '[[ $1 == 1 && "$2" == *"would have 65 RTMR0 candidates (ACPI triples over all hosts), more than the 64 a manifest may carry"* ]]' \
	_ "$rc" "$out"
check "  ... (unchanged)" unchanged
scenario attrs
run --platform gcp-tdx --instance "$INSTANCE"
check "other TD attributes: exit 1, release.json unchanged" bash -c '[[ $1 == 1 ]]' _ "$rc"
check "  ... (unchanged)" unchanged
check "  ... the entry holds the quote's TD attributes" host_entry_is '.td_attributes == "0000000050000000" and .label == "c3-standard-8"'
run --platform gcp-tdx --instance "$INSTANCE" --add-host c3-standard-4-pks
check "  ... --add-host c3-standard-4-pks: exit 0, a host with those TD attributes" \
	bash -c '[[ $1 == 0 ]]' _ "$rc"
check "  ... (release.json's hosts)" kept_refs '.rtmr0.hosts += [$h] | .rtmr0.hosts[1].td_attributes = "0000000050000000"'

echo "==> 3. refused outright, release.json unchanged"
# refused <scenario> <description> <text the output must hold> [VAR=VALUE...] [args...]
refused() {
	local name="$1" what="$2" text="$3"
	shift 3
	scenario "$name"
	run "$@"
	if [[ "$rc" == 1 && "$out" == *"$text"* ]] && unchanged; then
		report ok "$what"
	else
		show
		report FAIL "$what (exit $rc; wanted: $text)"
	fi
}
for add in "" c3-standard-8; do
	refused cfv "another CFV${add:+ (--add-host)}: not a host difference" \
		"and not only the host's slots differ: secureboot.py: no host entry: the release's slots cfv differ from" \
		--platform gcp-tdx --instance "$INSTANCE" ${add:+--add-host "$add"}
	refused sb-db "another db in the Secure Boot slots${add:+ (--add-host)}: not a host difference" \
		"the release's slots secure_boot[3] (db) differ from" --platform gcp-tdx --instance "$INSTANCE" ${add:+--add-host "$add"}
done
refused mrtd "the quote's MRTD is not the firmware's: boot.tdx_mrtd fails" "boot.tdx_mrtd=fail" \
	--platform gcp-tdx --instance "$INSTANCE"
check "  ... with the hint to check Google's firmware, and the CC event log naming it" \
	bash -c '[[ "$1" == *"run scripts/lib/secureboot.py firmware on the .fd that the SP800-155 event in the CC event log above names"* &&
		"$1" == *"firmware named by an SP800-155 event (not measured): https://storage.googleapis.com/gce_tcb_integrity/ovmf_x64_csm/"* ]]' _ "$out"
refused mrtd "the quote's MRTD is not the firmware's, passed by the CLI: the script's own check" \
	"is not $(jq -r '.[0].mrtd' "${repo}/platforms/gcp-tdx/firmware.json"), the MRTD of the firmware" \
	STUB_PASS=boot.tdx_mrtd --platform gcp-tdx --instance "$INSTANCE"
refused release-cfv "a release.json whose CFV is not its firmware's in firmware.json" \
	"tdx.mrtd and tdx.rtmr0.cfv are not the MRTD and CFV of its firmware in" --platform gcp-tdx --instance "$INSTANCE"
refused rtmr1-build "RTMR1 is not what the build gives (secureboot.py rtmr)" \
	", the build gives $(printf 'e%.0s' {1..96})" --platform gcp-tdx --instance "$INSTANCE"
check "  ... for the quote and for release.json" \
	bash -c '[[ "$1" == *"TOFU refused: RTMR1 is "* && "$1" == *"release.json tdx.rtmr1 is "* ]]' _ "$out"
refused rtmr2-build "RTMR2 is not what the build gives (secureboot.py rtmr)" \
	", the build gives $(printf 'd%.0s' {1..96})" --platform gcp-tdx --instance "$INSTANCE"
check "  ... for the quote and for release.json" \
	bash -c '[[ "$1" == *"TOFU refused: RTMR2 is "* && "$1" == *"; release.json tdx.rtmr2 is "* ]]' _ "$out"
refused rtmr2 "the quote's RTMR2 is not release.json's: boot.tdx_rtmr2 fails" "boot.tdx_rtmr2=fail" \
	--platform gcp-tdx --instance "$INSTANCE"
refused rtmr2 "the quote's RTMR2 is not the build's, passed by the CLI: the script's own check" \
	"TOFU refused: RTMR2 is " STUB_PASS=boot.tdx_rtmr2 --platform gcp-tdx --instance "$INSTANCE"
check "  ... (only the quote differs from the build)" bash -c '[[ "$1" != *"release.json tdx.rtmr2 is"* ]]' _ "$out"
refused release-sb "release.json's Secure Boot events of RTMR0 (the VM's) are not what the build gives" \
	"TOFU refused: release.json tdx.rtmr0.secure_boot is not what the build gives (" --platform gcp-tdx --instance "$INSTANCE"
refused release-authority "release.json's db authority event of RTMR0 (the VM's) is not what the build gives" \
	"TOFU refused: release.json tdx.rtmr0.db_authority is $("$py" -c 'import hashlib; print(hashlib.sha384(b"authority").hexdigest())'), the build gives $("$py" -c 'import hashlib; print(hashlib.sha384(b"the build'"'"'s authority").hexdigest())') (" \
	--platform gcp-tdx --instance "$INSTANCE"
refused mrowner "MROWNER of another instance: the CLI's platform.tdx.mrowner" "platform.tdx.mrowner=fail" \
	--platform gcp-tdx --instance "$INSTANCE"
refused mrowner "MROWNER of another instance, passed by the CLI: the script's own check" \
	"MROWNER $(printf '%s' '{"instanceId":5112158352635638039,"numericalProjectId":472298266701,"zone":"us-central1-a"}' |
		"$py" -c 'import hashlib, sys; print(hashlib.sha384(sys.stdin.buffer.read()).hexdigest())') is not SHA-384 of {\"instanceId\":5112158352635638038,\"numericalProjectId\":472298266701,\"zone\":\"us-central1-a\"}" \
	STUB_MROWNER_UNCHECKED=1 --platform gcp-tdx --instance "$INSTANCE"
refused no-ccel "no CC event log in the evidence" "claim boot.tdx_ccel is missing or did not pass" \
	--platform gcp-tdx --instance "$INSTANCE"
for claim in platform.tdx platform.tdx.report_data platform.tdx.mrowner boot.tdx_mrtd boot.tdx_rtmr1 boot.tdx_rtmr2 \
	boot.tdx_rtmr3; do
	refused ok "the CLI gives ${claim} INFO: a claim that must pass" "TOFU refused: claim ${claim} is missing or did not pass" \
		STUB_INFO="$claim" --platform gcp-tdx --instance "$INSTANCE"
done
refused ok "the CLI gives no boot.tdx_rtmr3 claim: refused" "TOFU refused: claim boot.tdx_rtmr3 is missing or did not pass" \
	STUB_OMIT=boot.tdx_rtmr3 --platform gcp-tdx --instance "$INSTANCE"
refused rtmr3 "an event in RTMR3: boot.tdx_rtmr3 fails, with the CC event log shown" "boot.tdx_rtmr3=fail" \
	--platform gcp-tdx --instance "$INSTANCE"
check "  ... (the listing names the event)" says "MR 4 EV_IPL"
refused ok "boot.tdx_rtmr0 failed although this VM's host entry is a host of release.json" \
	"boot.tdx_rtmr0 failed, but this VM's host entry from its CC event log is a host of" \
	STUB_FAIL=boot.tdx_rtmr0 --platform gcp-tdx --instance "$INSTANCE" --add-host c3-standard-8
refused sb-db "boot.tdx_rtmr0 passed although the CC event log's db differs from release.json's" \
	"boot.tdx_rtmr0 passed, but the CC event log's RTMR0 does not follow the template with release.json's events" \
	STUB_PASS=boot.tdx_rtmr0 --platform gcp-tdx --instance "$INSTANCE"
refused ok "--add-host when RTMR0 matches a host" "RTMR0 and the TD configuration already match a host of" \
	--platform gcp-tdx --instance "$INSTANCE" --add-host c3-standard-8
refused ok "--add-host with a malformed label" "--add-host C3\\ standard: a host label is 1 to 64" \
	--platform gcp-tdx --instance "$INSTANCE" --add-host "C3 standard"
check "  ... before anything is fetched" calls_are 0
refused legacy "--add-host for a release without RTMR references" "has no RTMR references" \
	--platform gcp-tdx --instance "$INSTANCE" --add-host c3-standard-8
refused partial "a release with some of the RTMR references only" \
	"has some of the tdx RTMR references (firmware_sha384, rtmr1, rtmr2, rtmr0) but not all" --platform gcp-tdx --instance "$INSTANCE"
scenario ok
run STUB_FAIL=ledger.replay@td --platform gcp-tdx --instance "$INSTANCE"
check "a final appraisal that does not pass in td mode: exit 1, said so" \
	bash -c '[[ $1 == 1 && "$2" == *"verification with the recorded manifest in td mode did not PASS (exit 1)"* ]]' _ "$rc" "$out"
check "  ... release.json unchanged (the recorded manifest only in the work directory)" \
	bash -c '[[ "$1" == *" is unchanged (the recorded manifest: "* ]] && [[ -s "$2/release.json" ]]' _ "$out" "$(work_dir)"
check "  ... (unchanged)" unchanged

echo "==> 4. a release without RTMR references, and gcp-snp, as before"
scenario legacy
run --platform gcp-tdx --instance "$INSTANCE"
show
check "gcp-tdx without RTMR references: exit 0, two appraisals" bash -c '[[ $1 == 0 && $2 == 2 ]]' _ "$rc" "$(cli_calls)"
check "  ... .tdx = {mrtd: the quote's, min 19}" \
	jq_true --arg m "$(jq -r '.[0].mrtd' "${repo}/platforms/gcp-tdx/firmware.json")" \
	'.tdx == {mrtd: $m, min_tcb_evaluation_data_number: 19}' "$REL"
check "  ... no --tdx-anchor or --expect-gce-instance" bash -c '! grep -qE -- "--tdx-anchor|--expect-gce-instance" "$1"' _ "$STUB_LOG"
check "  ... the TOFU manifest's MRTD all zero" \
	bash -c 'jq -e ".tdx.mrtd == (\"0\" * 96)" "$1"/build/golden/*/tofu-manifest.json >/dev/null' _ "$tmp"
check "  ... the project's number not read" bash -c '! grep -q "^gcloud projects " "$1"' _ "$STUB_LOG"
scenario snp
run --platform gcp-snp --endpoint 127.0.0.1:443
show
check "gcp-snp: exit 0, two appraisals without TDX flags" \
	bash -c '[[ $1 == 0 && $2 == 2 ]] && ! grep -qE -- "--tdx-anchor|--expect-gce-instance" "$3"' _ "$rc" "$(cli_calls)" "$STUB_LOG"
check "  ... the TCB floor of REPORTED_TCB and the golden PCRs" \
	jq_true '.tcb_floor == {bootloader: 3, tee: 0, snp: 23, microcode: 213} and .golden_pcrs["4"] == ("a4" * 32)' "$REL"
refused snp "--add-host on gcp-snp" "--add-host is for gcp-tdx" --platform gcp-snp --endpoint 127.0.0.1:443 --add-host x
for name in legacy snp; do
	scenario "$name"
	jq '.golden_pcrs = {"0": ("a0" * 32)}' "$REL" >"${REL}.new"
	mv "${REL}.new" "$REL"
	cp "$REL" "$tmp/release.orig"
	run --platform "gcp-${name/legacy/tdx}" --endpoint 127.0.0.1:443
	check "${name}: a release with golden PCRs without --force: refused as before, before anything is fetched" \
		bash -c '[[ $1 == 1 && $2 == 0 && "$3" == *"already has golden PCRs; pass --force to re-record" ]]' _ "$rc" "$(cli_calls)" "$out"
	check "  ... (unchanged)" unchanged
done

check "the real gcloud (first in PATH) was never called" [ ! -e "$GUARD_LOG" ]

if ((fails)); then
	echo "error: ${fails} check(s) failed" >&2
	exit 1
fi
echo "==> record-golden.sh checks passed"
