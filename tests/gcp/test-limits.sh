#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Checks the time limits and the signal handling of tests/gcp/run.sh, its
# plan and quota preflight (cases 11, 12 and 14), and
# from case 15 on its cleanup of a VM it cannot delete and helpers of its
# modes, without a cloud project or a Docker daemon. run.sh is sourced
# (its main does not run) with VOS_GCLOUD set to a stub that hangs on
# every query, sleeping in a child process as gcloud's Python would, and
# records `compute instances delete` (after STUB_DELETE_DELAY seconds)
# without doing anything. Cases 4 and 5 also put a `docker` stub first in
# PATH that hangs on the calls DOCKER_HANG matches, as a stalled daemon
# would, and fails at once on the others; cases 7 to 9 use a raw_deploy.py
# stub that holds its upload while the gate file exists, as
# tests/e2e-local/raw_deploy.py --hold does:
#
#   1. vm_status, vm_endpoint and `run vm_status` return within the gcloud
#      limit (VOS_GCP_GCLOUD_TIMEOUT=2) plus the kill grace, although the
#      stub sleeps 300 s.
#   2. With the run's deadline 4 s ahead, one VM created and a 600 s gcloud
#      limit, a query that hangs is stopped at the deadline and the run
#      ends there.
#   3. The same with a 1 s gcloud limit: the query gives up first, and the
#      watchdog stops the run inside wait_ready (between steps).
#   4. With the deadline 4 s ahead and a 600 s Docker limit, the Docker
#      query in ensure_demo_image (`docker image inspect`) hangs: it is
#      stopped at the deadline, and the watchdog then stops the run.
#   5. Every Docker call hangs and the Docker limit is 3 s: the exit
#      cleanup deletes the VM first, and its own Docker call (removing the
#      run's image tags) is stopped after 3 s.
#   In cases 2 to 5, the run exits non-zero within 30 s, reports that it
#   did not end within --max-minutes (a FAIL that its result line counts,
#   not a signal's "stopped by"), and its exit cleanup calls `compute
#   instances delete` for the VM.
#   6. The wait for the fault mode's power-off (wait_terminated) has an
#      absolute deadline: with a 3 s window, a status query that answers
#      TERMINATED only after 6 s is stopped at the deadline and does not
#      count; one that answers TERMINATED after 1 s does; RUNNING answers
#      end the wait at the window's end; and the run's deadline ends a
#      300 s window early. Here the stub answers status queries with
#      STUB_STATUS after STUB_STATUS_DELAY seconds.
#   7. SIGTERM, SIGINT and SIGHUP, each sent to the run (deadline an hour
#      ahead, one VM created, one check passed) while a held upload runs in
#      the foreground (`run raw_deploy.py --hold`, 900 s limit; a second
#      one held in the background) or while a gcloud query hangs in the
#      foreground (600 s limit): the cleanup calls `compute instances
#      delete` within 3 s of the signal, the run exits with 128 + the
#      signal's number within 10 s, its summary ends "result: stopped by
#      SIG<name> after 1 checks (1 passed); the run is incomplete" (not "1
#      of 1 checks passed"), and no stub process (raw_deploy.py, gcloud or
#      its sleep) is left.
#   8. Two VMs, one already being deleted in the background (finish_vm;
#      each deletion takes 3 s): SIGTERM during a held upload starts the
#      other VM's deletion within 3 s, without waiting for the first; a
#      second SIGTERM, a SIGINT and a SIGHUP during the cleanup change
#      nothing (the summary names the first, SIGTERM); each VM is deleted
#      exactly once and the run exits 143.
#   9. A deletion that hangs (VOS_GCP_STEP_TIMEOUT=2): the cleanup tries
#      twice, says it could not delete the VM, records that as a FAIL (the
#      stopped run's result line counts it), prints the VM's exact delete
#      command, and still exits within 15 s.
#  10. The program reading the run's output goes away (its pipe's reader
#      is killed), then SIGHUP: the VM is deleted within 3 s, the run exits
#      129, and the transcript (set up as main does) still gets the
#      cleanup's report and the result line saying that SIGHUP stopped the
#      run.
#  11. The plan's estimate (plan_estimate): all modes fit the default
#      --max-minutes of 120; each mode that ran on 2026-10-12 is estimated
#      at 1.5 times what it took then or more, pi-tasks at no less than pi;
#      a VOS_GCP_SLOW_SECS of 900 adds 10
#      minutes. An estimate above --max-minutes (plan_fits_deadline): --yes
#      without --max-minutes refuses to start, with --max-minutes it warns,
#      a dry run warns; a plan within it says nothing.
#  12. The quota preflight (gcp_preflight) for ten VMs, with a gcloud stub
#      that answers the image, firewall, region and project queries: room
#      for exactly 40 vCPUs in the project's CPUS_ALL_REGIONS passes, one
#      vCPU less stops the run, as does a short regional vCPU quota of the
#      platform; a full regional CPUS quota, which N2D and C3 VMs do not
#      count against, does not; a project quota that cannot be read is a
#      warning. Each message counts vCPUs or addresses.
#  13. (Removed with the attestation reports: it checked their offline
#      checks.)
#  14. main, with placeholder build outputs, python3 and create-vm.sh
#      stubbed (curl, openssl, xxd and cmp too where the host lacks
#      them) and a gcloud stub that refuses every call, for --modes
#      private: with an estimate above --max-minutes, a dry run warns of it
#      before the VM commands; --yes with that estimate stops before any
#      gcloud call; otherwise --yes reaches the quota preflight.
#  15. A run whose checks passed and whose body exits 0, with a VM that
#      cannot be deleted (the stub refuses): exit 1, a FAIL in the summary,
#      the VM costed until now (not until its deletion was requested), and
#      its exact `gcloud compute instances delete` command with the warning
#      and again after the cost line, never a project-wide cleanup.sh.
#  16. demo_base_ensure, with a docker stub: the demo agent's tar is loaded
#      when its tag is missing or names another build, and a tag the run
#      created is recorded in the main shell and removed on exit (not
#      inside $(demo_base), where it was lost).
#  17. wait_ready with a curl stub that waits out its --max-time (packets a
#      firewall drops): it gives up at its deadline (7 s here), each query
#      bounded by the time left; a VM whose turn comes after the shared
#      deadline gets one query of at most 5 s; an endpoint at
#      gateway_ready ends the wait at once.
#  18. phase_was after a passing status check (/v1/status as the endpoint
#      gives it: access, deploy_open, serving_sandbox, ledger_len, phase),
#      with a curl stub that answers only the first request: the mode goes
#      on (no second request); when the boot is not in the phase (a FAULT),
#      it stops with a FAIL; after a check that failed before its status
#      request, an older status that shows the phase is not trusted (a
#      fresh request).
#  19. run and bg_wait print <operator address> for the X-Forwarded-For
#      value an agent echoes, and for that address wherever later output
#      names it. The sessions mode's check of that address (addr_hidden)
#      passes one IPv4 or IPv6 address that no line of the transcript
#      holds, and fails for the address in a line, an empty value, two
#      values and a transcript that cannot be read. Warnings and log lines
#      print ~ for $HOME in the demo agent's tar, the owner keys of
#      --keep, gcloud's path in a delete command and the run directory.
#  20. (Removed with registry pull: it checked the Artifact Registry steps.)
#  21. A deletion that gcloud answers with "was not found": the VM counts
#      as deleted (one attempt, no FAIL, exit 0) when its create had ended
#      (exit 0 or 1); not when the create's end is unknown (a signal
#      stopped the run inside it) or was its time limit (124) or a signal
#      (143): then two attempts, a FAIL and exit 1. A VM whose create
#      answered that the name exists already (vm_not_ours) is neither
#      deleted nor costed.
#  22. record_golden, with a stub CLI that logs its arguments and refuses
#      a call without --state-dir and the run's state-golden: run.sh gives
#      record-golden.sh that directory, which passes it on to the CLI, so
#      the recording neither reads nor changes the ~/.vopenshell (or
#      $VOPENSHELL_HOME) of the user running the test; record-golden.sh
#      without --state-dir passes none.
#  23. The end of a run with a transcript (set up as main does) checks the
#      whole transcript for this machine's address, after the sessions
#      mode's check and however the run ends: an address that an answer
#      showed (masked by run) and no later line prints passes; one that a
#      later line prints past mask_out fails, and the run then exits 1
#      although its body exits 0; a run that learned no address says that
#      the transcript was not checked for it. Before it, the OpenRouter key
#      is looked for in every file of the run (secrets_check_run): none
#      passes; the key in the transcript fails and the run exits 1.
#  24. gcp-tdx RTMR references, on made-up builds and bundles
#      (tests/gcp/tdx_fake.py): tdx_rtmr_refs tells all four references from
#      none and some; td_rtmr_report passes a bundle that matches its
#      release (naming the host) and fails another ACPI triple, other TD
#      attributes, an event in RTMR3, a bundle without a CC event log,
#      another MRTD and a manifest with another RTMR1 or RTMR2, each on that
#      fact; ccel_flip leaves a log that parses but does not replay;
#      mrowner_json and mrowner_of give the protocol's MROWNER vector, which
#      the bundle's quote holds, other_instance another ID, and
#      instance_expect reads an instance's ID once (and gives nothing it
#      cannot read); fail_leaves reads the CLI's JSON, which run_json
#      keeps apart from stderr. main
#      (as in case 14) refuses a release.json with some references before
#      the plan, says in a dry run what a release with references adds,
#      and refuses --cross-variant without the private mode, without the
#      other variant's release.json, with one without golden PCRs, with
#      another reference state or the same release ID; a valid one is named.
#  25. cross-vm.sh with a CLI stub that appraises spliced bundles as the
#      bindings would: with RTMR references the 7 checks, the 7 again in td
#      mode and the CC event log of VM 1 in VM 2's bundle (FAIL when the
#      RTMRs differ, PASS when equal), 15 in all; without them the 7 only;
#      with some of them exit 3 before any appraisal.
#  26. make_run_dir, with traps installed as main installs them: a run
#      whose directory another run already made stops with the "same
#      second" error, and its exit cleanup leaves that run's output files,
#      keys and transcript alone (it names no transcript); a new directory
#      becomes RUN.
#
# Before them, case 0 checks the platform settings without a cloud project:
# sourcing run.sh selects nothing (gcp-snp's settings, even with
# VOS_PLATFORM set to an unknown name), and use_platform, which main calls
# after reading --platform, gives each platform its machine type, quota
# metric, confidential computing type, minimum CPU platform, image family,
# guest OS features and VM names, and refuses an unknown platform.
# --platform runs case 1 and every later case with that platform applied,
# as main does (they do not depend on it; the run's settings do not leak
# into them).
#
# Nothing is created; the stub and its log live in a temporary directory
# that is removed on exit.
#
# Usage: tests/gcp/test-limits.sh [--platform gcp-snp|gcp-tdx]
#   --platform  default: $VOS_PLATFORM, else gcp-snp

# The bash -c scripts are single-quoted on purpose: they expand in the
# child shell.
# shellcheck disable=SC2016
set -euo pipefail

# A shell started as a background job without job control (`cmd &` in a
# script, some CI runners) inherits SIGINT ignored, and no shell can undo
# that for its children, so the SIGINT cases below would fail. Start again
# with SIGINT at its default.
if [[ -n "$(trap -p INT)" && -z "${VOS_TL_SIGINT_RESET:-}" ]]; then
	export VOS_TL_SIGINT_RESET=1
	exec python3 -c 'import os, signal, sys; signal.signal(signal.SIGINT, signal.SIG_DFL); os.execvp(sys.argv[1], sys.argv[1:])' \
		"${BASH_SOURCE[0]}" "$@"
fi

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TL_PLATFORM="${VOS_PLATFORM:-gcp-snp}"
while [[ $# -gt 0 ]]; do
	case "$1" in
		-h | --help)
			sed -n '2,/^$/p' "${BASH_SOURCE[0]}" | sed -e '$d' -e 's/^# \{0,1\}//'
			exit 0
			;;
		--platform)
			TL_PLATFORM="${2:-}"
			shift 2
			;;
		*)
			echo "unknown argument: $1" >&2
			exit 2
			;;
	esac
done
case "$TL_PLATFORM" in
	gcp-snp | gcp-tdx) ;;
	*)
		echo "--platform must be gcp-snp or gcp-tdx" >&2
		exit 2
		;;
esac
# Every case below applies it right after sourcing run.sh, as main does.
export TL_PLATFORM

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
cat >"$tmp/gcloud" <<'EOF'
#!/bin/bash
printf '%s\n' "$*" >>"$STUB_LOG"
case "$*" in
	*"instances delete"*)
		sleep "${STUB_DELETE_DELAY:-0}"
		[[ -z "${STUB_DELETE_FAIL:-}" ]] || {
			echo "ERROR: (gcloud.compute.instances.delete) stub: deletion refused" >&2
			exit 1
		}
		# As gcloud answers for an instance that does not exist.
		[[ -z "${STUB_DELETE_NOTFOUND:-}" ]] || {
			printf "ERROR: (gcloud.compute.instances.delete) Could not fetch resource:\n - The resource 'projects/%s/zones/%s/instances/%s' was not found\n" \
				"$VOS_GCP_PROJECT" "$VOS_ZONE" "$4" >&2
			exit 1
		}
		exit 0
		;;
	*"instances describe"*"value(status)"*)
		[[ -n "${STUB_STATUS:-}" ]] || sleep 300
		sleep "${STUB_STATUS_DELAY:-0}"
		printf '%s\n' "$STUB_STATUS"
		;;
	*) sleep 300 ;;
esac
EOF
chmod 0755 "$tmp/gcloud"
mkdir "$tmp/bin"
cat >"$tmp/bin/docker" <<'EOF'
#!/bin/bash
printf 'docker %s\n' "$*" >>"$STUB_LOG"
case "$*" in
	$DOCKER_HANG) sleep 300 ;;
	*) exit 1 ;;
esac
EOF
chmod 0755 "$tmp/bin/docker"
cat >"$tmp/raw_deploy.py" <<'EOF'
# raw_deploy.py --hold GATE as a stub: holds while GATE exists (at most 300 s).
import os, sys, time
args = sys.argv[1:]
gate = args[args.index("--hold") + 1]
with open(os.environ["STUB_LOG"], "a") as log:
    log.write("raw_deploy held %s\n" % gate)
print("held: 0 of 0 bytes sent; waiting while %s exists" % gate, flush=True)
end = time.monotonic() + 300
while os.path.exists(gate) and time.monotonic() < end:
    time.sleep(0.1)
print("hold released", flush=True)
EOF
export VOS_GCLOUD="$tmp/gcloud" STUB_LOG="$tmp/stub.log"

fails=0
# report <ok|FAIL> <description>
report() {
	echo "$1   $2"
	[[ "$1" == ok ]] || fails=$((fails + 1))
}

echo "==> 0. platform settings: nothing selected when run.sh is sourced; use_platform per platform"
out="$(VOS_PLATFORM=no-such-platform timeout 60 bash -c '
	source "$1"
	show() { printf "%s|%s|%s|%s|%s|%s|%s|%s|%s\n" "$PLATFORM" "$MACHINE_TYPE" "$VOS_CPU_QUOTA" "$VOS_CC_TYPE" \
		"$VOS_MIN_CPU_PLATFORM" "$VOS_IMAGE_FAMILY" "$VOS_GUEST_OS_FEATURES" "$VOS_VM_INFIX" "$VOS_PLATFORM_LABEL"; }
	echo "sourced: $(show)"
	use_platform gcp-tdx && echo "gcp-tdx: $(show)"
	use_platform gcp-snp && echo "gcp-snp: $(show)"
	(use_platform gcp-sev) 2>&1 && echo "gcp-sev: accepted" || echo "gcp-sev: refused"
' bash "$here/run.sh" 2>&1)" || true
printf '%s\n' "$out" | sed -e 's/^/    /'
snp_line="gcp-snp|n2d-standard-4|N2D_CPUS|SEV_SNP|AMD Milan|vos-snp|UEFI_COMPATIBLE,SEV_CAPABLE,SEV_SNP_CAPABLE,GVNIC,VIRTIO_SCSI_MULTIQUEUE||"
tdx_line="gcp-tdx|c3-standard-4|C3_CPUS|TDX||vos-tdx|UEFI_COMPATIBLE,TDX_CAPABLE,GVNIC,VIRTIO_SCSI_MULTIQUEUE|tdx-|platform=gcp-tdx"
if grep -qxF "sourced: $snp_line" <<<"$out"; then
	report ok "sourcing run.sh selects no platform (gcp-snp's settings although VOS_PLATFORM names an unknown one)"
else
	report FAIL "sourcing run.sh selects no platform (gcp-snp's settings although VOS_PLATFORM names an unknown one)"
fi
if grep -qxF "gcp-tdx: $tdx_line" <<<"$out" && grep -qxF "gcp-snp: $snp_line" <<<"$out"; then
	report ok "use_platform: gcp-tdx is c3-standard-4, C3_CPUS, TDX, no minimum CPU platform, family vos-tdx, TDX_CAPABLE without SEV features, VMs vos-...-tdx-...; gcp-snp unchanged"
else
	report FAIL "use_platform: gcp-tdx is c3-standard-4, C3_CPUS, TDX, no minimum CPU platform, family vos-tdx, TDX_CAPABLE without SEV features, VMs vos-...-tdx-...; gcp-snp unchanged"
fi
if [[ "$out" == *"unknown platform 'gcp-sev'"* && "$out" == *"gcp-sev: refused"* ]]; then
	report ok "use_platform refuses an unknown platform"
else
	report FAIL "use_platform refuses an unknown platform"
fi

echo "==> 1. gcloud queries are bounded (stub hangs 300 s, limit 2 s)"
start=$(date +%s)
out="$(VOS_GCP_GCLOUD_TIMEOUT=2 timeout 120 bash -c '
	source "$1" && use_platform "$TL_PLATFORM"
	set +e
	vm_status vos-test-limits >/dev/null; echo "vm_status=$?"
	vm_endpoint vos-test-limits >/dev/null; echo "vm_endpoint=$?"
	run vm_status vos-test-limits >/dev/null; echo "run=$RC"
' bash "$here/run.sh" 2>&1)" || true
elapsed=$(($(date +%s) - start))
printf '%s\n' "$out" | sed -e 's/^/    /'
if [[ "$out" == *"vm_status=124"* && "$out" == *"vm_endpoint=1"* && "$out" == *"run=124"* ]] && ((elapsed < 40)); then
	report ok "vm_status, vm_endpoint and run vm_status stopped after the gcloud limit (${elapsed} s for three calls)"
else
	report FAIL "vm_status, vm_endpoint and run vm_status stopped after the gcloud limit (${elapsed} s for three calls)"
fi
if pgrep -f -- "$tmp/gcloud" >/dev/null; then
	report FAIL "no stub process (or its sleep) is left after the limit"
	pkill -f -- "$tmp/gcloud" || true
else
	report ok "no stub process (or its sleep) is left after the limit"
fi

# deadline_case <description> <gcloud limit>: a run with one VM created
# and its deadline 4 s ahead first queries gcloud (the stub hangs), then
# waits in wait_ready for an endpoint that never answers. It must stop
# within 30 s, non-zero, report that it did not end within --max-minutes
# and delete the VM through the stub.
deadline_case() {
	local what="$1" rc elapsed out
	: >"$STUB_LOG"
	start=$(date +%s)
	set +e
	out="$(VOS_GCP_GCLOUD_TIMEOUT="$2" timeout 120 bash -c '
		source "$1" && use_platform "$TL_PLATFORM"
		RUN="$2/run"
		mkdir -p "$RUN"
		rm -f "$RUN/deadline-expired"
		keep=0 max_minutes=1 variant=prod M=/dev/null MODE=setup
		CREATED=(vos-test-limits)
		CREATED_AT[vos-test-limits]="$(date +%s)"
		DEADLINE=$(($(date +%s) + 4))
		t0=$(date +%s%N)
		save_output
		install_traps
		start_watchdog
		if vm_endpoint vos-test-limits >/dev/null; then
			echo "vm_endpoint answered"
		else
			echo "vm_endpoint gave up after $((($(date +%s%N) - t0) / 1000000)) ms"
		fi
		wait_ready vos-test-limits 127.0.0.1:9
		echo "wait_ready returned: the watchdog did not stop the run"
	' bash "$here/run.sh" "$tmp" 2>&1)"
	rc=$?
	set -e
	elapsed=$(($(date +%s) - start))
	printf '%s\n' "$out" | sed -e 's/^/    /'
	if ((rc != 0 && elapsed < 30)) && [[ "$out" != *"wait_ready returned"* && "$out" != *"vm_endpoint answered"* ]]; then
		report ok "${what}: the run stopped (exit ${rc} after ${elapsed} s)"
	else
		report FAIL "${what}: the run stopped (exit ${rc} after ${elapsed} s)"
	fi
	if [[ "$out" == *"FAIL  setup: the run ends within --max-minutes 1"* ]] &&
		grep -qx 'result: 0 of 1 checks passed' <<<"$out" && [[ "$out" != *"result: stopped by"* ]]; then
		report ok "${what}: the run reports that it did not end within --max-minutes (a FAIL its result line counts)"
	else
		report FAIL "${what}: the run reports that it did not end within --max-minutes (a FAIL its result line counts)"
	fi
	if grep -q "^compute instances delete vos-test-limits " "$STUB_LOG"; then
		report ok "${what}: the exit cleanup deleted the VM (gcloud compute instances delete vos-test-limits)"
	else
		report FAIL "${what}: the exit cleanup deleted the VM (gcloud compute instances delete vos-test-limits)"
	fi
	pkill -f -- "$tmp/gcloud" 2>/dev/null || true
	DEADLINE_OUT="$out"
}

echo "==> 2. a gcloud query that hangs past the deadline (gcloud limit 600 s)"
deadline_case "hung query" 600
echo "==> 3. the watchdog stops the run between steps (gcloud limit 1 s, then wait_ready)"
deadline_case "between steps" 1
# The query's own limit (1 s) ends it well before the deadline (4 s, whole
# seconds, so 3 to 4 s ahead): milliseconds, not whole seconds, which
# would round 1.1 s up to 2 s depending on where the second boundary falls.
gave_up_ms="$(sed -n 's/^vm_endpoint gave up after \([0-9]*\) ms$/\1/p' <<<"$DEADLINE_OUT")"
if [[ -n "$gave_up_ms" ]] && ((gave_up_ms >= 1000 && gave_up_ms < 2500)); then
	report ok "between steps: the query gave up after its own 1 s limit (${gave_up_ms} ms), so the watchdog stopped wait_ready"
else
	report FAIL "between steps: the query gave up after its own 1 s limit (${gave_up_ms:-no} ms), so the watchdog stopped wait_ready"
fi

# docker_case <description> <calls that hang (a glob)> <Docker limit>: a run
# with one VM created, its deadline 4 s ahead and one image tag to remove
# on exit calls ensure_demo_image (with the Docker stub first in PATH),
# then waits in wait_ready. It must stop within 30 s, non-zero, report that
# it did not end within --max-minutes and delete the VM through the stub.
docker_case() {
	local what="$1" rc elapsed out
	: >"$STUB_LOG"
	start=$(date +%s)
	set +e
	out="$(PATH="$tmp/bin:$PATH" DOCKER_HANG="$2" VOS_GCP_DOCKER_TIMEOUT="$3" timeout 120 bash -c '
		source "$1" && use_platform "$TL_PLATFORM"
		RUN="$2/run"
		mkdir -p "$RUN"
		rm -f "$RUN/deadline-expired"
		keep=0 max_minutes=1 variant=prod M=/dev/null MODE=setup
		CREATED=(vos-test-limits)
		CREATED_AT[vos-test-limits]="$(date +%s)"
		DEMO_REF=vos-test-limits/demo:1 TAR=/dev/null
		TAGS_TO_REMOVE=(vos-test-limits/variant:1)
		DEADLINE=$(($(date +%s) + 4))
		t0=$(date +%s%N)
		save_output
		install_traps
		start_watchdog
		ensure_demo_image
		echo "ensure_demo_image returned after $((($(date +%s%N) - t0) / 1000000)) ms"
		wait_ready vos-test-limits 127.0.0.1:9
		echo "wait_ready returned: the watchdog did not stop the run"
	' bash "$here/run.sh" "$tmp" 2>&1)"
	rc=$?
	set -e
	elapsed=$(($(date +%s) - start))
	printf '%s\n' "$out" | sed -e 's/^/    /'
	sed -e 's/^/    stub log: /' "$STUB_LOG"
	if ((rc != 0 && elapsed < 30)) && [[ "$out" != *"wait_ready returned"* ]]; then
		report ok "${what}: the run stopped (exit ${rc} after ${elapsed} s)"
	else
		report FAIL "${what}: the run stopped (exit ${rc} after ${elapsed} s)"
	fi
	if [[ "$out" == *"FAIL  setup: the run ends within --max-minutes 1"* ]] &&
		grep -qx 'result: 0 of 1 checks passed' <<<"$out" && [[ "$out" != *"result: stopped by"* ]]; then
		report ok "${what}: the run reports that it did not end within --max-minutes (a FAIL its result line counts)"
	else
		report FAIL "${what}: the run reports that it did not end within --max-minutes (a FAIL its result line counts)"
	fi
	if grep -q "^compute instances delete vos-test-limits " "$STUB_LOG"; then
		report ok "${what}: the exit cleanup deleted the VM (gcloud compute instances delete vos-test-limits)"
	else
		report FAIL "${what}: the exit cleanup deleted the VM (gcloud compute instances delete vos-test-limits)"
	fi
	if pgrep -f -- "$tmp/bin/docker" >/dev/null; then
		report FAIL "${what}: no Docker stub process (or its sleep) is left"
		pkill -f -- "$tmp/bin/docker" || true
	else
		report ok "${what}: no Docker stub process (or its sleep) is left"
	fi
	pkill -f -- "$tmp/gcloud" 2>/dev/null || true
	DOCKER_ELAPSED="$elapsed"
}

echo "==> 4. a Docker query that hangs past the deadline (Docker limit 600 s)"
docker_case "hung Docker query" 'image inspect *' 600
# The query is the first thing that runs; it stops at the deadline (4 s
# ahead), far below its own 600 s limit, and the watchdog's TERM then ends
# the run.
if grep -q '^docker image inspect vos-test-limits/demo:1$' "$STUB_LOG" && ((DOCKER_ELAPSED < 15)); then
	report ok "hung Docker query: docker image inspect hung and was stopped at the deadline (the run ended after ${DOCKER_ELAPSED} s), not at its 600 s limit"
else
	report FAIL "hung Docker query: docker image inspect hung and was stopped at the deadline (the run ended after ${DOCKER_ELAPSED} s), not at its 600 s limit"
fi

echo "==> 5. every Docker call hangs, the exit cleanup's too (Docker limit 3 s)"
docker_case "hung Docker in cleanup" '*' 3
# The cleanup deletes the VMs first, then removes the image tags in one
# Docker call, which gives up after the Docker limit.
delete_line="$(grep -n '^compute instances delete vos-test-limits ' "$STUB_LOG" | head -n1 | cut -d: -f1)"
rm_line="$(grep -n '^docker image rm .*vos-test-limits/variant:1' "$STUB_LOG" | head -n1 | cut -d: -f1)"
if [[ -n "$delete_line" && -n "$rm_line" ]] && ((delete_line < rm_line)); then
	report ok "hung Docker in cleanup: the VM was deleted before the cleanup's own Docker call, which then stopped at its limit"
else
	report FAIL "hung Docker in cleanup: the VM was deleted before the cleanup's own Docker call, which then stopped at its limit"
fi

# power_off_case <description> <status> <delay> <window> <run deadline
# (seconds ahead, 0 for none)> <expected exit> <min ms> <max ms>:
# wait_terminated with the stub answering <status> after <delay> seconds
# must return <expected exit> after <min ms> to <max ms>.
power_off_case() {
	local what="$1" out rc ms
	: >"$STUB_LOG"
	set +e
	out="$(STUB_STATUS="$2" STUB_STATUS_DELAY="$3" timeout 120 bash -c '
		source "$1" && use_platform "$TL_PLATFORM"
		set +e
		((DEADLINE = $3 > 0 ? $(date +%s) + $3 : 0))
		t0="$(now_ms)"
		wait_terminated vos-test-limits "$t0" "$2"
		echo "exit=$? after $(($(now_ms) - t0)) ms"
	' bash "$here/run.sh" "$4" "$5" 2>&1)"
	set -e
	printf '%s\n' "$out" | sed -e 's/^/    /'
	rc="$(sed -n 's/^exit=\([0-9]*\) after [0-9]* ms$/\1/p' <<<"$out")"
	ms="$(sed -n 's/^exit=[0-9]* after \([0-9]*\) ms$/\1/p' <<<"$out")"
	if [[ "$rc" == "$6" && -n "$ms" ]] && ((ms >= $7 && ms < $8)); then
		report ok "${what} (exit ${rc} after ${ms} ms)"
	else
		report FAIL "${what} (exit ${rc:-none} after ${ms:-?} ms; expected exit $6 after $7 to $8 ms)"
	fi
	if pgrep -f -- "$tmp/gcloud" >/dev/null; then
		report FAIL "${what}: no stub process (or its sleep) is left"
		pkill -f -- "$tmp/gcloud" || true
	fi
}

echo "==> 6. the wait for the power-off has an absolute deadline (wait_terminated)"
power_off_case "TERMINATED answered after 6 s, past a 3 s window: stopped at the deadline, not counted" \
	TERMINATED 6 3 0 1 2900 4500
power_off_case "TERMINATED answered after 1 s, within a 3 s window: counted" \
	TERMINATED 1 3 0 0 900 2500
power_off_case "RUNNING answers: the wait ends with the 3 s window" \
	RUNNING 0 3 0 1 2900 4500
power_off_case "RUNNING answers, a 300 s window and the run's deadline 3 s ahead: the wait ends at the run's deadline" \
	RUNNING 0 300 3 1 1900 4500

# ms: the time in Unix milliseconds.
ms() {
	local ns
	ns="$(date +%s%N)"
	printf '%d\n' $((ns / 1000000))
}

# start_run <foreground> [VM...]: starts a run (run.sh sourced, the
# deadline an hour ahead, the VMs created; default vos-test-limits; one
# check passed) in the background and waits until <foreground> runs:
#   held     an upload held in the background (held_upload_start), then
#            one held in the foreground (run raw_deploy.py --hold)
#   gcloud   vm_endpoint, whose gcloud query hangs (600 s limit)
#   finish   as held, after finish_vm started deleting the second VM
# Job control is on while it starts, so the run can trap SIGINT (a shell
# makes its background jobs ignore SIGINT otherwise) and is the leader of
# its own process group. Sets RUN_PID; the output goes to $tmp/signal.out.
start_run() {
	local fg="$1" i
	shift
	: >"$STUB_LOG"
	rm -rf "$tmp/run"
	T_DEL=()
	set -m
	VOS_GCP_GCLOUD_TIMEOUT=600 bash -c '
		source "$1" && use_platform "$TL_PLATFORM"
		RUN="$2/run"
		RAW_DEPLOY=(python3 "$2/raw_deploy.py")
		fg="$3"
		shift 3
		mkdir -p "$RUN"
		keep=0 max_minutes=60 variant=prod M=/dev/null MODE=setup E=127.0.0.1:9
		CREATED=("$@")
		for vm in "$@"; do CREATED_AT[$vm]="$(date +%s)"; done
		DEADLINE=$(($(date +%s) + 3600))
		save_output
		install_traps
		start_watchdog
		check "a check before the signal" true
		case "$fg" in
			gcloud) vm_endpoint vos-test-limits ;;
			held | finish)
				if [[ "$fg" == finish ]]; then
					declare -A VM_NAME=([private]="$2")
					finish_vm private
				fi
				held_upload_start "$RUN/held-bg.out" --endpoint 127.0.0.1:9 --upload corrupt
				run "${RAW_DEPLOY[@]}" --endpoint 127.0.0.1:9 --upload corrupt --hold "$RUN/upload.gate"
				;;
		esac
		echo "the foreground command returned: the signal did not stop it"
	' bash "$here/run.sh" "$tmp" "$fg" "${@:-vos-test-limits}" >"$tmp/signal.out" 2>&1 &
	RUN_PID=$!
	set +m
	for i in $(seq 1 100); do
		if [[ "$fg" == gcloud ]]; then
			grep -q '^compute instances describe vos-test-limits ' "$STUB_LOG" && break
		else
			(($(grep -c '^raw_deploy held ' "$STUB_LOG") >= 2)) && break
		fi
		sleep 0.1
	done
	sleep 0.5
}

# poll_run <start ms> <seconds>: polls the stub log and the run every
# 0.1 s for up to <seconds>, until the run has exited. Sets T_DEL[vm] to
# the milliseconds after <start ms> at which the first `compute instances
# delete <vm>` was logged (start_run empties T_DEL), and T_END to those at
# which the run had exited (empty if it has not).
declare -A T_DEL=()
poll_run() {
	local t0="$1" i vm
	T_END=""
	for ((i = 0; i < $2 * 10; i++)); do
		for vm in vos-test-limits vos-test-limits-2; do
			if [[ -z "${T_DEL[$vm]:-}" ]] && grep -q "^compute instances delete $vm " "$STUB_LOG"; then
				T_DEL[$vm]=$(($(ms) - t0))
			fi
		done
		if ! kill -0 "$RUN_PID" 2>/dev/null; then
			T_END=$(($(ms) - t0))
			break
		fi
		sleep 0.1
	done
}

# await_run <start ms>: poll_run for up to 30 s; then kills the run if it
# still runs, sets RUN_RC to its exit status and prints its output.
await_run() {
	poll_run "$1" 30
	[[ -n "$T_END" ]] || kill -KILL "$RUN_PID" 2>/dev/null || true
	set +e
	wait "$RUN_PID"
	RUN_RC=$?
	set -e
	sed -e 's/^/    /' "$tmp/signal.out"
}

# no_stub_left <description>: no raw_deploy.py or gcloud stub (or its
# sleep) runs any more.
no_stub_left() {
	if pgrep -f -- "$tmp/raw_deploy.py" >/dev/null || pgrep -f -- "$tmp/gcloud" >/dev/null; then
		report FAIL "$1: no raw_deploy.py or gcloud stub process (or its sleep) is left"
		pkill -f -- "$tmp/raw_deploy.py" || true
		pkill -f -- "$tmp/gcloud" || true
	else
		report ok "$1: no raw_deploy.py or gcloud stub process (or its sleep) is left"
	fi
}

# stopped_line <description> <SIGNAME> <checks> <passed>: the summary of
# the stopped run ($tmp/signal.out) ends with the result line that says
# SIGNAME stopped it, and has no line that counts its checks as a whole run.
stopped_line() {
	local line="result: stopped by $2 after $3 checks ($4 passed); the run is incomplete"
	if grep -qxF "$line" "$tmp/signal.out" && ! grep -qE '^result: [0-9]+ of [0-9]+ checks passed$' "$tmp/signal.out"; then
		report ok "$1: the summary says \"$line\""
	else
		report FAIL "$1: the summary says \"$line\""
	fi
}

# signal_case <signal> <foreground> <expected exit status>
signal_case() {
	local sig="$1" fg="$2" want="$3" what t0 n
	what="SIG$1 during a hung $2 command in the foreground"
	[[ "$fg" != held ]] || what="SIG$1 during a held upload in the foreground"
	start_run "$fg"
	t0="$(ms)"
	kill -s "$sig" "$RUN_PID"
	await_run "$t0"
	n="$(grep -c '^compute instances delete vos-test-limits ' "$STUB_LOG" || true)"
	if [[ -n "${T_DEL[vos-test-limits]:-}" ]] && ((T_DEL[vos-test-limits] <= 3000 && n == 1)); then
		report ok "${what}: the cleanup deleted the VM ${T_DEL[vos-test-limits]} ms after the signal (once)"
	else
		report FAIL "${what}: the cleanup deleted the VM within 3 s of the signal, once (after ${T_DEL[vos-test-limits]:-no} ms, ${n} call(s))"
	fi
	if [[ -n "$T_END" ]] && ((T_END <= 10000 && RUN_RC == want)) && grep -q "SIG$sig received" "$tmp/signal.out" &&
		! grep -q 'the foreground command returned' "$tmp/signal.out"; then
		report ok "${what}: the run said so and exited ${RUN_RC} after ${T_END} ms"
	else
		report FAIL "${what}: the run said so and exited ${want} within 10 s (exit ${RUN_RC} after ${T_END:-more than 30000} ms)"
	fi
	stopped_line "$what" "SIG$sig" 1 1
	no_stub_left "$what"
}

echo "==> 7. SIGTERM, SIGINT and SIGHUP while a held upload or a gcloud query runs in the foreground"
signal_case TERM held 143
signal_case TERM gcloud 143
signal_case INT held 130
signal_case INT gcloud 130
signal_case HUP held 129
signal_case HUP gcloud 129

echo "==> 8. a deletion already running, and more signals during the cleanup (each deletion takes 5 s)"
STUB_DELETE_DELAY=5 start_run finish vos-test-limits vos-test-limits-2
what="SIGTERM while the second VM is being deleted"
t0="$(ms)"
kill -s TERM "$RUN_PID"
poll_run "$t0" 1
# To the run's process group, as a terminal's Ctrl-C or hangup would be.
for sig in TERM INT HUP; do kill -s "$sig" -- "-$RUN_PID" 2>/dev/null || true; done
await_run "$t0"
# The output line numbers of the first VM's deletion start and of the end
# of the second's.
started="$(grep -n '^==> deleting vos-test-limits$' "$tmp/signal.out" | head -n1 | cut -d: -f1)"
ended="$(grep -n '^==> deleted vos-test-limits-2$' "$tmp/signal.out" | head -n1 | cut -d: -f1)"
if [[ -n "${T_DEL[vos-test-limits]:-}" ]] && ((T_DEL[vos-test-limits] <= 3000 && ${started:-2} < ${ended:-1})); then
	report ok "${what}: the first VM's deletion started ${T_DEL[vos-test-limits]} ms after the signal, while the second's was still running"
else
	report FAIL "${what}: the first VM's deletion started within 3 s, while the second's was still running (after ${T_DEL[vos-test-limits]:-no} ms)"
fi
if [[ "$(grep -c '^compute instances delete vos-test-limits ' "$STUB_LOG")" == 1 &&
	"$(grep -c '^compute instances delete vos-test-limits-2 ' "$STUB_LOG")" == 1 ]] &&
	grep -q '^==> deleted vos-test-limits$' "$tmp/signal.out" && grep -q '^==> deleted vos-test-limits-2$' "$tmp/signal.out"; then
	report ok "${what}: each VM was deleted exactly once, the second by its deletion already in progress"
else
	report FAIL "${what}: each VM was deleted exactly once, the second by its deletion already in progress"
fi
if [[ -n "$T_END" ]] && ((T_END <= 10000 && RUN_RC == 143)); then
	report ok "${what}: SIGTERM, SIGINT and SIGHUP to the process group during the cleanup changed nothing; exit 143 after ${T_END} ms"
else
	report FAIL "${what}: SIGTERM, SIGINT and SIGHUP to the process group during the cleanup changed nothing; exit 143 within 10 s (exit ${RUN_RC} after ${T_END:-more than 30000} ms)"
fi
stopped_line "$what" SIGTERM 1 1
no_stub_left "$what"

echo "==> 9. a deletion that hangs: the cleanup is bounded (VOS_GCP_STEP_TIMEOUT=2)"
STUB_DELETE_DELAY=300 VOS_GCP_STEP_TIMEOUT=2 start_run gcloud
what="a hung deletion"
t0="$(ms)"
kill -s TERM "$RUN_PID"
await_run "$t0"
if [[ "$(grep -c '^compute instances delete vos-test-limits ' "$STUB_LOG")" == 2 ]] &&
	grep -q 'could not delete vos-test-limits' "$tmp/signal.out" && [[ -n "$T_END" ]] && ((T_END <= 15000 && RUN_RC == 143)); then
	report ok "${what}: two attempts of 2 s, a warning naming the VM, exit 143 after ${T_END} ms"
else
	report FAIL "${what}: two attempts of 2 s, a warning naming the VM, exit 143 within 15 s (exit ${RUN_RC} after ${T_END:-more than 30000} ms)"
fi
if grep -qx 'FAIL  cleanup: the run deletes the VM vos-test-limits it created (it may still run and cost money)' "$tmp/signal.out" &&
	grep -qF "NOT DELETED: vos-test-limits may still be running and costing money (counted until now above); delete with: $tmp/gcloud compute instances delete vos-test-limits --zone " "$tmp/signal.out"; then
	report ok "${what}: the summary records it as a FAIL, and the exact delete command follows"
else
	report FAIL "${what}: the summary records it as a FAIL, and the exact delete command follows"
fi
stopped_line "$what" SIGTERM 2 1
no_stub_left "$what"

echo "==> 10. the program reading the run's output goes away, then SIGHUP: the transcript keeps the cleanup's report"
# The run writes to a pipe whose reader is then killed, as when the
# terminal or a wrapper goes away; its transcript is set up as main does it.
: >"$STUB_LOG"
rm -rf "$tmp/run" "$tmp/out.fifo"
mkfifo "$tmp/out.fifo"
cat "$tmp/out.fifo" >/dev/null &
reader=$!
set -m
VOS_GCP_GCLOUD_TIMEOUT=600 bash -c '
	source "$1" && use_platform "$TL_PLATFORM"
	RUN="$2/run"
	mkdir -p "$RUN"
	keep=0 max_minutes=60 variant=prod M=/dev/null MODE=setup
	CREATED=(vos-test-limits)
	CREATED_AT[vos-test-limits]="$(date +%s)"
	DEADLINE=$(($(date +%s) + 3600))
	start_transcript "$RUN/transcript.txt"
	install_traps
	start_watchdog
	check "a check before the signal" true
	vm_endpoint vos-test-limits
	echo "the foreground command returned: the signal did not stop it"
' bash "$here/run.sh" "$tmp" >"$tmp/out.fifo" 2>&1 &
RUN_PID=$!
set +m
for i in $(seq 1 100); do
	grep -q '^compute instances describe vos-test-limits ' "$STUB_LOG" && break
	sleep 0.1
done
kill "$reader"
wait "$reader" 2>/dev/null || true
sleep 0.3
what="SIGHUP after the output's reader went away"
T_DEL=()
t0="$(ms)"
kill -s HUP "$RUN_PID"
poll_run "$t0" 30
[[ -n "$T_END" ]] || kill -KILL "$RUN_PID" 2>/dev/null || true
set +e
wait "$RUN_PID"
RUN_RC=$?
set -e
sed -e 's/^/    transcript: /' "$tmp/run/transcript.txt"
if [[ -n "${T_DEL[vos-test-limits]:-}" ]] && ((T_DEL[vos-test-limits] <= 3000)) && [[ -n "$T_END" ]] &&
	((T_END <= 10000 && RUN_RC == 129)); then
	report ok "${what}: the cleanup deleted the VM ${T_DEL[vos-test-limits]} ms after the signal; exit 129 after ${T_END} ms"
else
	report FAIL "${what}: the cleanup deleted the VM within 3 s; exit 129 within 10 s (after ${T_DEL[vos-test-limits]:-no} ms; exit ${RUN_RC} after ${T_END:-more than 30000} ms)"
fi
if grep -q 'SIGHUP received' "$tmp/run/transcript.txt" && grep -q '^==> deleted vos-test-limits$' "$tmp/run/transcript.txt" &&
	grep -qx 'result: stopped by SIGHUP after 1 checks (1 passed); the run is incomplete' "$tmp/run/transcript.txt" &&
	grep -q '^==> transcript: ' "$tmp/run/transcript.txt"; then
	report ok "${what}: the transcript has the signal, the deletion, the result line saying that SIGHUP stopped the run, and the cleanup's last line"
else
	report FAIL "${what}: the transcript has the signal, the deletion, the result line saying that SIGHUP stopped the run, and the cleanup's last line"
fi
no_stub_left "$what"

echo "==> 11. the plan's estimate and --max-minutes"
out="$(timeout 60 bash -c '
	source "$1" && use_platform "$TL_PLATFORM"
	set +e
	show() {
		plan_estimate
		echo "$1: ${PLAN_MINUTES} minutes, ${PLAN_VM_MINUTES} VM-minutes"
	}
	for m in "${ALL_MODES[@]}"; do echo "minutes $m ${MODE_MINUTES[$m]}"; done
	MODES=(private allowlist public fault sessions)
	show default
	MODES=(private allowlist public fault sessions pi pi-tasks)
	show key
	MODES=("${ALL_MODES[@]}")
	show all
	MODES=(private)
	show one-private
	MODES=("${ALL_MODES[@]}")
	SLOW_SECS=900
	show all-slow-900
	SLOW_SECS=330
	max_minutes=30
	plan_estimate
	(max_minutes_given=0 DRY_RUN=0 && plan_fits_deadline && echo "yes-default returned")
	echo "yes-default exit=$?"
	(max_minutes_given=1 DRY_RUN=0 && plan_fits_deadline && echo "yes-given returned")
	echo "yes-given exit=$?"
	(max_minutes_given=0 DRY_RUN=1 && plan_fits_deadline && echo "dry-run returned")
	echo "dry-run exit=$?"
	MODES=(private)
	show private
	(max_minutes_given=0 DRY_RUN=0 && plan_fits_deadline && echo "private returned")
	echo "private exit=$?"
' bash "$here/run.sh" 2>&1)" || true
printf '%s\n' "$out" | sed -e 's/^/    /'
# plan_line NAME: "MINUTES VM-MINUTES" of the plan NAME.
plan_line() { sed -n "s/^$1: \([0-9]*\) minutes, \([0-9]*\) VM-minutes\$/\1 \2/p" <<<"$out"; }
# minutes MODE: the mode's MODE_MINUTES.
minutes() { sed -n "s/^minutes $1 \([0-9]*\)\$/\1/p" <<<"$out"; }
read -r all_min all_vm <<<"$(plan_line all)"
read -r slow_min _ <<<"$(plan_line all-slow-900)"
read -r private_min _ <<<"$(plan_line one-private)"
if [[ -n "$all_min" && -n "$all_vm" ]] && ((all_min <= 120)); then
	report ok "all modes: about ${all_min} minutes and ${all_vm} VM-minutes, within the default --max-minutes 120"
else
	report FAIL "all modes: about ${all_min:-?} minutes and ${all_vm:-?} VM-minutes, within the default --max-minutes 120"
fi
# The modes kept from the runs of 2026-10-12 took at most these minutes
# then (MODE_MINUTES' comment); each estimate is at least 1.5 times that.
# fault is left out: it lost its image refusals with the image scan
# (0610802), so its time then no longer bounds it.
low=""
for mt in private:1.3 allowlist:2.9 public:3.2 sessions:7.2 pi:2.3 terminal:2.3; do
	m="${mt%%:*}"
	awk -v e="$(minutes "$m")" -v t="${mt#*:}" 'BEGIN { exit !(e != "" && e >= 1.5 * t) }' || low+=" $m"
done
if [[ -z "$low" && -n "$(minutes pi-tasks)" ]] && (($(minutes pi-tasks) >= $(minutes pi))); then
	report ok "each mode's estimate (fault aside) is at least 1.5 times what it took on 2026-10-12, and pi-tasks at least that of pi"
else
	report FAIL "each mode's estimate (fault aside) is at least 1.5 times what it took on 2026-10-12 (short:${low:- none}), and pi-tasks at least that of pi"
fi
if [[ -n "$slow_min" && -n "$all_min" ]] && ((slow_min == all_min + 10)); then
	report ok "VOS_GCP_SLOW_SECS=900 adds 10 minutes to the sessions mode (${all_min} to ${slow_min})"
else
	report FAIL "VOS_GCP_SLOW_SECS=900 adds 10 minutes to the sessions mode (${all_min:-?} to ${slow_min:-?})"
fi
if grep -q "^error: the estimated ${all_min:-?} minutes exceed --max-minutes 30: .*; pass --max-minutes " <<<"$out" &&
	[[ "$out" == *"yes-default exit=1"* && "$out" != *"yes-default returned"* ]]; then
	report ok "an estimate above --max-minutes: --yes without --max-minutes refuses to start"
else
	report FAIL "an estimate above --max-minutes: --yes without --max-minutes refuses to start"
fi
if grep -qx "warning: the estimated ${all_min:-?} minutes exceed --max-minutes 30: the watchdog may stop the run before its last modes, and the run then fails" <<<"$out" &&
	[[ "$out" == *"yes-given returned"* && "$out" == *"yes-given exit=0"* ]]; then
	report ok "  ... with --max-minutes given, it warns and starts"
else
	report FAIL "  ... with --max-minutes given, it warns and starts"
fi
if [[ "$out" == *"; with --yes the run refuses to start unless --max-minutes is given"* &&
	"$out" == *"dry-run returned"* && "$out" == *"dry-run exit=0"* ]]; then
	report ok "  ... a dry run warns, saying that --yes would refuse"
else
	report FAIL "  ... a dry run warns, saying that --yes would refuse"
fi
if [[ "$out" == *"private returned"* && "$(grep -c 'exceed --max-minutes' <<<"$out")" == 3 ]]; then
	report ok "a plan within --max-minutes (private only) starts without a word"
else
	report FAIL "a plan within --max-minutes (private only) starts without a word"
fi

echo "==> 12. the quota preflight: the region's and the project's quotas"
cat >"$tmp/gcloud-quota" <<'EOF'
#!/bin/bash
printf '%s\n' "$*" >>"$STUB_LOG"
case "$*" in
	*"images describe"* | *"firewall-rules describe"*) echo vos-stub ;;
	*"regions describe"*) [[ -n "${STUB_REGION:-}" ]] && printf '%s\n' "$STUB_REGION" || exit 1 ;;
	*"project-info describe"*) [[ -n "${STUB_PROJECT:-}" ]] && printf '%s\n' "$STUB_PROJECT" || exit 1 ;;
	*) exit 1 ;;
esac
EOF
chmod 0755 "$tmp/gcloud-quota"
# region_json LIMIT [CPUS_LIMIT]: the region's quotas as gcloud prints
# them, with room for 40 vCPUs and 10 addresses, but LIMIT for the
# platforms' vCPU metrics (N2D_CPUS, C3_CPUS) and CPUS_LIMIT (default
# 3000) for CPUS, of which 16 are in use (an E2 or N1 builder's).
region_json() {
	printf '{"name": "us-central1", "quotas": [{"limit": %s, "metric": "CPUS", "usage": 16.0}, {"limit": %s, "metric": "N2D_CPUS", "usage": 0.0}, {"limit": %s, "metric": "C3_CPUS", "usage": 0.0}, {"limit": 575.0, "metric": "IN_USE_ADDRESSES", "usage": 1.0}]}\n' "${2:-3000.0}" "$1" "$1"
}
# project_json LIMIT USAGE: the project's quotas, CPUS_ALL_REGIONS among them.
project_json() {
	printf '{"name": "vos-test-project", "quotas": [{"limit": 1000.0, "metric": "SNAPSHOTS", "usage": 0.0}, {"limit": %s, "metric": "CPUS_ALL_REGIONS", "usage": %s}]}\n' "$1" "$2"
}
# preflight_case REGION_JSON PROJECT_JSON: gcp_preflight for ten VMs
# against the stub (an empty JSON: the query fails); prints its output, then
# "returned" or its exit status.
preflight_case() {
	: >"$STUB_LOG"
	STUB_REGION="$1" STUB_PROJECT="$2" VOS_GCLOUD="$tmp/gcloud-quota" VOS_GCP_PROJECT=vos-test-project timeout 60 bash -c '
		source "$1" && use_platform "$TL_PLATFORM"
		gcp_preflight vos-test-image 10
		echo "gcp_preflight returned"
	' bash "$here/run.sh" 2>&1 || echo "gcp_preflight exit=$?"
}
out="$(preflight_case "$(region_json 3000.0)" "$(project_json 64.0 24.0)")"
printf '%s\n' "$out" | sed -e 's/^/    /'
if grep -qE '^==> quota CPUS_ALL_REGIONS of project vos-test-project \(all regions\): 24(\.0)? of 64(\.0)? in use, the run needs 40 vCPUs$' <<<"$out" &&
	[[ "$out" == *"gcp_preflight returned"* ]] && grep -q '^compute project-info describe --project vos-test-project ' "$STUB_LOG"; then
	report ok "CPUS_ALL_REGIONS with room for exactly the 40 vCPUs of ten VMs: read from project-info, passed"
else
	report FAIL "CPUS_ALL_REGIONS with room for exactly the 40 vCPUs of ten VMs: read from project-info, passed"
fi
out="$(preflight_case "$(region_json 3000.0)" "$(project_json 64.0 25.0)")"
printf '%s\n' "$out" | sed -e 's/^/    /'
if grep -qE '^error: quota CPUS_ALL_REGIONS of project vos-test-project \(all regions\): 25(\.0)? of 64(\.0)? in use, the run needs 40 more vCPUs; ' <<<"$out" &&
	[[ "$out" == *"gcp_preflight exit=1"* && "$out" != *"gcp_preflight returned"* ]]; then
	report ok "CPUS_ALL_REGIONS one vCPU short (39 free, 40 needed): the run stops"
else
	report FAIL "CPUS_ALL_REGIONS one vCPU short (39 free, 40 needed): the run stops"
fi
out="$(preflight_case "$(region_json 32.0)" "$(project_json 64.0 0.0)")"
printf '%s\n' "$out" | sed -e 's/^/    /'
if grep -qE '^error: quota (N2D|C3)_CPUS in us-central1: 0(\.0)? of 32(\.0)? in use, the run needs 40 more vCPUs; ' <<<"$out" &&
	[[ "$out" == *"gcp_preflight exit=1"* && "$out" != *"gcp_preflight returned"* ]]; then
	report ok "the region's vCPU quota of the platform short: the run stops"
else
	report FAIL "the region's vCPU quota of the platform short: the run stops"
fi
# N2D and C3 VMs do not count against the region's CPUS quota: a full
# CPUS (16 of 24 in use, fewer than the 40 vCPUs of ten VMs free) must not
# stop the run when the platform's own vCPU quota has room.
out="$(preflight_case "$(region_json 3000.0 24.0)" "$(project_json 64.0 0.0)")"
printf '%s\n' "$out" | sed -e 's/^/    /'
if [[ "$out" == *"gcp_preflight returned"* && "$out" != *"quota CPUS in "* ]] &&
	grep -qE '^==> quota (N2D|C3)_CPUS in us-central1: 0(\.0)? of 3000(\.0)? in use, the run needs 40 vCPUs$' <<<"$out"; then
	report ok "the region's CPUS quota full (8 vCPUs free, 40 needed) and the platform's vCPU quota with room: passed (CPUS is not checked)"
else
	report FAIL "the region's CPUS quota full (8 vCPUs free, 40 needed) and the platform's vCPU quota with room: passed (CPUS is not checked)"
fi
out="$(preflight_case "$(region_json 3000.0)" "")"
printf '%s\n' "$out" | sed -e 's/^/    /'
if grep -qx 'warning: could not read quota CPUS_ALL_REGIONS of project vos-test-project (all regions); the run needs 40 vCPUs' <<<"$out" &&
	grep -qE '^==> quota IN_USE_ADDRESSES in us-central1: 1(\.0)? of 575(\.0)? in use, the run needs 10 external IPv4 address\(es\)$' <<<"$out" &&
	[[ "$out" == *"gcp_preflight returned"* ]]; then
	report ok "a project quota that cannot be read: a warning in vCPUs, after the region's quotas were checked (addresses counted as such)"
else
	report FAIL "a project quota that cannot be read: a warning in vCPUs, after the region's quotas were checked (addresses counted as such)"
fi

out="$(preflight_case "$(region_json 3000.0)" '{"name": "vos-test-project", "quotas": [{"limit": 1000.0, "metric": "SNAPSHOTS", "usage": 0.0}]}')"
printf '%s\n' "$out" | sed -e 's/^/    /'
if grep -qx '==> quota CPUS_ALL_REGIONS of project vos-test-project (all regions): the project has none (Google sets it for some projects only), not checked; the run needs 40 vCPUs' <<<"$out" &&
	[[ "$out" != *"warning: could not read quota CPUS_ALL_REGIONS"* && "$out" == *"gcp_preflight returned"* ]]; then
	report ok "a project without a CPUS_ALL_REGIONS quota (read, not listed): said so, no warning, the run goes on"
else
	report FAIL "a project without a CPUS_ALL_REGIONS quota (read, not listed): said so, no warning, the run goes on"
fi
out="$(preflight_case '{"name": "us-central1", "quotas": [{"limit": 575.0, "metric": "IN_USE_ADDRESSES", "usage": 1.0}]}' "$(project_json 64.0 0.0)")"
printf '%s\n' "$out" | sed -e 's/^/    /'
if grep -qE '^warning: quota (N2D|C3)_CPUS in us-central1 is not listed, not checked; the run needs 40 vCPUs$' <<<"$out" &&
	[[ "$out" == *"gcp_preflight returned"* ]]; then
	report ok "a region without the platform's vCPU quota listed: a warning, the run goes on"
else
	report FAIL "a region without the platform's vCPU quota listed: a warning, the run goes on"
fi

# The PATH directories main_case puts first (they once held unshare stubs).
mkdir "$tmp/userns-denied" "$tmp/userns-allowed"

echo "==> 14. main: the offline checks and the estimate before the dry run and the quota preflight"
# Placeholder build outputs, enough for main to reach its plan with
# --modes private; python3 (the cryptography module, the demo agent tar's
# server.py) and create-vm.sh are stubbed, and gcloud refuses every call.
mkdir -p "$tmp/out/vopenshell" "$tmp/out/gcp-snp/prod" "$tmp/out/gcp-tdx/prod" "$tmp/deploy"
printf '#!/bin/sh\nexit 0\n' >"$tmp/out/vopenshell/vopenshell"
for p in gcp-snp gcp-tdx; do
	printf '{"platform": "%s", "image_name": "vos-test-image", "artifacts": {"openshell-supervisor-image": "00"}}\n' "$p" \
		>"$tmp/out/$p/prod/release.json"
done
printf '{"tar": {"path": "demo-agent.tar"}, "image_id": "sha256:00", "image": "vos-demo-agent:test"}\n' \
	>"$tmp/out/demo-agent-artifacts.json"
: >"$tmp/out/demo-agent.tar"
printf '#!/bin/sh\necho "create-vm.sh $*" >>"$STUB_LOG"\n' >"$tmp/deploy/create-vm.sh"
printf '#!/bin/sh\necho "gcloud $*" >>"$STUB_LOG"\nexit 1\n' >"$tmp/gcloud-refuse"
chmod 0755 "$tmp/out/vopenshell/vopenshell" "$tmp/deploy/create-vm.sh" "$tmp/gcloud-refuse"
# Commands main requires but does not run before the quota preflight, last
# in PATH for a host that lacks them.
mkdir "$tmp/req"
for c in curl openssl xxd cmp; do
	printf '#!/bin/sh\necho "stub %s: not expected to run" >&2\nexit 127\n' "$c" >"$tmp/req/$c"
	chmod 0755 "$tmp/req/$c"
done
# main_case DIR STRICT MINUTES ARG...: main --platform TL_PLATFORM --modes
# private ARG... with DIR's unshare stub first in PATH,
# VOS_GCP_REQUIRE_OFFLINE_CHECKS=STRICT and the private mode estimated at
# MINUTES (empty: run.sh's); prints its output, then its exit status.
main_case() {
	local dir="$1" strict="$2" minutes="$3" rc=0
	shift 3
	: >"$STUB_LOG"
	PATH="$tmp/$dir:$PATH:$tmp/req" VOS_GCP_REQUIRE_OFFLINE_CHECKS="$strict" TL_MINUTES="$minutes" TL_DEPLOY="$tmp/deploy" \
		VOS_OUT_DIR="$tmp/out" VOS_GCLOUD="$tmp/gcloud-refuse" VOS_GCP_PROJECT=vos-test-project timeout 60 bash -c '
		source "$1"
		shift
		VOS_DEPLOY_DIR="$TL_DEPLOY"
		[[ -z "$TL_MINUTES" ]] || MODE_MINUTES[private]="$TL_MINUTES"
		python3() { return 0; }
		main --platform "$TL_PLATFORM" --modes private "$@"
	' bash "$here/run.sh" "$@" 2>&1 || rc=$?
	echo "main exit=$rc"
}
# line_of TEXT: the number of the first line of $out that holds TEXT (0: none).
line_of() {
	local n
	n="$(grep -n -m1 -F -- "$1" <<<"$out" | cut -d: -f1)"
	echo "${n:-0}"
}
out="$(main_case userns-denied 0 200)"
printf '%s\n' "$out" | sed -e 's/^/    /'
plan_l="$(line_of '==> plan: 1 VM(s) (private)')"
over_l="$(line_of 'warning: the estimated 203 minutes exceed --max-minutes 120: ')"
dry_l="$(line_of '==> DRY RUN: nothing is created')"
if ((plan_l > 0 && plan_l < over_l && over_l < dry_l)) && [[ "$out" != *"unshare"* ]] &&
	[[ "$out" == *"main exit=0"* ]] && grep -q '^create-vm.sh ' "$STUB_LOG" && ! grep -q '^gcloud ' "$STUB_LOG"; then
	report ok "dry run: the plan warns that its estimate exceeds --max-minutes, before the VM commands"
else
	report FAIL "dry run: the plan warns that its estimate exceeds --max-minutes, before the VM commands"
fi
out="$(main_case userns-allowed 0 200 --yes)"
printf '%s\n' "$out" | sed -e 's/^/    /'
if grep -q '^error: the estimated 203 minutes exceed --max-minutes 120: ' <<<"$out" && [[ "$out" == *"main exit=1"* ]] &&
	[[ ! -s "$STUB_LOG" ]]; then
	report ok "--yes with that estimate: main refuses before the quota preflight (no gcloud call)"
else
	report FAIL "--yes with that estimate: main refuses before the quota preflight (no gcloud call)"
fi
out="$(main_case userns-allowed 1 "" --yes)"
printf '%s\n' "$out" | sed -e 's/^/    /'
if grep -q '^error: image vos-test-image not found in vos-test-project ' <<<"$out" && [[ "$out" == *"main exit=1"* ]] &&
	[[ "$out" == *"==> plan: 1 VM(s) (private)"* && "$out" != *"unshare -rn is not allowed"* && "$out" != *"exceed --max-minutes"* ]] &&
	[[ "$(head -n1 "$STUB_LOG")" == "gcloud compute images describe vos-test-image "* ]]; then
	report ok "--yes otherwise (estimate within --max-minutes): main reaches the quota preflight, which this gcloud stub fails"
else
	report FAIL "--yes otherwise (estimate within --max-minutes): main reaches the quota preflight, which this gcloud stub fails"
fi

echo "==> 15. a VM that cannot be deleted at the end of a run whose checks passed"
# The run's one check passed and its body exits 0; the VM was created
# 10 minutes ago and its mode ended 9 minutes ago (GONE_AT), but every
# deletion fails.
: >"$STUB_LOG"
rm -rf "$tmp/run15"
set +e
out="$(STUB_DELETE_FAIL=1 VOS_GCP_PROJECT=vos-test-project VOS_ZONE=us-central1-a timeout 60 bash -c '
	source "$1" && use_platform "$TL_PLATFORM"
	RUN="$2/run15"
	mkdir -p "$RUN"
	keep=0 max_minutes=60 variant=prod M=/dev/null MODE=pv
	now=$(date +%s)
	CREATED=(vos-test-limits)
	CREATED_AT[vos-test-limits]=$((now - 600))
	GONE_AT[vos-test-limits]=$((now - 540))
	DEADLINE=$((now + 3600))
	save_output
	install_traps
	check "a check that passes" true
	exit 0
' bash "$here/run.sh" "$tmp" 2>&1)"
rc=$?
set -e
printf '%s\n' "$out" | sed -e 's/^/    /'
cost_l="$(grep -n -m1 '^VM time: ' <<<"$out" | cut -d: -f1 || true)"
cmd_l="$(grep -n -m1 -F "NOT DELETED: vos-test-limits may still be running and costing money (counted until now above); delete with: $tmp/gcloud compute instances delete vos-test-limits --zone us-central1-a --project vos-test-project" <<<"$out" | cut -d: -f1 || true)"
if ((rc == 1)) && grep -qx 'FAIL  cleanup: the run deletes the VM vos-test-limits it created (it may still run and cost money)' <<<"$out" &&
	grep -qx 'result: 1 of 2 checks passed' <<<"$out" && [[ "$(grep -c '^compute instances delete vos-test-limits ' "$STUB_LOG")" == 2 ]]; then
	report ok "a deletion that fails twice: a FAIL in the summary, exit 1 although every other check passed"
else
	report FAIL "a deletion that fails twice: a FAIL in the summary, exit 1 although every other check passed (exit ${rc})"
fi
if grep -q '^VM time: 1 VM(s), 10 VM-minutes;' <<<"$out"; then
	report ok "  ... the VM is costed until now (10 VM-minutes), not until its deletion was requested (1)"
else
	report FAIL "  ... the VM is costed until now (10 VM-minutes), not until its deletion was requested (1)"
fi
if [[ -n "$cost_l" && -n "$cmd_l" ]] && ((cmd_l > cost_l)) &&
	grep -qF "could not delete vos-test-limits; if it still exists, delete it with: $tmp/gcloud compute instances delete vos-test-limits --zone us-central1-a --project vos-test-project; gcloud said:" <<<"$out" &&
	[[ "$out" != *"cleanup.sh"* ]]; then
	report ok "  ... the exact delete command of that VM comes with the warning and again after the cost line (no project-wide cleanup.sh)"
else
	report FAIL "  ... the exact delete command of that VM comes with the warning and again after the cost line (no project-wide cleanup.sh)"
fi

echo "==> 16. the demo agent image for FROM lines: loaded and its tag recorded in the main shell (demo_base_ensure)"
mkdir "$tmp/demobin"
cat >"$tmp/demobin/docker" <<'STUB'
#!/bin/bash
# docker as a stub for the demo agent's tag: inspect prints the ID in the
# file STUB_DEMO_ID (no tag if it does not exist), load makes the tag name
# sha256:aaaa, image rm succeeds.
printf 'docker %s\n' "$*" >>"$STUB_LOG"
case "$*" in
	"image inspect -f {{.Id}} vos-test-limits/demo:1") [[ -e "$STUB_DEMO_ID" ]] && cat "$STUB_DEMO_ID" || exit 1 ;;
	"load -i /dev/null") echo sha256:aaaa >"$STUB_DEMO_ID" ;;
	"image rm "*) ;;
	*) exit 1 ;;
esac
STUB
chmod 0755 "$tmp/demobin/docker"
# demo_case <ID the tag names, or empty for no tag>: demo_base_ensure, then
# $(demo_base) as the modes use it, then the exit cleanup.
demo_case() {
	: >"$STUB_LOG"
	rm -f "$tmp/demo-id"
	[[ -z "$1" ]] || echo "$1" >"$tmp/demo-id"
	PATH="$tmp/demobin:$PATH" STUB_DEMO_ID="$tmp/demo-id" timeout 60 bash -c '
		source "$1" && use_platform "$TL_PLATFORM"
		RUN="$2/run16"
		mkdir -p "$RUN"
		keep=0 max_minutes=60 variant=prod M=/dev/null MODE=ft
		DEMO_REF=vos-test-limits/demo:1 AGENT_ID=sha256:aaaa TAR=/dev/null
		save_output
		install_traps
		demo_base_ensure
		echo "FROM $(demo_base)"
		echo "to remove on exit: (${TAGS_TO_REMOVE[*]})"
	' bash "$here/run.sh" "$tmp" 2>&1 || true
}
out="$(demo_case "")"
printf '%s\n' "$out" | sed -e 's/^/    /'
sed -e 's/^/    stub log: /' "$STUB_LOG"
if [[ "$out" == *"FROM vos-test-limits/demo:1@sha256:aaaa"* && "$out" == *"to remove on exit: (vos-test-limits/demo:1)"* ]] &&
	[[ "$(grep -c '^docker load -i /dev/null$' "$STUB_LOG")" == 1 ]] && grep -q '^docker image rm vos-test-limits/demo:1$' "$STUB_LOG"; then
	report ok "no tag: the tar is loaded once, and the tag the run created is recorded and removed on exit"
else
	report FAIL "no tag: the tar is loaded once, and the tag the run created is recorded and removed on exit"
fi
out="$(demo_case sha256:bbbb)"
printf '%s\n' "$out" | sed -e 's/^/    /'
if [[ "$out" == *"to remove on exit: ()"* ]] && [[ "$(grep -c '^docker load -i /dev/null$' "$STUB_LOG")" == 1 ]] &&
	! grep -q '^docker image rm' "$STUB_LOG"; then
	report ok "the tag names another build: the run's tar is loaded, and the tag (not the run's) is not removed on exit"
else
	report FAIL "the tag names another build: the run's tar is loaded, and the tag (not the run's) is not removed on exit"
fi
out="$(demo_case sha256:aaaa)"
printf '%s\n' "$out" | sed -e 's/^/    /'
if [[ "$out" == *"FROM vos-test-limits/demo:1@sha256:aaaa"* && "$out" == *"to remove on exit: ()"* ]] &&
	! grep -q '^docker load' "$STUB_LOG"; then
	report ok "the tag names the run's image: nothing is loaded or removed"
else
	report FAIL "the tag names the run's image: nothing is loaded or removed"
fi

echo "==> 17. the wait for GATEWAY_READY ends at its deadline although status queries go unanswered (wait_ready)"
mkdir "$tmp/curlbin"
cat >"$tmp/curlbin/curl" <<'STUB'
#!/bin/bash
# curl as a stub: logs its --max-time. With STUB_CURL_ONCE, prints that
# file once (then removes it) and fails at once afterwards (a refused
# connection); with STUB_CURL_PHASE, answers that phase; otherwise it
# waits out --max-time as a connection whose packets a firewall drops.
mt=""
args=("$@")
for ((i = 0; i < ${#args[@]}; i++)); do [[ "${args[i]}" != --max-time ]] || mt="${args[i + 1]}"; done
printf 'curl --max-time %s\n' "$mt" >>"$STUB_LOG"
if [[ -n "${STUB_CURL_ONCE:-}" ]]; then
	[[ -e "$STUB_CURL_ONCE" ]] || exit 7
	cat "$STUB_CURL_ONCE"
	rm -f "$STUB_CURL_ONCE"
	exit 0
fi
if [[ -n "${STUB_CURL_PHASE:-}" ]]; then
	printf '{"phase": "%s"}\n' "$STUB_CURL_PHASE"
	exit 0
fi
sleep "$mt"
exit 28
STUB
chmod 0755 "$tmp/curlbin/curl"
# ready_case <deadline, ms from now>: wait_ready with the curl stub; prints
# its exit status and how long it took.
ready_case() {
	: >"$STUB_LOG"
	PATH="$tmp/curlbin:$PATH" STUB_STATUS=RUNNING timeout 60 bash -c '
		source "$1" && use_platform "$TL_PLATFORM"
		set +e
		t0="$(now_ms)"
		wait_ready vos-test-limits 127.0.0.1:9 $((t0 + $2))
		echo "exit=$? after $(($(now_ms) - t0)) ms"
	' bash "$here/run.sh" "$1" 2>&1 || true
}
# ready_ms: the milliseconds that the last ready_case ($out) took.
ready_ms() { sed -n 's/^exit=[0-9]* after \([0-9]*\) ms$/\1/p' <<<"$out"; }
out="$(ready_case 7000)"
printf '%s\n' "$out" | sed -e 's/^/    /'
sed -e 's/^/    stub log: /' "$STUB_LOG"
ms="$(ready_ms)"
if [[ "$out" == *"exit=1 after "* && "$out" == *"not ready by the end of the setup's 600 s wait for GATEWAY_READY (last phase: unreachable)"* ]] &&
	[[ -n "$ms" ]] && ((ms >= 6900 && ms < 9000)) && ! grep -qvE '^curl --max-time ([0-4]\.[0-9]{3}|5\.000)$' "$STUB_LOG"; then
	report ok "unanswered status queries and a deadline 7 s ahead: the wait gave up after ${ms} ms, each query bounded by the time left (at most 5 s)"
else
	report FAIL "unanswered status queries and a deadline 7 s ahead: the wait gave up after ${ms:-?} ms (expected 6900 to 9000), each query bounded by the time left (at most 5 s)"
fi
out="$(ready_case -1000)"
printf '%s\n' "$out" | sed -e 's/^/    /'
ms="$(ready_ms)"
if [[ "$out" == *"exit=1 after "* && -n "$ms" ]] && ((ms >= 4900 && ms < 6500)) && [[ "$(grep -c '^curl ' "$STUB_LOG")" == 1 ]]; then
	report ok "a VM whose turn comes after the shared deadline: one status query of at most 5 s (${ms} ms)"
else
	report FAIL "a VM whose turn comes after the shared deadline: one status query of at most 5 s (${ms:-?} ms, $(grep -c '^curl ' "$STUB_LOG") queries)"
fi
out="$(STUB_CURL_PHASE=gateway_ready ready_case 7000)"
printf '%s\n' "$out" | sed -e 's/^/    /'
ms="$(ready_ms)"
if [[ "$out" == *"exit=0 after "* && -n "$ms" ]] && ((ms < 2000)); then
	report ok "an endpoint that answers gateway_ready: the wait ends at once (${ms} ms)"
else
	report FAIL "an endpoint that answers gateway_ready: the wait ends at once (${ms:-?} ms)"
fi

echo "==> 18. a mode goes on after a passing status check although the next status request would fail (phase_was)"
# phase_case <status JSON>: a status check, then the guard that lets the
# mode go on; the curl stub answers the first status request only.
phase_case() {
	: >"$STUB_LOG"
	printf '%s\n' "$1" >"$tmp/status-once"
	PATH="$tmp/curlbin:$PATH" STUB_CURL_ONCE="$tmp/status-once" timeout 60 bash -c '
		source "$1" && use_platform "$TL_PLATFORM"
		E=127.0.0.1:9 MODE=pv
		check "  ... /v1/status: deploy closed, demo-private serving, 8 events" "status_is private,false,demo-private,8,closed"
		if phase_was closed; then echo "the mode goes on"; else echo "the mode stops"; fi
		printf "result %s\n" "${RESULTS[@]}"
	' bash "$here/run.sh" 2>&1 || true
}
out="$(phase_case '{"platform": "gcp-snp", "boot_id": "00", "access": "private", "deploy_open": false, "serving_sandbox": "demo-private", "ledger_len": 8, "phase": "closed"}')"
printf '%s\n' "$out" | sed -e 's/^/    /'
if [[ "$out" == *"the mode goes on"* && "$(grep -c '^result ' <<<"$out")" == 1 && "$(grep -c '^result PASS ' <<<"$out")" == 1 ]] &&
	[[ "$(grep -c '^curl ' "$STUB_LOG")" == 1 ]]; then
	report ok "the status check passed: the guard uses its answer (no second request, which would fail) and the mode goes on"
else
	report FAIL "the status check passed: the guard uses its answer (no second request, which would fail) and the mode goes on"
fi
out="$(phase_case '{"platform": "gcp-snp", "boot_id": "00", "access": "private", "deploy_open": false, "serving_sandbox": null, "ledger_len": 9, "phase": "faulted"}')"
printf '%s\n' "$out" | sed -e 's/^/    /'
if [[ "$out" == *"the mode stops"* ]] &&
	grep -qx 'result FAIL  pv: the boot is in phase closed, which the rest of the mode needs (its remaining checks are skipped)' <<<"$out"; then
	report ok "the boot is not closed (a FAULT) and a fresh request fails: the mode stops with a FAIL recorded, not silently"
else
	report FAIL "the boot is not closed (a FAULT) and a fresh request fails: the mode stops with a FAIL recorded, not silently"
fi

# A check whose condition stopped before status_is (the deploy failed)
# leaves an older STATUS, here one that shows closed: the guard must not
# trust it, and asks again (the one answer: gateway_ready, deploy open).
: >"$STUB_LOG"
printf '%s\n' '{"platform": "gcp-snp", "boot_id": "00", "access": "private", "deploy_open": true, "serving_sandbox": null, "ledger_len": 4, "phase": "gateway_ready"}' >"$tmp/status-once"
out="$(PATH="$tmp/curlbin:$PATH" STUB_CURL_ONCE="$tmp/status-once" timeout 60 bash -c '
	source "$1" && use_platform "$TL_PLATFORM"
	E=127.0.0.1:9 MODE=pl RC=1
	STATUS="{\"phase\": \"closed\"}"
	check "deploy: CLOSED (exit 0)" "[[ \$RC == 0 ]] && status_is private,false,demo-pv,8,closed"
	if phase_was closed; then echo "the mode goes on"; else echo "the mode stops"; fi
	printf "result %s\n" "${RESULTS[@]}"
' bash "$here/run.sh" 2>&1)" || true
printf '%s\n' "$out" | sed -e 's/^/    /'
if [[ "$out" == *"the mode stops"* && "$(grep -c '^curl ' "$STUB_LOG")" == 1 ]] &&
	grep -qx 'result FAIL  pl: the boot is in phase closed, which the rest of the mode needs (its remaining checks are skipped)' <<<"$out"; then
	report ok "a failed check left an older status that shows the phase: the guard asks again (one request), and the mode stops with a FAIL"
else
	report FAIL "a failed check left an older status that shows the phase: the guard asks again (one request), and the mode stops with a FAIL"
fi

echo "==> 19. this machine's address (X-Forwarded-For) is masked in the output of run and bg_wait"
out="$(VOS_TL_ADDR=198.51.100.23 timeout 60 bash -c '
	source "$1" && use_platform "$TL_PLATFORM"
	RUN="$2/run19"
	mkdir -p "$RUN"
	echo_headers() { printf "{\"headers\": [[\"X-Forwarded-For\", \"%s\"], [\"x-forwarded-proto\", \"https\"]]}\n" "$VOS_TL_ADDR"; }
	echo_later() { printf "a later line naming %s and %s/x\n" "$VOS_TL_ADDR" "$HOME"; }
	run echo_headers
	run echo_later
	bg_start "$RUN/bg.out" bash -c "echo \"background: \$VOS_TL_ADDR\""
	bg_wait "$RUN/bg.out"
	echo "learned: ${OPERATOR_ADDRS[*]}"
' bash "$here/run.sh" "$tmp" 2>&1)" || true
printf '%s\n' "$out" | sed -e 's/^/    /'
if [[ "$out" == *'{"headers": [["X-Forwarded-For", "<operator address>"], ["x-forwarded-proto", "https"]]}'* &&
	"$out" == *"a later line naming <operator address> and ~/x"* && "$out" == *"background: <operator address>"* ]] &&
	[[ "$(grep -c '198\.51\.100\.23' <<<"$out")" == 1 && "$out" == *"learned: 198.51.100.23"* ]]; then
	report ok "the X-Forwarded-For value is masked, learned, and masked again wherever later output names it"
else
	report FAIL "the X-Forwarded-For value is masked, learned, and masked again wherever later output names it"
fi

# The sessions mode's last check (addr_hidden): one address that no line
# of the transcript holds passes; the address in a line, an empty value,
# two values (two X-Forwarded-For headers, joined by a newline) and a
# transcript that cannot be read fail.
out="$(timeout 60 bash -c '
	source "$1" && use_platform "$TL_PLATFORM"
	d="$2/run19"
	mkdir -p "$d"
	printf "a line\nX-Forwarded-For <operator address>\n" >"$d/clean.txt"
	printf "a line\nseen from 198.51.100.23 here\n" >"$d/leak.txt"
	hidden() { if addr_hidden "$1" "$2"; then echo "$3: passes"; else echo "$3: fails"; fi; }
	hidden 198.51.100.23 "$d/clean.txt" "one IPv4 address, in no line"
	hidden 2001:db8::7 "$d/clean.txt" "one IPv6 address, in no line"
	hidden 198.51.100.23 "$d/leak.txt" "the address in a line"
	hidden "" "$d/clean.txt" "an empty value"
	hidden "$(printf "198.51.100.23\n203.0.113.7")" "$d/clean.txt" "two values"
	hidden 198.51.100.23 "$d/missing.txt" "no transcript"
' bash "$here/run.sh" "$tmp" 2>&1)" || true
printf '%s\n' "$out" | sed -e 's/^/    /'
if [[ "$out" == *"one IPv4 address, in no line: passes"* && "$out" == *"one IPv6 address, in no line: passes"* &&
	"$out" == *"the address in a line: fails"* && "$out" == *"an empty value: fails"* &&
	"$out" == *"two values: fails"* && "$out" == *"no transcript: fails"* ]]; then
	report ok "the address check: one address absent from the transcript passes; the address in a line, an empty value, two values or no transcript fail"
else
	report FAIL "the address check: one address absent from the transcript passes; the address in a line, an empty value, two values or no transcript fail"
fi
# The paths that warnings and log lines print (tilde): the demo agent's
# tar, the owner keys of --keep, gcloud's path in a delete command and the
# run directory, all under $HOME here, show ~ (a path that only starts
# with $HOME's name does not).
mkdir -p "$tmp/home19/run" "$tmp/home19/bin"
cp "$tmp/gcloud" "$tmp/home19/bin/gcloud"
out="$(HOME="$tmp/home19" VOS_GCLOUD="$tmp/home19/bin/gcloud" PATH="$tmp/bin:$PATH" timeout 60 bash -c '
	source "$1" && use_platform "$TL_PLATFORM"
	RUN="$HOME/run" KEYS="$HOME/run/keys" TAR="$HOME/demo-agent.tar"
	DEMO_REF=vopenshell/demo-agent:vos1 AGENT_ID=sha256:0123
	keep=1 max_minutes=60 variant=prod M=/dev/null MODE=setup
	CREATED=(vos-test-keep)
	CREATED_AT[vos-test-keep]=$(date +%s)
	DEADLINE=$(($(date +%s) + 3600))
	echo "beside: $(tilde "${HOME}2/x")"
	save_output
	install_traps
	demo_base_ensure
	exit 0
' bash "$here/run.sh" 2>&1)" || true
printf '%s\n' "$out" | sed -e 's/^/    /'
if [[ "$out" == *"could not load ~/demo-agent.tar into"* && "$out" == *"(owner keys in ~/run/keys)"* &&
	"$out" == *"delete them with: ~/bin/gcloud compute instances delete vos-test-keep "* &&
	"$out" == *"transcript: ~/run/transcript.txt"* && "$out" == *"beside: $tmp/home192/x"* ]] &&
	! grep -qF "$tmp/home19/" <<<"$out"; then
	report ok "the tar, the owner keys, gcloud's path and the run directory under \$HOME show ~ in warnings and log lines"
else
	report FAIL "the tar, the owner keys, gcloud's path and the run directory under \$HOME show ~ in warnings and log lines"
fi

echo "==> 21. a VM that gcloud does not find: deleted only if its create had ended (vm_absent)"
# notfound_case <CREATE_RC, or unset>: a run whose one check passed and
# whose VM's every deletion gets gcloud's "was not found".
notfound_case() {
	: >"$STUB_LOG"
	rm -rf "$tmp/run21"
	STUB_DELETE_NOTFOUND=1 VOS_GCP_PROJECT=vos-test-project VOS_ZONE=us-central1-a timeout 60 bash -c '
		source "$1" && use_platform "$TL_PLATFORM"
		RUN="$2/run21"
		mkdir -p "$RUN"
		keep=0 max_minutes=60 variant=prod M=/dev/null MODE=pv
		CREATED=(vos-test-limits)
		CREATED_AT[vos-test-limits]=$(($(date +%s) - 60))
		[[ "$3" == unset ]] || CREATE_RC[vos-test-limits]="$3"
		DEADLINE=$(($(date +%s) + 3600))
		save_output
		install_traps
		check "a check that passes" true
		exit 0
	' bash "$here/run.sh" "$tmp" "$1" 2>&1
	echo "exit=$?"
}
for rc in 0 1; do
	out="$(notfound_case "$rc")"
	printf '%s\n' "$out" | sed -e 's/^/    /'
	if [[ "$out" == *"exit=0"* && "$out" == *"vos-test-limits does not exist (deleted, or its create failed): nothing to delete"* ]] &&
		grep -qx 'result: 1 of 1 checks passed' <<<"$out" && [[ "$out" != *"FAIL  cleanup"* && "$out" != *"NOT DELETED"* ]] &&
		[[ "$(grep -c '^compute instances delete vos-test-limits ' "$STUB_LOG")" == 1 ]]; then
		report ok "its create had ended (exit ${rc}): not found counts as deleted, after one attempt, and the run passes"
	else
		report FAIL "its create had ended (exit ${rc}): not found counts as deleted, after one attempt, and the run passes"
	fi
done
for rc in unset 124 143; do
	out="$(notfound_case "$rc")"
	printf '%s\n' "$out" | sed -e 's/^/    /'
	if [[ "$out" == *"exit=1"* && "$out" != *"does not exist"* ]] &&
		grep -qx 'FAIL  cleanup: the run deletes the VM vos-test-limits it created (it may still run and cost money)' <<<"$out" &&
		[[ "$(grep -c '^compute instances delete vos-test-limits ' "$STUB_LOG")" == 2 ]]; then
		report ok "its create had not ended (CREATE_RC ${rc}): not found does not count, two attempts, a FAIL and exit 1"
	else
		report FAIL "its create had not ended (CREATE_RC ${rc}): not found does not count, two attempts, a FAIL and exit 1"
	fi
done

: >"$STUB_LOG"
rm -rf "$tmp/run21"
out="$(VOS_GCP_PROJECT=vos-test-project VOS_ZONE=us-central1-a timeout 60 bash -c '
	source "$1" && use_platform "$TL_PLATFORM"
	RUN="$2/run21"
	mkdir -p "$RUN"
	keep=0 max_minutes=60 variant=prod M=/dev/null MODE=setup
	CREATED=(vos-test-ours vos-test-theirs)
	CREATED_AT[vos-test-ours]=$(($(date +%s) - 60)) CREATED_AT[vos-test-theirs]=$(($(date +%s) - 60))
	CREATE_RC[vos-test-ours]=0 CREATE_RC[vos-test-theirs]=1
	vm_not_ours vos-test-theirs
	DEADLINE=$(($(date +%s) + 3600))
	save_output
	install_traps
	check "a check that passes" true
	exit 0
' bash "$here/run.sh" "$tmp" 2>&1; echo "exit=$?")"
printf '%s\n' "$out" | sed -e 's/^/    /'
if [[ "$out" == *"exit=0"* && "$out" == *"warning: vos-test-theirs exists already and is not this run's: the run neither uses nor deletes it"* &&
	"$out" == *"VM time: 1 VM(s), "* ]] && grep -q '^compute instances delete vos-test-ours ' "$STUB_LOG" &&
	! grep -q 'vos-test-theirs' "$STUB_LOG"; then
	report ok "a VM whose create found the name taken (vm_not_ours): not deleted and not costed; the run's own VM is"
else
	report FAIL "a VM whose create found the name taken (vm_not_ours): not deleted and not costed; the run's own VM is"
fi

echo "==> 22. the recording of golden PCRs gives the CLI the run's own state directory (record_golden)"
# record-golden.sh as run.sh calls it, with --endpoint and an empty
# --instance (nothing asks gcloud) and a CLI stub that logs its arguments.
# The stub fails with exit 3 (an I/O error) unless its first arguments are
# --state-dir and the run's state-golden, and otherwise saves no evidence:
# either way record-golden.sh stops after its first CLI call, without
# recording anything.
mkdir -p "$tmp/rg/out/$TL_PLATFORM/prod" "$tmp/rg/home" "$tmp/rg/run"
cat >"$tmp/rg/vopenshell" <<'STUB'
#!/bin/bash
printf 'cli %s\n' "$*" >>"$STUB_LOG"
if [[ "${1:-}" != --state-dir || "${2:-}" != "$TL_WANT_STATE" ]]; then
	echo "stub CLI: called without --state-dir $TL_WANT_STATE" >&2
	exit 3
fi
exit 1
STUB
chmod 0755 "$tmp/rg/vopenshell"
printf '{"platform": "%s", "golden_pcrs": {}}\n' "$TL_PLATFORM" >"$tmp/rg/out/$TL_PLATFORM/prod/release.json"
echo "cmVjb3JkLWdvbGRlbiB0ZXN0IGtleSwgbm90IHVzZWQ=" >"$tmp/rg/owner.key.pub"
# golden_case CODE: CODE in a shell that sourced run.sh, as a user whose
# HOME is $tmp/rg/home and who has no VOPENSHELL_HOME.
golden_case() {
	: >"$STUB_LOG"
	env -u VOPENSHELL_HOME HOME="$tmp/rg/home" VOS_OUT_DIR="$tmp/rg/out" VOS_BUILD_DIR="$tmp/rg/build" \
		TL_WANT_STATE="$tmp/rg/run/state-golden" timeout 60 bash -c '
		source "$1" && use_platform "$TL_PLATFORM"
		RUN="$2/rg/run" M="$VOS_OUT_DIR/$TL_PLATFORM/prod/release.json" CLI_BIN="$2/rg/vopenshell" variant=prod
		eval "$3"
	' bash "$here/run.sh" "$tmp" "$1" 2>&1 || true
}
out="$(golden_case 'run record_golden "$2/rg/owner.key.pub" private 127.0.0.1:9 ""; echo "record_golden exit=$RC"')"
printf '%s\n' "$out" | sed -e 's/^/    /'
sed -e 's/^/    stub log: /' "$STUB_LOG"
if [[ "$(grep -c '^cli ' "$STUB_LOG")" == 1 ]] &&
	[[ "$(head -n1 "$STUB_LOG")" == "cli --state-dir $tmp/rg/run/state-golden --json verify --endpoint 127.0.0.1:9 "* ]] &&
	[[ "$out" == *"error: no evidence saved"* && "$out" == *"record_golden exit=1"* && "$out" != *"stub CLI: called without"* ]]; then
	report ok "record_golden: record-golden.sh runs the CLI with --state-dir <run>/state-golden, not the user's ~/.vopenshell"
else
	report FAIL "record_golden: record-golden.sh runs the CLI with --state-dir <run>/state-golden, not the user's ~/.vopenshell"
fi
out="$(golden_case '"$VOS_DEPLOY_DIR/record-golden.sh" --platform "$TL_PLATFORM" --owner-pub "$2/rg/owner.key.pub" --access restricted --endpoint 127.0.0.1:9 --cli "$CLI_BIN"; echo "record-golden.sh exit=$?"')"
printf '%s\n' "$out" | sed -e 's/^/    /'
if [[ "$(grep -c '^cli ' "$STUB_LOG")" == 1 && "$(head -n1 "$STUB_LOG")" == "cli --json verify --endpoint 127.0.0.1:9 "* ]] &&
	[[ "$out" == *"stub CLI: called without"* && "$out" == *"error: vopenshell verify failed with exit code 3"* ]]; then
	report ok "record-golden.sh without --state-dir gives the CLI none (the stub notices, so it would notice run.sh leaving it out)"
else
	report FAIL "record-golden.sh without --state-dir gives the CLI none (the stub notices, so it would notice run.sh leaving it out)"
fi

echo "==> 23. the end of the run checks the whole transcript for this machine's address (addrs_check_transcript)"
# xff_end_case <clean|leak|none>: a run with a transcript and one passing
# check, whose body exits 0. With clean and leak an answer shows the
# address 198.51.100.23 (run masks and learns it); with leak a later line
# prints it directly, as a line that bypasses mask_out would; with none no
# answer shows it. Prints the run's exit status, then its transcript.
xff_end_case() {
	local rc=0 i
	rm -rf "$tmp/run23"
	timeout 60 bash -c '
		source "$1" && use_platform "$TL_PLATFORM"
		RUN="$2/run23"
		mkdir -p "$RUN"
		keep=0 max_minutes=60 variant=prod M=/dev/null MODE=ss
		start_transcript "$RUN/transcript.txt"
		install_traps
		echo_headers() { printf "{\"headers\": [[\"X-Forwarded-For\", \"198.51.100.23\"]]}\n"; }
		[[ "$3" == none ]] || run echo_headers
		check "a check that passes" true
		[[ "$3" != leak ]] || echo "    a line printed past mask_out: 198.51.100.23"
		exit 0
	' bash "$here/run.sh" "$tmp" "$1" >/dev/null 2>&1 || rc=$?
	echo "exit=$rc"
	# tee may still be writing the cleanup's last line.
	for ((i = 0; i < 50; i++)); do
		! grep -q '^==> transcript: ' "$tmp/run23/transcript.txt" 2>/dev/null || break
		sleep 0.1
	done
	cat "$tmp/run23/transcript.txt" 2>/dev/null || true
}
out="$(xff_end_case clean)"
printf '%s\n' "$out" | sed -e 's/^/    /'
if [[ "$(head -n1 <<<"$out")" == exit=0 && "$out" == *'["X-Forwarded-For", "<operator address>"]'* ]] &&
	grep -q "^PASS  transcript: this machine's address as the VMs' endpoints saw it (1 learned) is in no line of the whole transcript" <<<"$out" &&
	grep -qx 'result: 2 of 2 checks passed' <<<"$out" && ! grep -q '198\.51\.100\.23' <<<"$out"; then
	report ok "an address that an answer showed and no later line prints: the whole-transcript check passes, exit 0"
else
	report FAIL "an address that an answer showed and no later line prints: the whole-transcript check passes, exit 0"
fi
out="$(xff_end_case leak)"
printf '%s\n' "$out" | sed -e 's/^/    /'
if [[ "$(head -n1 <<<"$out")" == exit=1 ]] &&
	grep -q "^FAIL  transcript: this machine's address as the VMs' endpoints saw it (1 learned) is in no line of the whole transcript" <<<"$out" &&
	grep -qx 'result: 1 of 2 checks passed' <<<"$out"; then
	report ok "the address in a later line past mask_out: the whole-transcript check fails, and the run exits 1 although its body exits 0"
else
	report FAIL "the address in a later line past mask_out: the whole-transcript check fails, and the run exits 1 although its body exits 0"
fi
out="$(xff_end_case none)"
printf '%s\n' "$out" | sed -e 's/^/    /'
if [[ "$(head -n1 <<<"$out")" == exit=0 && "$out" != *"transcript: this machine's address as"* ]] &&
	grep -qF "  NOTE: no answer in this run showed this machine's address (the X-Forwarded-For that the sessions mode's /headers prints back), so the transcript was not checked for it" <<<"$out" &&
	grep -qx 'result: 1 of 1 checks passed' <<<"$out"; then
	report ok "no address learned: no check, a NOTE that the transcript was not checked for it, exit 0"
else
	report FAIL "no address learned: no check, a NOTE that the transcript was not checked for it, exit 0"
fi

# secrets_end_case <clean|token|key>: a run with a transcript and one
# passing check that has an OpenRouter key file, whose body exits 0. With
# key a line of the transcript holds the key. Prints the run's
# exit status, then its transcript.
printf 'tl-openrouter-%s\n' "$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')" >"$tmp/openrouter.key"
secrets_end_case() {
	local rc=0 i
	rm -rf "$tmp/run23"
	TL_KEY_FILE="$tmp/openrouter.key" timeout 60 bash -c '
		source "$1" && use_platform "$TL_PLATFORM"
		RUN="$2/run23"
		mkdir -p "$RUN"
		keep=0 max_minutes=60 variant=prod M=/dev/null MODE=pl OPENROUTER_KEY_FILE="$TL_KEY_FILE"
		start_transcript "$RUN/transcript.txt"
		install_traps
		check "a check that passes" true
		[[ "$3" != key ]] || echo "    an error that printed the key: $(<"$OPENROUTER_KEY_FILE")"
		exit 0
	' bash "$here/run.sh" "$tmp" "$1" >/dev/null 2>&1 || rc=$?
	echo "exit=$rc"
	for ((i = 0; i < 50; i++)); do
		! grep -q '^==> transcript: ' "$tmp/run23/transcript.txt" 2>/dev/null || break
		sleep 0.1
	done
	cat "$tmp/run23/transcript.txt" 2>/dev/null || true
}
out="$(secrets_end_case clean)"
if [[ "$(head -n1 <<<"$out")" == exit=0 ]] &&
	grep -q '^PASS  secrets: no file of the run directory, the whole transcript included, holds the OpenRouter key' <<<"$out" &&
	grep -qx 'result: 2 of 2 checks passed' <<<"$out"; then
	report ok "the end of the run looks for the OpenRouter key in every file of the run: none, the check passes, exit 0"
else
	printf '%s\n' "$out" | sed -e 's/^/    /'
	report FAIL "the end of the run looks for the OpenRouter key in every file of the run: none, the check passes, exit 0"
fi
out="$(secrets_end_case key)"
if [[ "$(head -n1 <<<"$out")" == exit=1 ]] && grep -q '^FAIL  secrets: no file of the run directory, the whole transcript included, holds the OpenRouter key' <<<"$out" &&
	grep -q 'files of the run directory that hold the OpenRouter key: transcript.txt$' <<<"$out"; then
	report ok "  ... the OpenRouter key in a line of the transcript: FAIL, exit 1"
else
	printf '%s\n' "$out" | sed -e 's/^/    /'
	report FAIL "  ... the OpenRouter key in a line of the transcript: FAIL, exit 1"
fi

echo "==> 24. gcp-tdx RTMR references: the runner's helpers and main"
# Made-up builds and bundles (tests/gcp/tdx_fake.py): their TD quotes are
# not signed, which the helpers do not check (the verifier does).
for s in ok acpi-b attrs no-ccel rtmr3 mrtd legacy partial mrowner; do
	python3 "$here/tdx_fake.py" "$tmp/f-$s" "$s"
done
# rtmr_case CODE: CODE in a shell that sourced run.sh, gcp-tdx applied,
# M the ok build's release.json, and errexit off (CODE prints exit
# statuses); prints CODE's output.
rtmr_case() {
	TL_F="$tmp" timeout 60 bash -c '
		source "$1" && use_platform gcp-tdx
		set +e
		M="$TL_F/f-ok/out/gcp-tdx/prod/release.json" RUN="$TL_F"
		eval "$2"
	' bash "$here/run.sh" "$1" 2>&1 || true
}
out="$(rtmr_case 'for s in ok legacy partial; do echo "$s: $(tdx_rtmr_refs "$TL_F/f-$s/out/gcp-tdx/prod/release.json")"; done')"
printf '%s\n' "$out" | sed -e 's/^/    /'
if [[ "$out" == $'ok: all\nlegacy: none\npartial: some' ]]; then
	report ok "tdx_rtmr_refs: all four RTMR references, none, or some (a broken build)"
else
	report FAIL "tdx_rtmr_refs: all four RTMR references, none, or some (a broken build)"
fi
out="$(rtmr_case 'for s in ok acpi-b attrs no-ccel rtmr3; do td_rtmr_report "$TL_F/f-$s/evidence.json"; echo "$s: exit $?"; done')"
printf '%s\n' "$out" | sed -e 's/^/    /'
# 7 facts hold for ok, 6 for acpi-b and attrs (RTMR0 with its host's TD
# attributes) and rtmr3, 5 for no-ccel (no log to replay).
if grep -qx 'ok: exit 0' <<<"$out" && grep -qx 'RTMR0: host c3-standard-4, ACPI triple 0; TD attributes 0000000010000000, XFAM 00000000000602e7' <<<"$out" &&
	[[ "$(grep -c '^yes ' <<<"$out")" == 30 ]] && grep -qx 'acpi-b: exit 1' <<<"$out" && grep -qx 'attrs: exit 1' <<<"$out" &&
	grep -qx 'rtmr3: exit 1' <<<"$out" && grep -qx 'NO   RTMR3 is zero' <<<"$out" &&
	[[ "$(grep -cx "NO   RTMR0 is the template's for a host of the manifest, with its TD attributes and XFAM" <<<"$out")" == 2 ]] &&
	grep -qx 'no-ccel: exit 1' <<<"$out" && grep -qx 'NO   the bundle carries a CC event log' <<<"$out"; then
	report ok "td_rtmr_report: a bundle that matches its release passes every fact and names the host; another ACPI triple, other TD attributes, an RTMR3 event or no CC event log fails"
else
	report FAIL "td_rtmr_report: a bundle that matches its release passes every fact and names the host; another ACPI triple, other TD attributes, an RTMR3 event or no CC event log fails"
fi
# The quote's MRTD another firmware's; manifest copies with another RTMR1
# or RTMR2: each fails that fact alone.
code="$(
	cat <<'EOF'
td_rtmr_report "$TL_F/f-mrtd/evidence.json"; echo "mrtd: exit $?"
for k in rtmr1 rtmr2; do
	jq --arg k "$k" '.tdx[$k] |= ((if .[0:1] == "0" then "1" else "0" end) + .[1:])' "$M" >"$TL_F/m24-$k.json"
	td_rtmr_report "$TL_F/f-ok/evidence.json" "$TL_F/m24-$k.json"; echo "$k: exit $?"
done
EOF
)"
out="$(rtmr_case "$code")"
printf '%s\n' "$out" | sed -e 's/^/    /'
if grep -qx 'mrtd: exit 1' <<<"$out" && grep -qx "NO   MRTD is the manifest's" <<<"$out" &&
	grep -qx 'rtmr1: exit 1' <<<"$out" && grep -qx "NO   RTMR1 is the manifest's" <<<"$out" &&
	grep -qx 'rtmr2: exit 1' <<<"$out" && grep -qx "NO   RTMR2 is the manifest's" <<<"$out" &&
	[[ "$(grep -c '^NO ' <<<"$out")" == 3 && "$(grep -c '^yes ' <<<"$out")" == 18 ]]; then
	report ok "td_rtmr_report: another MRTD in the quote, or another RTMR1 or RTMR2 in the manifest, fails that fact alone"
else
	report FAIL "td_rtmr_report: another MRTD in the quote, or another RTMR1 or RTMR2 in the manifest, fails that fact alone"
fi
out="$(rtmr_case 'ccel_flip "$TL_F/f-ok/evidence.json" "$TL_F/flipped.json"; echo "flip: exit $?"
	td_rtmr_report "$TL_F/flipped.json"; echo "report: exit $?"
	"${SECUREBOOT[@]}" ccel "$TL_F/flipped.json" | grep -c DIFFERENT')"
printf '%s\n' "$out" | sed -e 's/^/    /'
if grep -qx 'flip: exit 0' <<<"$out" && grep -qx 'report: exit 1' <<<"$out" &&
	grep -qx 'NO   the CC event log replays to RTMR0 to RTMR3' <<<"$out" && grep -qx 'yes  the bundle carries a CC event log' <<<"$out" &&
	[[ "$(tail -n1 <<<"$out")" == 1 ]]; then
	report ok "ccel_flip: one bit of a digest changed; the log still parses and no longer replays (one register differs)"
else
	report FAIL "ccel_flip: one bit of a digest changed; the log still parses and no longer replays (one register differs)"
fi
out="$(rtmr_case 'i=472298266701/us-central1-a/5112158352635638038
	mrowner_json "$i"; echo
	mrowner_of "$i"
	other_instance "$i"
	quote_hex "$TL_F/f-ok/evidence.json" 280 48
	GCE_PROJECT_NUMBER=472298266701
	gcloud_ro() { echo "$*" >>"$TL_F/gcloud24.log"; echo 5112158352635638038; }
	instance_expect vos-a && instance_expect vos-a &&
		echo "expect: ${EXPECT_GCE[*]} (gcloud $(wc -l <"$TL_F/gcloud24.log") time(s))"
	gcloud_ro() { return 1; }
	instance_expect vos-b || echo "unread: [${EXPECT_INSTANCE}] [${EXPECT_GCE[*]}]"')"
printf '%s\n' "$out" | sed -e 's/^/    /'
want_owner=0d2acd33f6acb437d5622d4fc75471427fe8cb6cd1e4dae9b96f0fc9c1d886a198e96b5d4f9f7ad274ec9b2cf5938aa7
if [[ "$out" == '{"instanceId":5112158352635638038,"numericalProjectId":472298266701,"zone":"us-central1-a"}'$'\n'"${want_owner}"$'\n'"472298266701/us-central1-a/5112158352635638039"$'\n'"${want_owner}"$'\n'"expect: --expect-gce-instance 472298266701/us-central1-a/5112158352635638038 (gcloud 1 time(s))"$'\n'"unread: [] []" ]]; then
	report ok "MROWNER: the identity JSON and its SHA-384 (the protocol's vector), another instance, the quote's bytes 280 to 328; instance_expect reads an instance once, and gives nothing it cannot read"
else
	report FAIL "MROWNER: the identity JSON and its SHA-384 (the protocol's vector), another instance, the quote's bytes 280 to 328; instance_expect reads an instance once, and gives nothing it cannot read"
fi
out="$(rtmr_case 'OUT='"'"'{"appraisal": {"tree": {"claims": [{"id": "S1", "status": "fail", "children": [{"id": "boot.tdx_rtmr1", "status": "fail"}, {"id": "boot.golden_pcrs", "status": "pass"}]}, {"id": "P4", "status": "fail", "children": [{"id": "boot.tdx_rtmr0", "status": "fail", "children": []}]}, {"id": "platform.tdx", "status": "pass"}]}}}'"'"'
	echo "leaves: $(fail_leaves)"')"
printf '%s\n' "$out" | sed -e 's/^/    /'
if [[ "$out" == 'leaves: boot.tdx_rtmr0,boot.tdx_rtmr1' ]]; then
	report ok "fail_leaves reads the CLI's JSON: failing claims without children"
else
	report FAIL "fail_leaves reads the CLI's JSON: failing claims without children"
fi
# run_json keeps a line on stderr out of $OUT, which run merges.
printf '%s\n' '{"appraisal": {"tree": {"claims": [{"id": "boot.tdx_rtmr1", "status": "fail"}]}}}' >"$tmp/j24.json"
code="$(
	cat <<'EOF'
json() { echo "warning: a line on stderr" >&2; cat "$TL_F/j24.json"; }
run_json json
echo "run_json: exit $RC, leaves [$(fail_leaves)]"
run json
echo "run: leaves [$(fail_leaves)]"
EOF
)"
out="$(rtmr_case "$code")"
printf '%s\n' "$out" | sed -e 's/^/    /'
if grep -qx 'run_json: exit 0, leaves \[boot.tdx_rtmr1\]' <<<"$out" && grep -qx 'run: leaves \[\]' <<<"$out" &&
	grep -qx '    stderr: warning: a line on stderr' <<<"$out"; then
	report ok "run_json: \$OUT is the command's stdout alone (fail_leaves reads it), its stderr printed after it; run merges them"
else
	report FAIL "run_json: \$OUT is the command's stdout alone (fail_leaves reads it), its stderr printed after it; run merges them"
fi
# main with the placeholder build outputs of case 14, gcp-tdx release.json
# files from tdx_fake.py, and a gcloud stub that refuses every call.
cp -r "$tmp/out" "$tmp/out24"
mkdir -p "$tmp/out24/gcp-tdx/debug"
# tdx_release SCENARIO DEST [JQ]: tdx_fake.py's release.json of SCENARIO
# with what main reads, changed by JQ.
tdx_release() {
	jq '.image_name = "vos-test-image" | .artifacts["openshell-supervisor-image"] = "00" | '"${3:-.}" \
		"$tmp/f-$1/out/gcp-tdx/prod/release.json" >"$2"
}
main24() {
	local rc=0
	: >"$STUB_LOG"
	PATH="$tmp/userns-allowed:$PATH:$tmp/req" VOS_GCP_REQUIRE_OFFLINE_CHECKS=0 TL_DEPLOY="$tmp/deploy" \
		VOS_OUT_DIR="$tmp/out24" VOS_GCLOUD="$tmp/gcloud-refuse" VOS_GCP_PROJECT=vos-test-project timeout 60 bash -c '
		source "$1"
		shift
		VOS_DEPLOY_DIR="$TL_DEPLOY"
		python3() { return 0; }
		main --platform gcp-tdx "$@"
	' bash "$here/run.sh" "$@" 2>&1 || rc=$?
	echo "main exit=$rc"
}
# main_refuses <description> <message> ARGS...: main exits 1 with the
# message, before the plan and any gcloud call.
main_refuses() {
	local what="$1" msg="$2"
	shift 2
	out="$(main24 "$@")"
	if [[ "$out" == *"error: "*"${msg}"* && "$out" == *"main exit=1"* && "$out" != *"==> plan: "* ]] && [[ ! -s "$STUB_LOG" ]]; then
		report ok "$what"
	else
		printf '%s\n' "$out" | sed -e 's/^/    /'
		report FAIL "$what"
	fi
}
tdx_release partial "$tmp/out24/gcp-tdx/prod/release.json"
main_refuses "a release.json with some of the RTMR references: main stops before the plan" \
	"$tmp/out24/gcp-tdx/prod/release.json has some of the tdx RTMR references" --modes private
tdx_release ok "$tmp/out24/gcp-tdx/prod/release.json"
out="$(main24 --modes private)"
printf '%s\n' "$out" | sed -e 's/^/    /'
if [[ "$out" == *"main exit=0"* && "$out" == *"carries gcp-tdx RTMR references: the run also verifies in td mode"* ]] &&
	[[ "$out" != *"--cross-variant"* ]] && ! grep -q '^gcloud ' "$STUB_LOG"; then
	report ok "a release.json with RTMR references: the dry run says what the run adds, without gcloud"
else
	report FAIL "a release.json with RTMR references: the dry run says what the run adds, without gcloud"
fi
main_refuses "--cross-variant without the private mode: refused" \
	"--cross-variant uses the private mode's evidence; --modes leaves it out" --modes allowlist --cross-variant
main_refuses "--cross-variant without the other variant's release.json: refused" \
	"--cross-variant: missing $tmp/out24/gcp-tdx/debug/release.json" --modes private --cross-variant
tdx_release ok "$tmp/out24/gcp-tdx/debug/release.json" '.release_id = ("cd" * 32)'
main_refuses "--cross-variant with an other release.json without golden PCRs: refused" \
	"--cross-variant: $tmp/out24/gcp-tdx/debug/release.json has no golden PCRs" --modes private --cross-variant
tdx_release legacy "$tmp/out24/gcp-tdx/debug/release.json" '.release_id = ("cd" * 32) | .golden_pcrs = {"0": ("00" * 32)}'
main_refuses "--cross-variant with an other release.json without RTMR references: refused" \
	"differ in whether they carry tdx RTMR references" --modes private --cross-variant
tdx_release ok "$tmp/out24/gcp-tdx/debug/release.json" '.golden_pcrs = {"0": ("00" * 32)}'
main_refuses "--cross-variant with the same release ID: refused" "has the release ID of" --modes private --cross-variant
tdx_release ok "$tmp/out24/gcp-tdx/debug/release.json" '.release_id = ("cd" * 32) | .golden_pcrs = {"0": ("00" * 32)}'
out="$(main24 --modes private --cross-variant)"
if [[ "$out" == *"main exit=0"* && "$out" == *"--cross-variant: the private VM's evidence is also appraised against "*"/gcp-tdx/debug/release.json, which must FAIL"* ]] &&
	! grep -q '^gcloud ' "$STUB_LOG"; then
	report ok "--cross-variant with the debug release.json: the dry run names it"
else
	printf '%s\n' "$out" | sed -e 's/^/    /'
	report FAIL "--cross-variant with the debug release.json: the dry run names it"
fi

echo "==> 25. cross-vm.sh's td variant, with a CLI stub"
# Two bundles of tdx_fake.py marked as two VMs (their ledgers), and a CLI
# stub that appraises a spliced bundle as the bindings would: the TD quote
# and the vTPM half of another VM than the ledger's fail the report data
# (and the quote binding), another TLS key the channel, another nonce the
# freshness, and a CC event log that does not replay to the quote's RTMRs
# boot.tdx_ccel (the real secureboot.py replay). VM 2 is the hob scenario
# (another RTMR0) or the mrowner one (the same RTMRs).
mkdir -p "$tmp/x25"
{
	printf '#!%s\n' "$(command -v python3)"
	cat <<'EOF'
import base64, json, os, sys
sys.dont_write_bytecode = True
sys.path.insert(0, os.environ["TL_LIB"])
import secureboot as sb

a = sys.argv[1:]
if a[:2] == ["--state-dir", a[1]]:
    a = a[2:]
assert a[0] == "inspect-evidence", a
o = dict(zip(a[2::2], a[3::2]))
b = json.load(open(a[1]))
vms = [json.load(open(os.environ["TL_E%d" % i])) for i in (1, 2)]
origin = lambda part: next((i + 1 for i, v in enumerate(vms) if part(v) == part(b)), 0)
own = origin(lambda v: v["ledger"])
hw, tpm = origin(lambda v: v["tdx"]["quote_b64"]), origin(lambda v: v["tpm"])
nonce, spki = os.environ["TL_N%d" % own].split()
c = {"platform.tdx.report_data": hw == own and tpm == own, "platform.tpm.quote": hw == tpm == own,
     "channel.endpoint_key": o["--peer-spki"] == spki, "freshness.nonce": o["--nonce"] == nonce}
q = sb.tdx_quote_fields(base64.b64decode(b["tdx"]["quote_b64"]))
c["boot.tdx_ccel"] = sb.replay_ccel(sb.parse_ccel(base64.b64decode(b["tdx"]["ccel_b64"]))[0]) == q["rtmrs"]
with open(os.environ["STUB_LOG"], "a") as f:
    f.write("cli %s\n" % " ".join(sys.argv[1:]))
for k, ok in c.items():
    print("  %s %s  [%s]" % ("PASS" if ok else "FAIL", k, k))
sys.exit(0 if all(c.values()) else 1)
EOF
} >"$tmp/x25/cli"
chmod 0755 "$tmp/x25/cli"
# cross_case VM2 MANIFEST: cross-vm.sh on VM 1 (ok) and VM 2; prints its
# output and exit status.
cross_case() {
	local d="$tmp/x25/run" i rc=0
	rm -rf "$d"
	mkdir -p "$d"
	for i in 1 2; do
		jq --argjson i "$i" '.ledger = [{"vm": $i}] | .tpm.vm = $i' "$tmp/f-$([[ $i == 1 ]] && echo ok || echo "$1")/evidence.json" \
			>"$d/v$i-deployed.json"
		printf 'nonce%s spki%s\n' "$i" "$i" >"$d/v$i-binding"
		printf 'owner%s\n' "$i" >"$d/v$i.pub"
	done
	: >"$STUB_LOG"
	VOS_CLI="$tmp/x25/cli" TL_LIB="${here}/../../scripts/lib" TL_E1="$d/v1-deployed.json" TL_E2="$d/v2-deployed.json" \
		TL_N1="nonce1 spki1" TL_N2="nonce2 spki2" timeout 120 "$here/cross-vm.sh" "$d" "$2" v1:private v2:public 2>&1 || rc=$?
	echo "cross-vm exit=$rc"
}
python3 "$here/tdx_fake.py" "$tmp/f-hob" hob
out="$(cross_case hob "$tmp/f-ok/out/gcp-tdx/prod/release.json")"
printf '%s\n' "$out" | sed -e 's/^/    /'
if [[ "$out" == *"cross-vm exit=0"* && "$(grep -c '^PASS  cross-vm: ' <<<"$out")" == 15 && "$(grep -c '^PASS  cross-vm: td mode: ' <<<"$out")" == 8 ]] &&
	grep -q "^PASS  cross-vm: td mode: VM 1's CC event log in VM 2's bundle, whose RTMRs differ from VM 1's: FAIL on boot.tdx_ccel" <<<"$out" &&
	[[ "$(grep -c -- '--tdx-anchor td$' "$STUB_LOG")" == 8 && "$(grep -c '^cli ' "$STUB_LOG")" == 15 ]]; then
	report ok "with RTMR references: the 7 checks, the 7 again with --tdx-anchor td, and VM 1's CC event log in VM 2's bundle FAILs when their RTMRs differ"
else
	report FAIL "with RTMR references: the 7 checks, the 7 again with --tdx-anchor td, and VM 1's CC event log in VM 2's bundle FAILs when their RTMRs differ"
fi
out="$(cross_case mrowner "$tmp/f-ok/out/gcp-tdx/prod/release.json")"
if [[ "$out" == *"cross-vm exit=0"* && "$(grep -c '^PASS  cross-vm: ' <<<"$out")" == 15 ]] &&
	grep -q "^PASS  cross-vm: td mode: VM 1's CC event log in VM 2's bundle, whose RTMRs are VM 1's: PASS" <<<"$out"; then
	report ok "  ... and PASSes when they are equal (the log is bound to the registers, not to a VM)"
else
	printf '%s\n' "$out" | sed -e 's/^/    /'
	report FAIL "  ... and PASSes when they are equal (the log is bound to the registers, not to a VM)"
fi
out="$(cross_case hob "$tmp/f-legacy/out/gcp-tdx/prod/release.json")"
if [[ "$out" == *"cross-vm exit=0"* && "$(grep -c '^PASS  cross-vm: ' <<<"$out")" == 7 && "$out" != *"td mode"* ]] &&
	! grep -q -- '--tdx-anchor' "$STUB_LOG"; then
	report ok "without RTMR references: the 7 checks only, without --tdx-anchor"
else
	printf '%s\n' "$out" | sed -e 's/^/    /'
	report FAIL "without RTMR references: the 7 checks only, without --tdx-anchor"
fi
out="$(cross_case hob "$tmp/f-partial/out/gcp-tdx/prod/release.json")"
if [[ "$out" == *"cross-vm exit=3"* && "$out" == *"has some of the tdx RTMR references but not all"* ]] && [[ ! -s "$STUB_LOG" ]]; then
	report ok "some of the RTMR references only: exit 3 before any appraisal"
else
	printf '%s\n' "$out" | sed -e 's/^/    /'
	report FAIL "some of the RTMR references only: exit 3 before any appraisal"
fi

echo "==> 26. a run whose directory another run made leaves that run's files alone (make_run_dir)"
other="$tmp/gcp-test26/tdx-20261015-062019"
rm -rf "$tmp/gcp-test26"
mkdir -p "$other/keys"
touch "$other/.run.AbCdEf" "$other/.capture.AbCdEf" "$other/keys/owner-pv.key" "$other/transcript.txt"
rc=0
out="$(timeout 60 bash -c '
	source "$1" && use_platform "$TL_PLATFORM"
	keep=0 max_minutes=60 variant=prod M=/dev/null MODE=setup
	install_traps
	make_run_dir "$2"
	echo "not reached"
' bash "$here/run.sh" "$other" 2>&1)" || rc=$?
printf '%s\n' "$out" | sed -e 's/^/    /'
if ((rc != 0)) && [[ "$out" == *"run directory $other exists: another run started in the same second; start again"* &&
	"$out" != *"not reached"* && "$out" != *"transcript: "* ]] &&
	[[ -e "$other/.run.AbCdEf" && -e "$other/.capture.AbCdEf" && -e "$other/keys/owner-pv.key" && -e "$other/transcript.txt" ]]; then
	report ok "an existing run directory: the run stops (exit $rc) and leaves the other run's output files, keys and transcript"
else
	report FAIL "an existing run directory: the run stops (exit $rc) and leaves the other run's output files, keys and transcript"
fi
out="$(timeout 60 bash -c '
	source "$1" && use_platform "$TL_PLATFORM"
	make_run_dir "$2" && echo "RUN=$RUN mode=$(stat -c %a "$RUN")"
' bash "$here/run.sh" "$tmp/gcp-test26/new" 2>&1)" || true
printf '%s\n' "$out" | sed -e 's/^/    /'
if [[ "$out" == *"RUN=$tmp/gcp-test26/new mode=700"* ]]; then
	report ok "  ... a new run directory is made with mode 0700 and becomes RUN"
else
	report FAIL "  ... a new run directory is made with mode 0700 and becomes RUN"
fi

if ((fails)); then
	echo "error: ${fails} check(s) failed" >&2
	exit 1
fi
echo "==> time limit, signal, plan, quota, cleanup and runner helper tests passed"
