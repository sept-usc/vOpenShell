# SPDX-License-Identifier: Apache-2.0
#
# Child processes that a signal can interrupt, for tests/e2e-local/run.sh
# and tests/gcp/run.sh. Source it.
#
# Bash runs a trap only after the foreground command returns, and a $(...)
# counts as one. A TERM that arrives while a script waits in the
# foreground for a held upload or a hung gcloud call therefore runs the
# exit cleanup (which deletes the run's VMs or containers) only when that
# command ends, up to its whole time limit later, and whoever sent the TERM
# may kill the script first. The wait builtin is different: a trapped
# signal interrupts it at once. So:
#   - fg_run runs a command (a program or a shell function) as a background
#     job and waits for it;
#   - capture does the same and puts its output in a variable, through a
#     file instead of $(...);
#   - pause sleeps the same way;
#   - stop_descendants, which the signal and exit handlers call, sends a
#     signal to every process the script started, so that a foreground
#     job's helpers (a timeout's process group, a function's subshell) do
#     not outlive it.
# A $(...) that runs only local tools (jq, sed, a file read) returns at
# once and needs none of this.

# shellcheck shell=bash

# fg_run COMMAND...: runs COMMAND with the caller's standard input and
# output as a background job and waits for it; returns its exit status.
# A trapped signal interrupts the wait.
fg_run() {
	local rc=0
	"$@" <&0 &
	wait "$!" || rc=$?
	return "$rc"
}

# capture VAR COMMAND...: runs COMMAND like fg_run and sets VAR to its
# standard output without trailing newlines, as VAR="$(COMMAND)" would;
# returns COMMAND's exit status. The output goes through a temporary file
# in $RUN (or $TMPDIR), removed afterwards.
capture() {
	local _cap_var="$1" _cap_file _cap_rc=0
	shift
	_cap_file="$(mktemp "${RUN:-${TMPDIR:-/tmp}}/.capture.XXXXXX")"
	fg_run "$@" >"$_cap_file" || _cap_rc=$?
	printf -v "$_cap_var" '%s' "$(cat "$_cap_file")"
	rm -f "$_cap_file"
	return "$_cap_rc"
}

# pause SECONDS: sleep, interruptible by a trapped signal.
pause() { fg_run sleep "$1"; }

# descendants PID [EXCLUDE...]: prints the PIDs of PID's descendants,
# from one snapshot of the process table, leaving out each EXCLUDE PID and
# its own descendants.
descendants() {
	local root="$1"
	shift
	ps -e -o pid= -o ppid= 2>/dev/null | awk -v root="$root" -v skip="$*" '
		BEGIN { n = split(skip, s, " "); for (i = 1; i <= n; i++) out[s[i]] = 1 }
		{ parent[$1] = $2 }
		END {
			tree[root] = 1
			do {
				more = 0
				for (p in parent)
					if (!(p in tree) && !(p in out) && (parent[p] in tree)) {
						tree[p] = 1
						more = 1
					}
			} while (more)
			for (p in tree) if (p != root) print p
		}'
}

# stop_descendants SIGNAL [EXCLUDE...]: sends SIGNAL to every process this
# script started, directly or not (jobs, their children, a timeout and its
# process group), except each EXCLUDE PID and its descendants. The PIDs
# are read before any signal is sent, so a process whose parent dies first
# is not missed. Call it from the script's main shell.
stop_descendants() {
	local sig="$1" pids
	shift
	# $BASHPID inside $(...) is that subshell, which runs ps and awk.
	pids="$(descendants "$$" "$BASHPID" "$@")"
	[[ -z "$pids" ]] && return 0
	# shellcheck disable=SC2086
	kill -s "$sig" $pids 2>/dev/null || true
}
