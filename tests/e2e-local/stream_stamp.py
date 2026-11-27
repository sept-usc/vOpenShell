#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Runs a command and records when each line of its standard output
arrives, for the end-to-end tests of streamed answers (`vopenshell call`
of a text/event-stream route): a response the endpoint buffered arrives
all at once, a streamed one over time.

Each line goes to --out as `<seconds since the start, 3 decimals>\\t<line>`
at the moment it is read; the command's standard error passes through
unchanged. Exits with the command's status (128 + N after signal N).
Standard library only.

  --sse-check N:INTERVAL_MS
          afterwards, reads --out as a text/event-stream of the demo
          agent's /sse (`data:` lines of `tick` events with `seq` and the
          agent's `mono_ms`) and checks that the N ticks arrived in order
          and over time: every tick after the first came at least half an
          interval after the one before it, and the last at least
          (N - 1) * INTERVAL * 0.8 after the first; the arrival gaps also
          follow the agent's own clock within half an interval. It also
          checks how late each tick arrived: its arrival by this host's
          wall clock minus the `time_ms` the agent stamped it with (the
          agent's wall clock when it sent the tick). Every tick must
          arrive at most --max-late seconds (default 0.5) after it was
          sent, and the latest tick at most half an interval (or 0.5 s,
          whichever is less) later than the earliest one: a tick held back
          until the next one arrives (a flush timer that never fires)
          arrives a whole interval late, except the last, which comes with
          the end event, and fails both. The agent's clock must agree
          with this host's: the same host locally; on another machine
          give a --max-late that covers the two clocks' offset and the
          path's delay (the spread check does not depend on them). Prints
          the arrival table and `SSE-CHECK ok` or `SSE-CHECK fail: <why>`;
          a failed check makes the exit status 1 when the command itself
          succeeded.

Usage: stream_stamp.py --out FILE [--sse-check N:INTERVAL_MS [--max-late SECS]] -- COMMAND [ARG...]
"""
import json
import subprocess
import sys
import time


def sse_check(path, n, interval_ms, started_wall, max_late):
    ticks = []
    for line in open(path, encoding="utf-8", errors="replace"):
        at, _, text = line.rstrip("\n").partition("\t")
        if not text.startswith("data: "):
            continue
        try:
            data = json.loads(text[len("data: "):])
        except ValueError:
            continue
        if "seq" in data and "mono_ms" in data and "time_ms" in data:
            ticks.append((float(at), data["seq"], data["mono_ms"], data["time_ms"]))
    interval = interval_ms / 1000.0
    # How late each tick arrived: this host's wall clock at its arrival
    # minus the agent's wall clock when it sent it.
    late = [started_wall + at - t_ms / 1000.0 for at, _, _, t_ms in ticks]
    print("tick  arrived (s)  gap (s)  agent gap (s)  late (s)")
    for i, (at, seq, mono, _) in enumerate(ticks):
        gap = at - ticks[i - 1][0] if i else 0.0
        agap = (mono - ticks[i - 1][2]) / 1000.0 if i else 0.0
        print("%4d  %11.3f  %7.3f  %13.3f  %8.3f" % (seq, at, gap, agap, late[i]))
    if [t[1] for t in ticks] != list(range(1, n + 1)):
        return "expected ticks 1..%d in order, got %s" % (n, [t[1] for t in ticks])
    for i, x in enumerate(late):
        if x > max_late:
            return "tick %d arrived %.3f s after the agent sent it (more than %.3f s): held back" % (
                ticks[i][1], x, max_late)
    spread = max(late) - min(late)
    if spread > min(0.5, interval / 2):
        return "the ticks arrived between %.3f and %.3f s after the agent sent them (a spread of %.3f s, more than %.3f s): some were held back" % (
            min(late), max(late), spread, min(0.5, interval / 2))
    for i in range(1, n):
        gap = ticks[i][0] - ticks[i - 1][0]
        agap = (ticks[i][2] - ticks[i - 1][2]) / 1000.0
        if gap < interval / 2:
            return "tick %d arrived %.3f s after tick %d (less than half the %.3f s interval): buffered" % (
                ticks[i][1], gap, ticks[i - 1][1], interval)
        if abs(gap - agap) > interval / 2:
            return "tick %d: arrival gap %.3f s, but the agent sent it %.3f s after the one before" % (
                ticks[i][1], gap, agap)
    spread = ticks[-1][0] - ticks[0][0]
    if spread < (n - 1) * interval * 0.8:
        return "the ticks arrived within %.3f s, less than 80%% of the %.3f s the agent spread them over" % (
            spread, (n - 1) * interval)
    return None


def main():
    args = sys.argv[1:]
    if not args or args[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    out, check, max_late = None, None, 0.5
    while args and args[0] != "--":
        if args[0] == "--out":
            out = args[1]
        elif args[0] == "--sse-check":
            n, _, ms = args[1].partition(":")
            check = (int(n), int(ms))
        elif args[0] == "--max-late":
            max_late = float(args[1])
        else:
            sys.exit("unknown argument %r" % args[0])
        args = args[2:]
    if not out or len(args) < 2:
        sys.exit("usage: stream_stamp.py --out FILE [--sse-check N:INTERVAL_MS [--max-late SECS]] -- COMMAND [ARG...]")
    started_wall = time.time()
    started = time.monotonic()
    lines = 0
    with open(out, "w", encoding="utf-8") as f:
        proc = subprocess.Popen(args[1:], stdout=subprocess.PIPE)
        for raw in iter(proc.stdout.readline, b""):
            f.write("%.3f\t%s\n" % (time.monotonic() - started, raw.decode("utf-8", "replace").rstrip("\n")))
            f.flush()
            lines += 1
        rc = proc.wait()
    print("stream_stamp: %d lines in %.3f s, exit %d" % (lines, time.monotonic() - started, rc))
    if rc < 0:
        rc = 128 - rc
    if check:
        why = sse_check(out, *check, started_wall, max_late)
        print("SSE-CHECK ok" if why is None else "SSE-CHECK fail: %s" % why)
        if why is not None and rc == 0:
            rc = 1
    return rc


if __name__ == "__main__":
    sys.exit(main())
