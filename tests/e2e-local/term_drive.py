#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
r"""Runs a command on a new pseudo-terminal and drives it like a person at a
terminal would, for the end-to-end tests of `vopenshell term` (a remote
shell or Pi's terminal UI). Standard library only.

The command gets a pty of --cols x --rows as its controlling terminal and
stdin, stdout and stderr (so `vopenshell term` sees a terminal, puts it in
raw mode and sends its size). The steps run in the order given, each with
the --timeout limit where it waits:

  --wait REGEX     wait until the terminal's output since the last match
                   (or the start), with escape sequences and carriage
                   returns removed, matches REGEX (Python syntax); the
                   next --wait searches after this match's end
  --send TEXT      type TEXT; backslash escapes are decoded (\r, \n,
                   \x04, \x1b, \t, \\)
  --sleep SECS     wait SECS seconds (the output is still read)
  --resize COLSxROWS
                   set the terminal's size (the kernel sends SIGWINCH)
  --touch FILE     create FILE (tells a test that the steps so far are done)
  --until-gone FILE
                   wait while FILE exists (a test holds the session open
                   until it removes FILE)
  --signal NAME    send signal NAME (HUP, TERM, INT, ...) to the command,
                   as closing a terminal window or a kill would
  --expect-exit    wait until the command exits (a failed step if it does
                   not within the timeout)

Prints one line per step and then `exit <status>` (or `exit none` if the
command still ran, after which it gets SIGTERM, then SIGKILL) and
`RESULT ok` or `RESULT fail`; after a failed step it prints the last 1500
characters of the cleaned output so the transcript shows what the terminal
showed. --log FILE keeps everything the command wrote, unchanged. Exit
status 0 if every step succeeded, 1 otherwise.

Usage: term_drive.py [--cols 100] [--rows 30] [--timeout 60] [--log FILE]
                     STEP... -- COMMAND [ARG...]

For example, `vopenshell term` to a shell, which must answer a command:

  term_drive.py --wait '\$ $' --send 'echo "M-$((6*7))"\r' --wait 'M-42' \
      --send 'exit\r' --expect-exit -- vopenshell term ... /agent/demo--term/ws/term
"""
import codecs
import fcntl
import os
import pty
import re
import select
import signal
import struct
import sys
import termios
import time

# CSI and OSC sequences, two-byte escapes and character set selections.
ANSI = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
    r"|\x1b[PX^_][^\x1b]*\x1b\\"
    r"|\x1b[()*+][0-~]"
    r"|\x1b[@-Z\\-_=>78]"
)


def clean(text):
    return ANSI.sub("", text).replace("\r", "")


def set_size(fd, cols, rows):
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))


def parse(argv):
    opts = {"cols": 100, "rows": 30, "timeout": 60.0, "log": None}
    steps = []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--":
            return opts, steps, argv[i + 1:]
        if a in ("--cols", "--rows"):
            opts[a[2:]] = int(argv[i + 1])
        elif a == "--timeout":
            opts["timeout"] = float(argv[i + 1])
        elif a == "--log":
            opts["log"] = argv[i + 1]
        elif a in ("--wait", "--send", "--sleep", "--resize", "--touch", "--until-gone", "--signal"):
            steps.append((a[2:], argv[i + 1]))
        elif a == "--expect-exit":
            steps.append(("expect-exit", None))
            i += 1
            continue
        else:
            sys.exit("unknown argument %r (see --help)" % a)
        i += 2
    sys.exit("no command: give it after --")


class Term:
    def __init__(self, cmd, cols, rows, log):
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            try:
                os.execvp(cmd[0], cmd)
            finally:
                os._exit(127)
        set_size(self.fd, cols, rows)
        self.raw = b""
        self.text = ""
        self.decoder = codecs.getincrementaldecoder("utf-8")("replace")
        self.pos = 0
        self.status = None
        self.eof = False
        self.log = open(log, "wb") if log else None

    def pump(self, secs):
        """Reads what the command writes for up to `secs` seconds."""
        if self.eof:
            time.sleep(max(0.0, secs))
            self.reap()
            return
        r, _, _ = select.select([self.fd], [], [], max(0.0, secs))
        if not r:
            self.reap()
            return
        try:
            data = os.read(self.fd, 65536)
        except OSError:
            data = b""
        if not data:
            self.eof = True
            self.reap()
            return
        if self.log:
            self.log.write(data)
            self.log.flush()
        self.text += self.decoder.decode(data)

    def reap(self):
        if self.status is None:
            pid, status = os.waitpid(self.pid, os.WNOHANG)
            if pid:
                self.status = os.waitstatus_to_exitcode(status)

    def cleaned(self):
        return clean(self.text)

    def wait(self, pattern, timeout):
        rx = re.compile(pattern)
        deadline = time.monotonic() + timeout
        while True:
            m = rx.search(self.cleaned(), self.pos)
            if m:
                self.pos = m.end()
                return m.group(0)
            if time.monotonic() >= deadline or (self.eof and self.status is not None):
                return None
            self.pump(min(0.2, deadline - time.monotonic()))

    def send(self, data):
        os.write(self.fd, data)

    def run_for(self, secs):
        deadline = time.monotonic() + secs
        while time.monotonic() < deadline:
            self.pump(min(0.2, deadline - time.monotonic()))

    def wait_exit(self, timeout):
        deadline = time.monotonic() + timeout
        while self.status is None and time.monotonic() < deadline:
            self.pump(min(0.2, deadline - time.monotonic()))
        return self.status is not None

    def stop(self):
        for sig, wait in ((signal.SIGTERM, 5), (signal.SIGKILL, 5)):
            if self.status is not None:
                return
            try:
                os.kill(self.pid, sig)
            except ProcessLookupError:
                pass
            self.wait_exit(wait)


def main():
    if len(sys.argv) > 1 and sys.argv[1] in ("-h", "--help"):
        print(__doc__)
        return 0
    opts, steps, cmd = parse(sys.argv[1:])
    if not cmd:
        sys.exit("no command: give it after --")
    t = Term(cmd, opts["cols"], opts["rows"], opts["log"])
    started = time.monotonic()
    ok = True
    for n, (kind, arg) in enumerate(steps, 1):
        at = "%.1f s" % (time.monotonic() - started)
        if kind == "wait":
            got = t.wait(arg, opts["timeout"])
            print("step %d wait /%s/: %s (%s)" % (n, arg, "matched %r" % got if got is not None else "NOT SEEN", at),
                  flush=True)
            ok = got is not None
        elif kind == "send":
            data = codecs.decode(arg.encode("latin-1", "backslashreplace"), "unicode_escape").encode("utf-8")
            t.send(data)
            print("step %d send %r (%s)" % (n, arg, at), flush=True)
        elif kind == "sleep":
            t.run_for(float(arg))
            print("step %d sleep %s s (%s)" % (n, arg, at), flush=True)
        elif kind == "resize":
            cols, _, rows = arg.partition("x")
            set_size(t.fd, int(cols), int(rows))
            print("step %d resize %s (%s)" % (n, arg, at), flush=True)
        elif kind == "touch":
            open(arg, "w").close()
            print("step %d touch (%s)" % (n, at), flush=True)
        elif kind == "until-gone":
            deadline = time.monotonic() + max(opts["timeout"], 600)
            while os.path.exists(arg) and time.monotonic() < deadline:
                t.pump(0.2)
            ok = not os.path.exists(arg)
            print("step %d until-gone: %s (%s)" % (n, "released" if ok else "STILL THERE", at), flush=True)
        elif kind == "signal":
            sig = getattr(signal, "SIG" + arg.upper().removeprefix("SIG"))
            try:
                os.kill(t.pid, sig)
            except ProcessLookupError:
                pass
            print("step %d signal %s (%s)" % (n, sig.name, at), flush=True)
        elif kind == "expect-exit":
            ok = t.wait_exit(opts["timeout"])
            print("step %d expect-exit: %s (%s)" % (n, "exited" if ok else "STILL RUNNING", at), flush=True)
        if not ok:
            break
    if t.status is None:
        t.run_for(0.3)
    print("exit %s" % ("none" if t.status is None else t.status), flush=True)
    t.stop()
    if not ok:
        tail = t.cleaned()[-1500:]
        print("---- the terminal's last output (escape sequences removed)")
        for line in tail.splitlines():
            print("  | " + line)
    print("RESULT %s" % ("ok" if ok else "fail"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
