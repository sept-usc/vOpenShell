# SPDX-License-Identifier: Apache-2.0
"""A tiny HTTP agent for the vopenshell examples.

It listens on 127.0.0.1 only (OpenShell's service route relays to the
sandbox loopback) and uses nothing outside the Python standard library.
The vopenshell endpoint forwards /agent/<sandbox>/<path> to this agent as
/<path>, so the routes below are what a caller writes after
/agent/<sandbox>.

Routes:

  GET  /          service description (`agent`, `version`), greeting from
                  DEMO_GREETING, and the caller key the endpoint verified
                  (header x-vos-caller, set in private and allowlist access;
                  null in public)
  GET  /healthz   "ok"
  GET  /headers   the request's header lines as the agent received them,
                  in order, as [name, value] pairs, with the identity
                  below: what the vopenshell endpoint and OpenShell's
                  gateway pass on to the agent (the end-to-end tests check
                  that the endpoint's header rules hold)
  GET  /zen       fetches https://api.github.com/zen (allowed by the
                  private-agent, public-service and allowlist-team
                  policies)
  GET  /blocked   tries DEMO_BLOCKED_URL (default https://example.com/,
                  which the example policies deny); like DEMO_RELAY_URL it
                  comes only from the environment
  POST /echo      echoes the request body length and SHA-256 (at most 1 MiB)
  POST /relay     POSTs the request body to DEMO_RELAY_URL and returns the
                  upstream's status and body. The URL comes only from the
                  environment (signed into the deployment), never from the
                  caller; without it the route answers 404. With an echo
                  upstream the answer shows the body as it left the sandbox
                  (the end-to-end tests use it as their egress control).

Streams, long calls and large bodies:

  GET  /sse?n=5&interval_ms=1000&id=X
                  a text/event-stream of n `tick` events (1 to 10000), one
                  every interval_ms milliseconds (0 to 60000), each sent as
                  soon as it is made. Each event's data is JSON: seq (1 to
                  n), n, id, mono_ms (the agent's monotonic clock) and
                  time_ms. An `end` event follows the last tick.
  GET  /slow?seconds=S&heartbeat=H&id=X
                  answers after S seconds (a decimal with up to 3 places,
                  at most DEMO_MAX_SLOW_SECS, default 3600) with JSON
                  {elapsed, seconds, heartbeat, heartbeats, id, caller, and
                  the identity below}. With H > 0 (0.05 to 600) the answer
                  starts at once and a newline, which JSON parsers skip, is
                  sent every H seconds before the JSON.
  POST /upload?id=X&pause_after=B&pause_secs=S
                  reads the body (Content-Length or chunked, at most
                  DEMO_MAX_UPLOAD_BYTES, default 1 GiB) in pieces of 64 KiB
                  and hashes it, without storing it. With pause_secs S > 0
                  (a decimal, at most DEMO_MAX_SLOW_SECS) it stops reading
                  for S seconds once it has read B bytes (default 0), as a
                  busy agent would, so the caller's side backs up. Answers
                  {id, length, sha256, complete, matches_endpoint_hash,
                  outcome, paused_ms}: 200 when complete, 400 when not (see
                  "Incomplete bodies"), 413 over the limit.
  GET  /uploads   the last 64 uploads, complete or not, oldest first: id,
                  target, declared_length, chunked, length, sha256,
                  endpoint_sha256, matches_endpoint_hash, complete,
                  outcome (complete, hash_mismatch, short_read, stalled,
                  bad_chunk, connection_error, too_large or refused),
                  paused_ms (how long it stopped reading, or null), time
                  and duration_ms
  GET  /download?bytes=N&id=X
                  N bytes (at most DEMO_MAX_DOWNLOAD_BYTES, default 4 GiB)
                  of a fixed pattern, chunked: byte k of the body is
                  k mod 251. A test computes the expected SHA-256 itself,
                  for example
                  hashlib.sha256((bytes(range(251)) * (N // 251 + 1))[:N]).

The streaming routes (/sse, /slow, /download, /upload, /ws/echo) take one
of DEMO_MAX_STREAMS (default 64) slots of their listener while they run;
when none is free they answer 503. A slot is free again as soon as its
caller goes away: /sse and /slow stop waiting when the caller's end of the
connection arrives (a FIN or a reset; OpenShell's relay half-closes the
agent's connection when the gateway's side of the relay ends, and the
vopenshell endpoint never half-closes towards the agent while a call
runs, so a FIN means the caller left), and a streamed answer that the
caller does not take for DEMO_SEND_STALL_SECS (default 60, longer than the
endpoint's own write-stall limit of 20 s) is aborted, without its last
chunk.

WebSocket (RFC 6455, version 13, no extensions, no subprotocol):

  GET  /ws/echo?close_after=K&hello=1
                  echoes each text or binary message (at most
                  DEMO_WS_MAX_MESSAGE_BYTES, default 4 MiB, else Close
                  1009), answers pings and closes with a Close handshake.
                  With hello=1 the first message is a text JSON message
                  saying who answered (the identity below) and the verified
                  caller; with close_after=K the agent sends its Close after
                  K echoes. A session idle for DEMO_WS_IDLE_SECS (default
                  900) is closed (1001).
  GET  /ws/term   only with DEMO_TERMINAL=1 (404 otherwise): a terminal,
                  /bin/bash --noprofile --norc -i on a new pty,
                  in the working directory, with a minimal environment
                  (PATH, HOME, TERM=xterm-256color, LANG, SHELL, PS1, an
                  empty HISTFILE: no history is saved, and the session's
                  marker DEMO_TERM_SESSION), in
                  the vopenshell terminal protocol: binary messages carry
                  terminal bytes both ways; a text message
                  {"type": "resize", "cols": C, "rows": R} (1 to 1000) sets
                  the window size (the shell gets SIGWINCH); other text
                  messages are ignored. The window starts at 80x24. At most
                  2 sessions at a time (503 for a third). Input the pty has
                  not taken yet is kept up to twice
                  DEMO_WS_MAX_MESSAGE_BYTES, so the client's Close and pings
                  are answered while the program on the terminal reads
                  nothing; more than that ends the session (Close 1008). A
                  session ends on the client's Close or end of connection,
                  when the shell exits (even while a job it started still
                  holds the terminal), after DEMO_TERM_IDLE_SECS (default
                  900) without a byte either way (output the client does
                  not read is not a byte delivered), or after
                  DEMO_TERM_MAX_SECS (default 14400) in all. The agent then
                  sends its Close (if it has not yet; when the client does
                  not read, it ends the connection instead), closes the pty
                  master, which hangs the terminal up (the kernel sends
                  SIGHUP), waits for the shell, with SIGKILL to the shell's
                  own PID after 3 s, and SIGKILLs, each by its own PID, what
                  the session left: every process in the shell's session or
                  carrying the session's marker in its environment. It
                  never signals a process group: OpenShell's sandbox refuses
                  kill() of a group (a zero or negative PID), so bash's own
                  SIGHUP to its jobs does not reach them there. A process
                  that leaves the shell's session (setsid) and drops the
                  marker from its environment outlives the session; the
                  sessions run as the agent's user, so they are not isolated
                  from each other. Policies need /dev/pts read-write
                  (Docker's /dev/ptmx is a link to pts/ptmx).

                  The terminal runs commands that the caller types, not
                  through a model: a deployment sets DEMO_TERMINAL=1 only
                  for a sandbox it declares interactive (interactive =
                  true), so that the verifier shows callers get a terminal.
                  A deployment that routes WebSocket sessions to the agent
                  only for /ws/echo leaves it unset.

Both WebSocket routes accept every Close code a peer may send (RFC 6455
and the IANA registry: 1000-1003, 1007-1014, 3000-4999) and answer others
with 1002.

Every WebSocket session logs its start and end to stderr (a terminal
whose client went away before the 101 was sent: `aborted`): the route, the
sandbox, service and port (as in the identity below), the verified caller
key (a public key), the shell's PID, why it ended, how many processes it
left were killed, and message and byte counts; never message or terminal
content.

Framing: the agent speaks HTTP/1.1. Every answer is framed by
Content-Length or by chunked transfer coding, never by closing the
connection (OpenShell's relay does not pass an agent's end of connection
on while the gateway's side is open, so only the framing tells where an
answer ends), and closes the connection after the answer (Connection:
close), so the gateway never reuses a connection the agent may close. The
chunked routes need HTTP/1.1 (505 for HTTP/1.0).

Incomplete bodies: a request body that ends before its declared end (the
connection closed or was reset first, or a chunked body without its last
chunk: a short read), or that sends no byte for DEMO_BODY_IDLE_SECS
(default 120), is aborted: /echo, /relay and /upload never act on it and
answer 400 if the connection still takes an answer. For a body over 4 MiB
the vopenshell endpoint forwards the body as it arrives and holds its
final byte back until the body matches the caller's signature, so a short
read is how the agent sees a body the endpoint refused. /upload also
compares its hash with x-vos-body-sha256, which the endpoint sets to the
hash it verified, when the header is present: a mismatch makes the upload
incomplete too.

Second listener: with DEMO_PORT2 set, the same routes also listen on that
port (on the same host). The first listener reports DEMO_SERVICE as its
service and the second DEMO_SERVICE2 (both default "").

When an outbound connection fails, /zen, /blocked and /relay name the
reason in `failure`, and set `denied` only for a refusal by the sandbox:

  policy_denied   connect() failed with EACCES. At the pinned OpenShell the
                  supervisor mediates every connect() of the agent and
                  answers a destination the policy does not allow (or one
                  whose destination or process identity it cannot validate)
                  with EACCES; an unsandboxed network stack does not return
                  EACCES for a TCP connect.
  dns             the name did not resolve
  timeout         no answer in time
  refused         the destination refused the connection (ECONNREFUSED)
  unreachable     no route (ENETUNREACH, EHOSTUNREACH)
  tls             the TLS handshake failed
  other           anything else (`errno` and `detail` say what)

So a test that expects a denial cannot pass on a broken network, a DNS
failure or a timeout.

The answers of / and of an unknown route (404) also say which agent
answered and what it was asked, so that a test can check where the
endpoint routed a request:

  sandbox   DEMO_SANDBOX, a name the deployer gives the sandbox in its
            signed environment (the tests use the sandbox's name; null if
            unset). OpenShell gives the agent no sandbox name of its own.
  service   DEMO_SERVICE or DEMO_SERVICE2: which listener answered
  port      the port the request arrived on
  target    the request target exactly as it arrived (path and query, no
            normalization or decoding)

Settings (DEMO_MAX_*, DEMO_*_SECS, DEMO_PORT2) are decimal integers, and
DEMO_TERMINAL is empty, 0 or 1; the agent does not start with one out of
its range.
"""

import argparse
import base64
import collections
import errno
import fcntl
import hashlib
import json
import os
import pty
import re
import select
import signal
import socket
import ssl
import struct
import sys
import termios
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY = 1 << 20
# Bytes of an upstream answer returned by /relay.
MAX_RELAY_ANSWER = 64 * 1024
SERVICE = "vopenshell-demo-agent"
VERSION = "3"
DEFAULT_BLOCKED_URL = "https://example.com/"

# Bodies are read, and streams written, in pieces of at most this size.
PIECE = 64 * 1024
MAX_SSE_EVENTS = 10000
MAX_SSE_INTERVAL_MS = 60000
MIN_HEARTBEAT_SECS = 0.05
MAX_HEARTBEAT_SECS = 600
UPLOAD_LOG_SIZE = 64
MAX_ID_CHARS = 128
# Byte k of a /download body is k mod DOWNLOAD_PERIOD (a prime, so a
# piece lost or repeated anywhere changes the hash).
DOWNLOAD_PERIOD = 251
DOWNLOAD_PATTERN = bytes(range(DOWNLOAD_PERIOD)) * (PIECE // DOWNLOAD_PERIOD + 2)
WS_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
MAX_TERM_SESSIONS = 2
MAX_TERM_SIZE = 1000
# Seconds the shell has to exit after the hangup before SIGKILL.
REAP_GRACE_SECS = 3
# Seconds to wait for the peer's Close after the agent sent its own, and
# at most to hand the agent's Close to a client that is not reading.
CLOSE_WAIT_SECS = 2
TERM_SHELL = ["/bin/bash", "--noprofile", "--norc", "-i"]
# The variable that marks every process of a terminal session.
TERM_MARKER = "DEMO_TERM_SESSION"
# Close codes a peer may send (RFC 6455 section 7.4 and the IANA registry).
VALID_CLOSE_CODES = frozenset(range(1000, 1004)) | frozenset(range(1007, 1015))

# Settings from the environment: name -> (default, minimum, maximum).
SETTINGS = {
    "DEMO_MAX_SLOW_SECS": (3600, 1, 86400),
    "DEMO_MAX_UPLOAD_BYTES": (1 << 30, 0, 1 << 40),
    "DEMO_MAX_DOWNLOAD_BYTES": (4 << 30, 0, 1 << 40),
    "DEMO_BODY_IDLE_SECS": (120, 1, 3600),
    "DEMO_SEND_STALL_SECS": (60, 1, 3600),
    "DEMO_WS_MAX_MESSAGE_BYTES": (4 << 20, 125, 64 << 20),
    "DEMO_WS_IDLE_SECS": (900, 1, 86400),
    "DEMO_TERM_IDLE_SECS": (900, 1, 86400),
    "DEMO_TERM_MAX_SECS": (14400, 1, 86400),
    "DEMO_MAX_STREAMS": (64, 1, 1024),
}

# The last UPLOAD_LOG_SIZE uploads, of all listeners.
UPLOADS = collections.deque(maxlen=UPLOAD_LOG_SIZE)
UPLOADS_LOCK = threading.Lock()
# Terminal sessions running, over all listeners.
TERM_LOCK = threading.Lock()
TERM_SESSIONS = [0]
# Held while a shell is forked and its pty master made non-inheritable, so
# that no other session's shell inherits the master.
SPAWN_LOCK = threading.Lock()


def setting(name):
    """The value of a SETTINGS variable; ValueError if it is invalid."""
    default, low, high = SETTINGS[name]
    text = os.environ.get(name, "")
    if text == "":
        return default
    if not re.fullmatch(r"[0-9]{1,15}", text):
        raise ValueError("%s must be a decimal integer, got %r" % (name, text))
    value = int(text)
    if not low <= value <= high:
        raise ValueError("%s must be %d..%d, got %d" % (name, low, high, value))
    return value


def terminal_enabled():
    """True when the signed environment turns /ws/term on: DEMO_TERMINAL=1.
    ValueError for a value other than empty, 0 or 1."""
    text = os.environ.get("DEMO_TERMINAL", "")
    if text not in ("", "0", "1"):
        raise ValueError("DEMO_TERMINAL must be empty, 0 or 1, got %r" % text)
    return text == "1"


def wait_for_fd(fd, events, seconds):
    """True once `fd` has one of `events` (select.POLLIN, POLLOUT), False
    after `seconds`. poll() rather than select(): a busy agent may hold
    descriptors above select()'s limit."""
    poller = select.poll()
    poller.register(fd, events)
    return bool(poller.poll(max(0.0, seconds) * 1000))


def fetch(url, timeout=10):
    """GETs url; returns (status, text) for any HTTP answer, including 4xx
    and 5xx (an answer means that the destination was reached)."""
    req = urllib.request.Request(url, headers={"User-Agent": SERVICE})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read(4096).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, ""


def relay(url, body, content_type, timeout=15):
    """POSTs body to url; returns (status, text) for any HTTP answer,
    including 4xx and 5xx (for example the supervisor's policy denial)."""
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={"User-Agent": SERVICE, "Content-Type": content_type},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read(MAX_RELAY_ANSWER).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        try:
            text = e.read(MAX_RELAY_ANSWER).decode("utf-8", "replace")
        except OSError:
            text = ""
        return e.code, text


def classify(exc):
    """The failure of an outbound connection as a dict: `failure` (see the
    module documentation), `denied` (true only for policy_denied), `errno`
    and `detail`."""
    reason = exc
    if isinstance(exc, urllib.error.URLError) and not isinstance(exc, urllib.error.HTTPError):
        reason = exc.reason
    code = reason.errno if isinstance(reason, OSError) else None
    if isinstance(reason, socket.gaierror):
        kind = "dns"
    elif isinstance(reason, TimeoutError):
        kind = "timeout"
    elif isinstance(reason, ssl.SSLError):
        kind = "tls"
    elif code == errno.EACCES:
        kind = "policy_denied"
    elif code == errno.ECONNREFUSED:
        kind = "refused"
    elif code in (errno.ENETUNREACH, errno.EHOSTUNREACH):
        kind = "unreachable"
    else:
        kind = "other"
    return {
        "denied": kind == "policy_denied",
        "failure": kind,
        "errno": code,
        "detail": str(exc),
    }


def download_piece(offset, size):
    """Bytes offset..offset+size (size <= PIECE) of the /download pattern."""
    start = offset % DOWNLOAD_PERIOD
    return DOWNLOAD_PATTERN[start:start + size]


class Refused(Exception):
    """A request the agent answers with an error status, before any of its
    answer was sent."""

    def __init__(self, status, error, **extra):
        super().__init__(error)
        self.status = status
        self.payload = {"error": error, **extra}


class Incomplete(Exception):
    """A request body that ended before its declared end, or stalled: the
    caller or the endpoint aborted it. `outcome` is short_read, stalled,
    bad_chunk or connection_error."""

    def __init__(self, outcome, received, detail):
        super().__init__(detail)
        self.outcome = outcome
        self.received = received
        self.detail = detail


class WsError(Exception):
    """A WebSocket protocol error; the agent closes with `code`."""

    def __init__(self, code, reason):
        super().__init__(reason)
        self.code = code
        self.reason = reason


def close_payload_of(payload):
    """(code, reason) of a received Close frame (1005: no code given)."""
    if not payload:
        return 1005, ""
    if len(payload) == 1:
        raise WsError(1002, "malformed close frame")
    code = struct.unpack("!H", payload[:2])[0]
    if not (code in VALID_CLOSE_CODES or 3000 <= code <= 4999):
        raise WsError(1002, "invalid close code %d" % code)
    try:
        return code, payload[2:].decode("utf-8")
    except UnicodeDecodeError:
        raise WsError(1007, "close reason is not UTF-8") from None


class WebSocket:
    """The agent's side of an RFC 6455 connection after the handshake: it
    reads the client's masked frames from `rfile` and writes unmasked
    frames to `sock`. Sending is thread-safe; nothing is sent after a
    Close."""

    def __init__(self, rfile, sock, max_message):
        self.rfile = rfile
        self.sock = sock
        self.max_message = max_message
        self.lock = threading.Lock()
        self.close_sent = False
        self.peer_closed = threading.Event()
        self.messages_in = 0
        self.messages_out = 0
        self.bytes_in = 0
        self.bytes_out = 0
        self.last_activity = time.monotonic()

    def _read(self, n):
        data = self.rfile.read(n)
        if len(data) < n:
            raise EOFError("connection ended")
        return data

    @staticmethod
    def _unmask(data, mask):
        if not data:
            return data
        n = len(data)
        key = (mask * (n // 4 + 1))[:n]
        return (int.from_bytes(data, "big") ^ int.from_bytes(key, "big")).to_bytes(n, "big")

    def _frame(self):
        b0, b1 = self._read(2)
        fin, opcode = bool(b0 & 0x80), b0 & 0x0F
        if b0 & 0x70:
            raise WsError(1002, "reserved bits set")
        if not b1 & 0x80:
            raise WsError(1002, "client frames must be masked")
        length = b1 & 0x7F
        if length == 126:
            length = struct.unpack("!H", self._read(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", self._read(8))[0]
        if opcode >= 0x8:
            if not fin or length > 125:
                raise WsError(1002, "control frames must be whole and at most 125 bytes")
        elif length > self.max_message:
            raise WsError(1009, "message over %d bytes" % self.max_message)
        mask = self._read(4)
        payload = self._unmask(self._read(length), mask)
        self.last_activity = time.monotonic()
        return fin, opcode, payload

    def recv(self):
        """The next message: (1, bytes) for text (valid UTF-8), (2, bytes)
        for binary, or (8, code, reason) once the peer sent Close, which is
        answered with a Close. Pings are answered here."""
        opcode, message = None, None
        while True:
            fin, op, payload = self._frame()
            if op == 0x8:
                code, reason = close_payload_of(payload)
                self.peer_closed.set()
                self.close(1000 if code == 1005 else code)
                return 8, code, reason
            if op == 0x9:
                self.send(0xA, payload)
                continue
            if op == 0xA:
                continue
            if op == 0x0:
                if opcode is None:
                    raise WsError(1002, "continuation frame without a message")
                if len(message) + len(payload) > self.max_message:
                    raise WsError(1009, "message over %d bytes" % self.max_message)
                message += payload
            elif op in (0x1, 0x2):
                if opcode is not None:
                    raise WsError(1002, "new message inside a fragmented one")
                opcode, message = op, bytearray(payload)
            else:
                raise WsError(1002, "unknown opcode %d" % op)
            if fin:
                data = bytes(message)
                if opcode == 0x1:
                    try:
                        data.decode("utf-8")
                    except UnicodeDecodeError:
                        raise WsError(1007, "text message is not UTF-8") from None
                self.messages_in += 1
                self.bytes_in += len(data)
                return opcode, data

    def send(self, opcode, payload, timeout=None):
        """Sends one whole frame; False if a Close was sent already. With
        `timeout` (seconds), TimeoutError if the frame is not handed to the
        kernel in time (another frame is being sent, or the client does not
        read); the connection is then unusable."""
        if isinstance(payload, str):
            payload = payload.encode("utf-8")
        n = len(payload)
        if n < 126:
            header = struct.pack("!BB", 0x80 | opcode, n)
        elif n < 1 << 16:
            header = struct.pack("!BBH", 0x80 | opcode, 126, n)
        else:
            header = struct.pack("!BBQ", 0x80 | opcode, 127, n)
        if timeout is None:
            self.lock.acquire()
        else:
            deadline = time.monotonic() + timeout
            if not self.lock.acquire(timeout=timeout):
                raise TimeoutError("another frame is being sent")
        try:
            if self.close_sent:
                return False
            if opcode == 0x8:
                self.close_sent = True
            if timeout is None:
                self.sock.sendall(header + payload)
            else:
                self._send_by(header + payload, deadline)
        finally:
            self.lock.release()
        self.last_activity = time.monotonic()
        if opcode in (0x1, 0x2):
            self.messages_out += 1
            self.bytes_out += n
        return True

    def _send_by(self, data, deadline):
        view = memoryview(data)
        while view:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("the client does not read")
            if not wait_for_fd(self.sock, select.POLLOUT, left):
                continue
            try:
                view = view[self.sock.send(view, socket.MSG_DONTWAIT):]
            except BlockingIOError:
                pass

    def close(self, code=1000, reason="", timeout=None):
        """Sends a Close frame once; True if it was sent. A peer that is
        gone, or (with `timeout`) does not take the frame in time, is
        ignored."""
        try:
            return self.send(0x8, struct.pack("!H", code) + reason.encode("utf-8")[:123], timeout)
        except OSError:
            return False

    def stats(self):
        return "in %d messages (%d bytes), out %d messages (%d bytes)" % (
            self.messages_in, self.bytes_in, self.messages_out, self.bytes_out)


def set_window(fd, cols, rows):
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))


def spawn_shell(cols, rows, marker):
    """Starts TERM_SHELL on a new pty (pty.fork: the shell leads a new
    session with the pty as its controlling terminal), with `marker` in
    its environment; returns (pid, master), the master non-blocking and
    not inherited."""
    cwd = os.getcwd()
    env = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": cwd,
        "TERM": "xterm-256color",
        "LANG": "C.UTF-8",
        "SHELL": TERM_SHELL[0],
        "PS1": "\\$ ",
        # No history file: nothing typed in a session stays behind.
        "HISTFILE": "",
        TERM_MARKER: marker,
    }
    # pty.fork's master is inheritable until set_inheritable below; a shell
    # forked for another session meanwhile would hold it.
    with SPAWN_LOCK:
        pid, master = pty.fork()
        if pid == 0:
            # The child. Python ignores SIGPIPE and SIGXFSZ, and an ignored
            # signal stays ignored across exec.
            try:
                for sig in (signal.SIGPIPE, signal.SIGXFSZ):
                    signal.signal(sig, signal.SIG_DFL)
            except (OSError, ValueError):
                pass
            try:
                os.execve(TERM_SHELL[0], TERM_SHELL, env)
            finally:
                os._exit(127)
        os.set_inheritable(master, False)
    try:
        set_window(master, cols, rows)
        os.set_blocking(master, False)
    except OSError:
        end_shell(pid, master, marker, 0)
        raise
    return pid, master


def shell_exited(pid):
    """True once the shell has exited. It is not reaped: as a zombie it
    keeps its PID, which is also its session's ID, until end_shell."""
    try:
        return os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None
    except ChildProcessError:
        return True


def kill_leftovers(marker, sid):
    """SIGKILLs, each by its own PID, the processes a terminal session left:
    those in the shell's session `sid` and those whose environment holds the
    session's marker; the agent itself excepted. Returns how many it
    signalled."""
    needle = ("%s=%s\0" % (TERM_MARKER, marker)).encode()
    me = os.getpid()
    # (PID, start time) of each process signalled: one that is still
    # exiting is not counted again.
    killed = set()
    # A process may fork while the first pass runs; a second finds its child.
    for _ in range(5):
        found = 0
        try:
            names = os.listdir("/proc")
        except OSError:
            break
        for name in names:
            if not name.isdigit() or int(name) == me:
                continue
            pid = int(name)
            try:
                with open("/proc/%d/stat" % pid, "rb") as f:
                    stat = f.read()
                fields = stat[stat.rindex(b")") + 2:].split()
                if fields[0] in (b"Z", b"X") or (pid, fields[19]) in killed:
                    continue
                ours = int(fields[3]) == sid
                if not ours:
                    with open("/proc/%d/environ" % pid, "rb") as f:
                        environ = f.read()
                    ours = environ.startswith(needle) or b"\0" + needle in environ
            except (OSError, ValueError, IndexError):
                # Gone, or not the agent's user's.
                continue
            if ours:
                try:
                    os.kill(pid, signal.SIGKILL)
                    killed.add((pid, fields[19]))
                    found += 1
                except OSError:
                    pass
        if not found:
            break
    return len(killed)


def end_shell(pid, master, marker, grace):
    """Ends a terminal: closes the pty master, so the kernel hangs the
    terminal up (SIGHUP to the shell, which leads its session), waits up to
    `grace` seconds for the shell to exit, then SIGKILLs its own PID, kills
    what the session left (kill_leftovers) and reaps the shell. Never a
    process group. Returns (how the shell ended, processes killed)."""
    os.close(master)
    deadline = time.monotonic() + grace
    while not shell_exited(pid) and time.monotonic() < deadline:
        time.sleep(0.05)
    how = "exited"
    if not shell_exited(pid):
        how = "killed after %d s" % grace
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        while not shell_exited(pid):
            time.sleep(0.01)
    # The shell is a zombie: its session ID cannot name another session.
    killed = kill_leftovers(marker, pid)
    try:
        _, status = os.waitpid(pid, 0)
    except ChildProcessError:
        status = -1
    return "%s (wait status %d)" % (how, status), killed


class TermSession:
    """One /ws/term session, in three threads: the handler's reads the
    client's messages and queues its input; the pump writes the input to
    the pty, sends the pty's output to the client and notices the shell's
    exit; the watchdog enforces the time limits, whatever the others are
    blocked on, and ends a connection that does not take or answer the
    agent's Close."""

    def __init__(self, ws, sock, pid, master, marker):
        self.ws = ws
        self.sock = sock
        self.pid = pid
        self.master = master
        self.marker = marker
        self.idle = setting("DEMO_TERM_IDLE_SECS")
        self.max_secs = setting("DEMO_TERM_MAX_SECS")
        self.max_input = 2 * ws.max_message
        self.started = time.monotonic()
        # Set when the session is over: the pump and the watchdog stop.
        self.stopping = threading.Event()
        # Guards input, end_reason and closing_at.
        self.lock = threading.Lock()
        self.input = bytearray()
        self.end_reason = None
        self.closing_at = None
        self.wake_r, self.wake_w = os.pipe()
        os.set_blocking(self.wake_r, False)
        os.set_blocking(self.wake_w, False)

    def run(self):
        """Runs the session to its end, then ends the shell and what the
        session left; returns why it ended."""
        reason = "client connection ended"
        threads = []
        try:
            for target in (self.pump, self.watch):
                thread = threading.Thread(target=target, daemon=True)
                thread.start()
                threads.append(thread)
            while True:
                message = self.ws.recv()
                if message[0] == 0x8:
                    reason = "client sent Close %d" % message[1]
                    break
                if self.ws.close_sent:
                    # The session is ending: input is dropped.
                    continue
                if message[0] == 0x2:
                    self.queue_input(message[1])
                else:
                    self.control(message[1])
        except WsError as e:
            reason = "protocol error: %s" % e.reason
            self.ws.close(e.code, e.reason, CLOSE_WAIT_SECS)
        except (EOFError, OSError):
            pass
        finally:
            self.stopping.set()
            self.wake()
            for thread in threads:
                thread.join(2 * CLOSE_WAIT_SECS + 3)
            if any(thread.is_alive() for thread in threads):
                # A send to a client that reads nothing: ending the
                # connection ends it.
                self.shutdown()
                for thread in threads:
                    thread.join()
            # A Close before the end of the connection, whatever ended it
            # (none to a client that does not read).
            self.ws.close(1000, "session ended", CLOSE_WAIT_SECS)
            status, killed = end_shell(self.pid, self.master, self.marker, REAP_GRACE_SECS)
            os.close(self.wake_r)
            os.close(self.wake_w)
        left = "; killed %d left behind" % killed if killed else ""
        return "%s; shell %s%s" % (self.end_reason or reason, status, left)

    def wake(self):
        try:
            os.write(self.wake_w, b"x")
        except OSError:
            pass

    def shutdown(self):
        """Ends the connection both ways: blocked sends fail and the
        handler's read ends."""
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def finish(self, code, reason):
        """Ends the session from the agent's side, once: its Close, then the
        end of the connection if the client does not answer with its own
        Close within CLOSE_WAIT_SECS (the watchdog), or at once if the Close
        cannot be sent (the client does not read)."""
        with self.lock:
            if self.end_reason is not None:
                return
            self.end_reason = reason
        sent = self.ws.close(code, reason, CLOSE_WAIT_SECS)
        with self.lock:
            self.closing_at = time.monotonic()
        if not sent:
            self.shutdown()

    def watch(self):
        while not self.stopping.wait(0.5):
            now = time.monotonic()
            with self.lock:
                closing_at = self.closing_at
            if closing_at is not None:
                if now - closing_at >= CLOSE_WAIT_SECS:
                    self.shutdown()
                    return
            elif now - self.started >= self.max_secs:
                self.finish(1000, "session time limit (%d s)" % self.max_secs)
            elif now - self.ws.last_activity >= self.idle:
                self.finish(1000, "idle limit (%d s)" % self.idle)

    def pump(self):
        poller = select.poll()
        poller.register(self.wake_r, select.POLLIN)
        try:
            while not self.stopping.is_set():
                with self.lock:
                    pending = bool(self.input)
                poller.register(self.master, select.POLLIN | (select.POLLOUT if pending else 0))
                events = dict(poller.poll(500))
                if self.wake_r in events:
                    try:
                        os.read(self.wake_r, 4096)
                    except BlockingIOError:
                        pass
                if events.get(self.master, 0) & select.POLLOUT:
                    self.write_input()
                if events.get(self.master, 0) & ~select.POLLOUT and not self.forward_output():
                    # EIO: nothing holds the terminal open any more.
                    self.finish(1000, "shell exited")
                    return
                if shell_exited(self.pid):
                    # A job the shell started may still hold the terminal:
                    # what the shell wrote is sent, then the session ends.
                    deadline = time.monotonic() + 0.2
                    while time.monotonic() < deadline and self.forward_output(drain=True):
                        pass
                    self.finish(1000, "shell exited")
                    return
        except OSError:
            # The client's connection failed.
            with self.lock:
                if self.end_reason is None:
                    self.end_reason = "client connection ended"
            self.shutdown()

    def forward_output(self, drain=False):
        """Sends what the pty has to the client (nothing once the agent's
        Close was sent); False once the terminal is gone (or, with `drain`,
        has nothing more now). OSError if sending fails."""
        try:
            data = os.read(self.master, PIECE)
        except BlockingIOError:
            return not drain
        except OSError:
            return False
        if not data:
            return False
        self.ws.send(0x2, data)
        return True

    def queue_input(self, data):
        with self.lock:
            over = len(self.input) + len(data) > self.max_input
            if not over:
                self.input += data
        if over:
            self.finish(1008, "terminal input not read (over %d bytes waiting)" % self.max_input)
        else:
            self.wake()

    def write_input(self):
        with self.lock:
            piece = bytes(self.input[:PIECE])
        try:
            n = os.write(self.master, piece)
        except BlockingIOError:
            return
        except OSError:
            # The terminal is gone: its input with it.
            n = len(piece)
        with self.lock:
            del self.input[:n]

    def control(self, text):
        try:
            message = json.loads(text)
        except ValueError:
            return
        if not isinstance(message, dict) or message.get("type") != "resize":
            return
        cols, rows = message.get("cols"), message.get("rows")
        if all(type(v) is int and 1 <= v <= MAX_TERM_SIZE for v in (cols, rows)):
            try:
                set_window(self.master, cols, rows)
            except OSError:
                pass


class Handler(BaseHTTPRequestHandler):
    server_version = SERVICE + "/" + VERSION
    sys_version = ""
    protocol_version = "HTTP/1.1"
    # The version of an error answer to a request line too broken to name
    # one: HTTP/1.1, so the error is framed too.
    default_request_version = "HTTP/1.1"

    def parse_request(self):
        # A request line without a version is HTTP/0.9, whose answers have
        # no status line and no framing: refused, framed.
        if len(self.raw_requestline.split()) == 2:
            self.command, self.request_version = None, "HTTP/1.1"
            self.requestline = str(self.raw_requestline, "iso-8859-1").rstrip("\r\n")
            self.close_connection = True
            self.send_error(400, "HTTP/0.9 requests are not supported")
            return False
        return super().parse_request()

    def route(self):
        return self.path.split("?", 1)[0]

    def identity(self):
        """Which agent answers, and the request target it received."""
        return {
            "sandbox": os.environ.get("DEMO_SANDBOX"),
            "service": getattr(self.server, "service", ""),
            "port": self.server.server_address[1],
            "target": self.path,
        }

    def reply(self, status, payload, headers=()):
        body = json.dumps(payload, sort_keys=True).encode() + b"\n"
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    # --- query parameters

    def query(self):
        """The query's parameters, each at most once."""
        query = self.path.split("?", 1)[1] if "?" in self.path else ""
        try:
            pairs = urllib.parse.parse_qsl(query, keep_blank_values=True, max_num_fields=16)
        except ValueError:
            raise Refused(400, "bad query") from None
        params = {}
        for name, value in pairs:
            if name in params:
                raise Refused(400, "query parameter %s given twice" % name)
            params[name] = value
        return params

    @staticmethod
    def int_param(params, name, default, low, high):
        text = params.get(name)
        if text is None:
            if default is None:
                raise Refused(400, "missing query parameter %s" % name)
            return default
        if not re.fullmatch(r"[0-9]{1,15}", text) or not low <= int(text) <= high:
            raise Refused(400, "%s must be an integer %d..%d" % (name, low, high))
        return int(text)

    @staticmethod
    def seconds_param(params, name, default, high):
        text = params.get(name)
        if text is None:
            return default
        if not re.fullmatch(r"[0-9]{1,6}(\.[0-9]{1,3})?", text) or float(text) > high:
            raise Refused(400, "%s must be a decimal number of seconds 0..%d" % (name, high))
        return float(text)

    @staticmethod
    def pause_params(params):
        """/upload's pause: (bytes to read first, seconds to stop)."""
        after = Handler.int_param(params, "pause_after", 0, 0, 1 << 40)
        secs = Handler.seconds_param(params, "pause_secs", 0.0, setting("DEMO_MAX_SLOW_SECS"))
        return after, secs

    @staticmethod
    def id_param(params):
        value = params.get("id")
        if value is not None and (len(value) > MAX_ID_CHARS or not value.isprintable()):
            raise Refused(400, "id must be at most %d printable characters" % MAX_ID_CHARS)
        return value

    # --- streamed answers

    def need_http11(self):
        if self.request_version != "HTTP/1.1":
            raise Refused(505, "this route sends its answer in chunks, which needs HTTP/1.1")

    def start_stream(self, content_type, headers=()):
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Transfer-Encoding", "chunked")
        self.send_header("Cache-Control", "no-store")
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Connection", "close")
        self.end_headers()

    def chunk(self, data):
        if data:
            self.wfile.write(b"%x\r\n%s\r\n" % (len(data), data))

    def end_stream(self):
        self.wfile.write(b"0\r\n\r\n")

    def stream_slot(self, work, *args):
        """Runs work(*args) in one of the listener's DEMO_MAX_STREAMS slots,
        or answers 503. An answer the caller does not take for
        DEMO_SEND_STALL_SECS, or a caller that goes away, ends the work and
        frees the slot."""
        slots = getattr(self.server, "streams", None)
        if slots is not None and not slots.acquire(blocking=False):
            self.reply(503, {"error": "busy", "max_streams": self.server.max_streams})
            return
        try:
            # Bounds every send (a route that reads a body or relays a
            # session sets its own timeout).
            self.connection.settimeout(setting("DEMO_SEND_STALL_SECS"))
            work(*args)
        except (ConnectionError, TimeoutError) as e:
            self.log_message("%s %s: answer aborted, the caller went away or stopped reading (%s)",
                             self.command, self.route(), e or type(e).__name__)
        finally:
            if slots is not None:
                slots.release()

    def pause(self, seconds):
        """Waits `seconds`, unless the caller goes away first: its end of
        the connection (a FIN or a reset) raises ConnectionAbortedError (or
        ConnectionResetError). Bytes it sends meanwhile are dropped."""
        deadline = time.monotonic() + seconds
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                return
            if not wait_for_fd(self.connection, select.POLLIN, left):
                continue
            try:
                data = self.connection.recv(PIECE, socket.MSG_DONTWAIT)
            except BlockingIOError:
                continue
            if not data:
                raise ConnectionAbortedError("the caller ended its side of the connection")

    # --- request bodies

    def body_framing(self, limit):
        """("length", n) or ("chunked", None) for the request body, or
        Refused (400, 413 over `limit`, 501) before any of it is read."""
        te = self.headers.get_all("Transfer-Encoding") or []
        cl = self.headers.get_all("Content-Length") or []
        if te and cl:
            raise Refused(400, "both Content-Length and Transfer-Encoding")
        if te:
            if len(te) != 1 or te[0].strip().lower() != "chunked":
                raise Refused(501, "unsupported Transfer-Encoding")
            return "chunked", None
        if not cl:
            return "length", 0
        if len(cl) != 1 or not re.fullmatch(r"[0-9]{1,19}", cl[0].strip()):
            raise Refused(400, "bad Content-Length")
        length = int(cl[0])
        if length > limit:
            raise Refused(413, "body too large", limit=limit)
        return "length", length

    def body_pieces(self, framing, limit):
        """Yields the request body in pieces of at most PIECE bytes. Raises
        Incomplete if it ends early or sends nothing for
        DEMO_BODY_IDLE_SECS, and Refused (413) when a chunked body grows
        over `limit`."""
        kind, length = framing
        idle = setting("DEMO_BODY_IDLE_SECS")
        received = 0
        self.connection.settimeout(idle)
        try:
            if kind == "length":
                while received < length:
                    # read1: what has arrived (one recv), so every byte
                    # received before an error is counted.
                    piece = self.rfile.read1(min(PIECE, length - received))
                    if not piece:
                        raise Incomplete("short_read", received,
                                         "connection ended after %d of %d bytes" % (received, length))
                    received += len(piece)
                    yield piece
                return
            while True:
                line = self.rfile.readline(1024)
                if not line.endswith(b"\n"):
                    if len(line) < 1024:
                        raise Incomplete("short_read", received,
                                         "connection ended after %d bytes, before the last chunk" % received)
                    raise Incomplete("bad_chunk", received, "chunk size line too long")
                size_text = line.split(b";", 1)[0].strip()
                if not re.fullmatch(rb"[0-9A-Fa-f]{1,15}", size_text):
                    raise Incomplete("bad_chunk", received, "bad chunk size line")
                size = int(size_text, 16)
                if size == 0:
                    break
                if received + size > limit:
                    raise Refused(413, "body too large", limit=limit)
                left = size
                while left:
                    piece = self.rfile.read1(min(PIECE, left))
                    if not piece:
                        raise Incomplete("short_read", received,
                                         "connection ended after %d bytes, inside a chunk" % received)
                    received += len(piece)
                    left -= len(piece)
                    yield piece
                crlf = self.rfile.read(2)
                if len(crlf) < 2:
                    raise Incomplete("short_read", received,
                                     "connection ended after %d bytes, after a chunk's data" % received)
                if crlf != b"\r\n":
                    raise Incomplete("bad_chunk", received, "chunk not followed by CRLF")
            for _ in range(64):
                line = self.rfile.readline(1024)
                if line in (b"\r\n", b"\n"):
                    return
                if not line.endswith(b"\n"):
                    raise Incomplete("short_read", received, "connection ended inside the trailers")
            raise Incomplete("bad_chunk", received, "too many trailer lines")
        except TimeoutError:
            raise Incomplete("stalled", received, "no body byte for %d s" % idle) from None
        except OSError as e:
            raise Incomplete("connection_error", received, "connection error: %s" % e) from None

    def aborted(self, e):
        """Logs an aborted body and answers 400 if the connection still
        takes an answer."""
        self.log_message("%s %s: request body aborted, %s: %s", self.command, self.route(), e.outcome, e.detail)
        try:
            self.reply(400, {"error": "incomplete request body: %s" % e.detail, "aborted": True,
                             "outcome": e.outcome, "received": e.received})
        except OSError:
            pass

    def read_body(self):
        """The whole request body (at most MAX_BODY), or None after
        answering: an error status for a refused body, 400 for one that
        ended early (the agent does not act on it)."""
        try:
            return b"".join(self.body_pieces(self.body_framing(MAX_BODY), MAX_BODY))
        except Refused as e:
            self.reply(e.status, e.payload)
        except Incomplete as e:
            self.aborted(e)
        return None

    # --- routes

    def do_GET(self):
        path = self.route()
        try:
            if path == "/":
                self.reply(200, {
                    "agent": SERVICE,
                    "version": VERSION,
                    "greeting": os.environ.get("DEMO_GREETING", "hello"),
                    "caller": self.headers.get("x-vos-caller"),
                    "uid": os.getuid(),
                    "time": int(time.time()),
                    **self.identity(),
                })
            elif path == "/healthz":
                self.reply(200, {"status": "ok"})
            elif path == "/headers":
                self.reply(200, {"headers": [[k, v] for k, v in self.headers.items()], **self.identity()})
            elif path == "/zen":
                self.zen()
            elif path == "/blocked":
                self.blocked()
            elif path == "/sse":
                params = self.query()
                self.need_http11()
                self.stream_slot(self.sse, params)
            elif path == "/slow":
                self.stream_slot(self.slow, self.query())
            elif path == "/download":
                params = self.query()
                self.need_http11()
                self.stream_slot(self.download, params)
            elif path == "/uploads":
                with UPLOADS_LOCK:
                    uploads = list(UPLOADS)
                self.reply(200, {"uploads": uploads, "kept": UPLOAD_LOG_SIZE})
            elif path == "/ws/echo":
                self.stream_slot(self.ws_echo, self.query())
            elif path == "/ws/term":
                self.ws_term()
            else:
                self.reply(404, {"error": "not found", "path": path, **self.identity()})
        except Refused as e:
            self.reply(e.status, e.payload)

    def do_POST(self):
        path = self.route()
        if path == "/upload":
            try:
                params = self.query()
                self.id_param(params)
                self.pause_params(params)
            except Refused as e:
                self.reply(e.status, e.payload)
                return
            self.stream_slot(self.upload, params)
            return
        if path not in ("/echo", "/relay"):
            self.reply(404, {"error": "not found", "path": path, **self.identity()})
            return
        if path == "/relay" and not os.environ.get("DEMO_RELAY_URL"):
            self.reply(404, {"error": "relay not configured (DEMO_RELAY_URL is not set)"})
            return
        body = self.read_body()
        if body is None:
            return
        if path == "/echo":
            self.reply(200, {"length": len(body), "sha256": hashlib.sha256(body).hexdigest()})
            return
        content_type = self.headers.get("Content-Type") or "text/plain; charset=utf-8"
        try:
            status, text = relay(os.environ["DEMO_RELAY_URL"], body, content_type)
        except ValueError as e:
            self.reply(502, {"error": "relay upstream failed", "failure": "other", "denied": False,
                             "errno": None, "detail": str(e)})
            return
        except OSError as e:
            self.reply(502, {"error": "relay upstream failed", **classify(e)})
            return
        self.reply(200, {"upstream_status": status, "upstream_body": text})

    def zen(self):
        try:
            status, text = fetch("https://api.github.com/zen")
        except OSError as e:
            self.reply(502, {"error": "egress to api.github.com failed", **classify(e)})
            return
        self.reply(200, {"upstream_status": status, "zen": text.strip()})

    def blocked(self):
        target = os.environ.get("DEMO_BLOCKED_URL") or DEFAULT_BLOCKED_URL
        try:
            status, _ = fetch(target, timeout=5)
        except OSError as e:
            result = classify(e)
            if result["denied"]:
                self.reply(200, {"target": target, **result})
            else:
                self.reply(502, {
                    "error": "egress failed, but not by a policy denial",
                    "target": target,
                    **result,
                })
            return
        except ValueError as e:
            self.reply(502, {"error": "bad DEMO_BLOCKED_URL", "detail": str(e), "denied": False,
                             "failure": "other", "errno": None, "target": target})
            return
        self.reply(200, {
            "denied": False,
            "unexpected": "egress succeeded",
            "status": status,
            "target": target,
        })

    def sse(self, params):
        n = self.int_param(params, "n", 5, 1, MAX_SSE_EVENTS)
        interval_ms = self.int_param(params, "interval_ms", 1000, 0, MAX_SSE_INTERVAL_MS)
        stream_id = self.id_param(params)
        if (n - 1) * interval_ms > setting("DEMO_MAX_SLOW_SECS") * 1000:
            raise Refused(400, "the stream would last longer than DEMO_MAX_SLOW_SECS")
        self.start_stream("text/event-stream")
        started = time.monotonic()
        for seq in range(1, n + 1):
            self.pause(started + (seq - 1) * interval_ms / 1000 - time.monotonic())
            data = json.dumps({"seq": seq, "n": n, "id": stream_id, "mono_ms": int(time.monotonic() * 1000),
                               "time_ms": int(time.time() * 1000)}, sort_keys=True)
            self.chunk(b"id: %d\nevent: tick\ndata: %s\n\n" % (seq, data.encode()))
        end = json.dumps({"events": n, "id": stream_id,
                          "elapsed_ms": int((time.monotonic() - started) * 1000)}, sort_keys=True)
        self.chunk(b"event: end\ndata: %s\n\n" % end.encode())
        self.end_stream()

    def slow(self, params):
        seconds = self.seconds_param(params, "seconds", 0.0, setting("DEMO_MAX_SLOW_SECS"))
        heartbeat = self.seconds_param(params, "heartbeat", 0.0, MAX_HEARTBEAT_SECS)
        slow_id = self.id_param(params)
        if 0 < heartbeat < MIN_HEARTBEAT_SECS:
            raise Refused(400, "heartbeat must be 0 or at least %s s" % MIN_HEARTBEAT_SECS)
        if heartbeat:
            self.need_http11()
            self.start_stream("application/json")
        started = time.monotonic()
        beats = 0
        while True:
            elapsed = time.monotonic() - started
            if elapsed >= seconds:
                break
            next_beat = (beats + 1) * heartbeat
            if not heartbeat or next_beat >= seconds:
                self.pause(seconds - elapsed)
                continue
            self.pause(next_beat - elapsed)
            self.chunk(b"\n")
            beats += 1
        payload = {
            "elapsed": round(time.monotonic() - started, 3),
            "seconds": seconds,
            "heartbeat": heartbeat,
            "heartbeats": beats,
            "id": slow_id,
            "caller": self.headers.get("x-vos-caller"),
            **self.identity(),
        }
        if not heartbeat:
            self.reply(200, payload)
            return
        self.chunk(json.dumps(payload, sort_keys=True).encode() + b"\n")
        self.end_stream()

    def download(self, params):
        total = self.int_param(params, "bytes", None, 0, setting("DEMO_MAX_DOWNLOAD_BYTES"))
        self.id_param(params)
        self.start_stream("application/octet-stream",
                          [("X-Demo-Pattern", "byte k is k mod %d" % DOWNLOAD_PERIOD)])
        sent = 0
        while sent < total:
            size = min(PIECE, total - sent)
            self.chunk(download_piece(sent, size))
            sent += size
        self.end_stream()

    def upload(self, params):
        limit = setting("DEMO_MAX_UPLOAD_BYTES")
        endpoint_hash = self.headers.get("x-vos-body-sha256")
        started = time.monotonic()
        entry = {
            "id": params.get("id"),
            "target": self.path,
            "declared_length": None,
            "chunked": False,
            "length": 0,
            "sha256": None,
            "endpoint_sha256": endpoint_hash,
            "matches_endpoint_hash": None,
            "complete": False,
            "outcome": None,
            "paused_ms": None,
            "time": int(time.time()),
        }
        pause_after, pause_secs = self.pause_params(params)
        digest = hashlib.sha256()
        status, error = 200, None
        try:
            framing = self.body_framing(limit)
            entry["chunked"] = framing[0] == "chunked"
            entry["declared_length"] = framing[1]
            for piece in self.body_pieces(framing, limit):
                digest.update(piece)
                entry["length"] += len(piece)
                if pause_secs > 0 and entry["paused_ms"] is None and entry["length"] >= pause_after:
                    # A busy agent: nothing is read meanwhile, so the
                    # caller's side of the connection backs up.
                    paused = time.monotonic()
                    time.sleep(pause_secs)
                    entry["paused_ms"] = int((time.monotonic() - paused) * 1000)
        except Refused as e:
            entry["outcome"] = "too_large" if e.status == 413 else "refused"
            status, error = e.status, e.payload
        except Incomplete as e:
            entry["outcome"] = e.outcome
            entry["sha256"] = digest.hexdigest()
            self.record(entry, started)
            self.aborted(e)
            return
        if entry["outcome"] is None:
            entry["sha256"] = digest.hexdigest()
            if endpoint_hash is not None:
                entry["matches_endpoint_hash"] = endpoint_hash.strip().lower() == entry["sha256"]
            if entry["matches_endpoint_hash"] is False:
                entry["outcome"] = "hash_mismatch"
                status = 400
                error = {"error": "the body does not match x-vos-body-sha256", "aborted": True}
            else:
                entry["outcome"] = "complete"
                entry["complete"] = True
        self.record(entry, started)
        if status not in (200, 400):
            self.reply(status, error)
            return
        result = {k: entry[k] for k in ("id", "length", "sha256", "complete", "matches_endpoint_hash", "outcome",
                                         "paused_ms")}
        self.reply(status, {**(error or {}), **result})

    @staticmethod
    def record(entry, started):
        entry["duration_ms"] = int((time.monotonic() - started) * 1000)
        with UPLOADS_LOCK:
            UPLOADS.append(entry)

    # --- WebSocket

    def ws_check(self):
        """The Sec-WebSocket-Accept value of a valid RFC 6455 opening
        handshake, or None after answering 400 (426 for another
        version)."""
        h = self.headers
        upgrade = h.get_all("Upgrade") or []
        tokens = {t.strip().lower() for v in (h.get_all("Connection") or []) for t in v.split(",")}
        if (self.request_version != "HTTP/1.1" or len(upgrade) != 1
                or upgrade[0].strip().lower() != "websocket" or "upgrade" not in tokens):
            self.reply(400, {"error": "this route takes a WebSocket upgrade (RFC 6455)", **self.identity()})
            return None
        if (h.get_all("Sec-WebSocket-Version") or []) != ["13"]:
            self.reply(426, {"error": "unsupported WebSocket version (13 only)"},
                       [("Sec-WebSocket-Version", "13")])
            return None
        keys = h.get_all("Sec-WebSocket-Key") or []
        try:
            valid = len(keys) == 1 and len(base64.b64decode(keys[0].strip(), validate=True)) == 16
        except ValueError:
            valid = False
        if not valid:
            self.reply(400, {"error": "bad Sec-WebSocket-Key"})
            return None
        if h.get_all("Transfer-Encoding") or (h.get("Content-Length") or "0").strip() != "0":
            self.reply(400, {"error": "a WebSocket upgrade has no body"})
            return None
        return base64.b64encode(hashlib.sha1(keys[0].strip().encode() + WS_GUID).digest()).decode()

    def ws_switch(self, accept):
        self.send_response(101, "Switching Protocols")
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", accept)
        self.end_headers()
        self.close_connection = True

    def ws_log(self, event, **fields):
        ident = self.identity()
        details = "".join(" %s=%s" % (k, v) for k, v in fields.items())
        sys.stderr.write("ws %s %s: sandbox=%s service=%r port=%d caller=%s peer=%s%s\n" % (
            self.route(), event, ident["sandbox"], ident["service"], ident["port"],
            self.headers.get("x-vos-caller"), self.address_string(), details))

    def ws_echo(self, params):
        close_after = self.int_param(params, "close_after", 0, 0, 1 << 30)
        hello = self.int_param(params, "hello", 0, 0, 1)
        accept = self.ws_check()
        if accept is None:
            return
        self.ws_switch(accept)
        sock = self.connection
        sock.settimeout(setting("DEMO_WS_IDLE_SECS"))
        ws = WebSocket(self.rfile, sock, setting("DEMO_WS_MAX_MESSAGE_BYTES"))
        self.ws_log("start")
        reason = "client connection ended"
        try:
            if hello:
                ws.send(0x1, json.dumps({"route": "/ws/echo", "caller": self.headers.get("x-vos-caller"),
                                         **self.identity()}, sort_keys=True))
            echoed = 0
            while True:
                message = ws.recv()
                if message[0] == 0x8:
                    reason = "client sent Close %d" % message[1]
                    break
                ws.send(message[0], message[1])
                echoed += 1
                if close_after and echoed >= close_after:
                    reason = "agent closed after %d echoes" % echoed
                    ws.close(1000, "close_after reached")
                    # Read on until the client's Close (pings are still
                    # answered; nothing is sent after the Close).
                    sock.settimeout(CLOSE_WAIT_SECS)
                    while ws.recv()[0] != 0x8:
                        pass
                    break
        except WsError as e:
            reason = "protocol error: %s" % e.reason
            ws.close(e.code, e.reason)
        except TimeoutError:
            if not ws.close_sent:
                reason = "idle limit"
            ws.close(1001, "idle limit")
        except (EOFError, OSError):
            pass
        finally:
            # A Close before the end of the connection, whatever ended it.
            ws.close(1000, "session ended")
            self.ws_log("end", reason=repr(reason), stats=repr(ws.stats()))

    def ws_term(self):
        if not terminal_enabled():
            self.reply(404, {"error": "the terminal is off (DEMO_TERMINAL is not 1)", "path": self.route(),
                             **self.identity()})
            return
        with TERM_LOCK:
            busy = TERM_SESSIONS[0] >= MAX_TERM_SESSIONS
            if not busy:
                TERM_SESSIONS[0] += 1
        if busy:
            self.reply(503, {"error": "busy: at most %d terminal sessions" % MAX_TERM_SESSIONS})
            return
        try:
            accept = self.ws_check()
            if accept is None:
                return
            marker = os.urandom(8).hex()
            try:
                pid, master = spawn_shell(80, 24, marker)
            except OSError as e:
                self.reply(500, {"error": "cannot start a terminal: %s" % e})
                return
            # The shell runs: until the session owns it, any failure (the
            # client gone before the 101 is written) ends it here.
            try:
                self.ws_switch(accept)
                ws = WebSocket(self.rfile, self.connection, setting("DEMO_WS_MAX_MESSAGE_BYTES"))
                session = TermSession(ws, self.connection, pid, master, marker)
            except BaseException as e:
                self.close_connection = True
                status, killed = end_shell(pid, master, marker, 0)
                if not isinstance(e, OSError):
                    raise
                self.ws_log("aborted", pid=pid, reason=repr("before the session started: %s" % e),
                            shell=repr("%s; killed %d left behind" % (status, killed)))
                return
            self.ws_log("start", pid=pid)
            reason = session.run()
            self.ws_log("end", reason=repr(reason), stats=repr(ws.stats()))
        finally:
            with TERM_LOCK:
                TERM_SESSIONS[0] -= 1

    def log_message(self, fmt, *args):
        sys.stderr.write("%s %s\n" % (self.address_string(), fmt % args))


class DemoServer(ThreadingHTTPServer):
    """The agent on one port; `service` names the listener in answers."""

    def __init__(self, address, service=""):
        super().__init__(address, Handler)
        self.service = service
        self.max_streams = setting("DEMO_MAX_STREAMS")
        self.streams = threading.BoundedSemaphore(self.max_streams)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()
    port2 = os.environ.get("DEMO_PORT2", "")
    try:
        for name in SETTINGS:
            setting(name)
        terminal_enabled()
        if port2 and not (re.fullmatch(r"[0-9]{1,5}", port2) and 1 <= int(port2) <= 65535):
            raise ValueError("DEMO_PORT2 must be a port 1..65535, got %r" % port2)
    except ValueError as e:
        sys.stderr.write("error: %s\n" % e)
        sys.exit(2)
    servers = [DemoServer((args.host, args.port), os.environ.get("DEMO_SERVICE", ""))]
    if port2:
        servers.append(DemoServer((args.host, int(port2)), os.environ.get("DEMO_SERVICE2", "")))
    for httpd in servers:
        host, port = httpd.server_address[:2]
        sys.stderr.write("%s listening on %s:%d (service %r)\n" % (SERVICE, host, port, httpd.service))
    for httpd in servers[1:]:
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
    servers[0].serve_forever()


if __name__ == "__main__":
    main()
