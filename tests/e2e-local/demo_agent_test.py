#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for the demo agent (examples/demo-agent/server.py), standard
library only, no network access needed: the agent runs on loopback ports
in this process (and once as a program).

The end-to-end tests read a policy denial from the agent's /blocked and
/zen answers. These tests pin that only the sandbox's refusal (EACCES on
connect, which the pinned OpenShell supervisor returns for a destination
its policy does not allow) counts as a denial, and that a refused
connection, a timeout or a name that does not resolve is reported as what
it is. The sandbox's EACCES is simulated by failing the agent's connect
for one port.

The routing checks read which agent answered (DEMO_SANDBOX, the listener's
service and port) and the request target it received from the answers of
/ and of unknown routes. These tests pin that all are reported, the target
byte for byte (dot segments, query and percent-encoding as sent), and that
a second listener (DEMO_PORT2) reports its own service and port. The
header checks read /headers, which these tests pin to report every header
line as received, repeated ones and unusual names included, in order.

The transport checks (streams, long calls, large bodies, WebSocket
sessions, terminals) rely on the agent's routes for them. These tests pin:

  - framing: every answer, errors included, is framed by Content-Length or
    chunked transfer coding (never by closing the connection) and says
    Connection: close;
  - /sse sends each event when it is made (not all at the end), in order,
    with the agent's monotonic time; /slow answers after the time asked,
    and with a heartbeat starts at once and sends newlines meanwhile;
  - /upload hashes Content-Length and chunked bodies; a short read (the
    connection ends or is reset early, a chunked body without its last
    chunk), a stalled body or a hash that differs from x-vos-body-sha256
    is never reported complete, and /uploads keeps the last 64 uploads,
    complete or not; /echo answers 400 to a short body instead of hashing
    it; a body over the limit is refused before it is read;
  - /download sends the documented pattern (byte k is k mod 251);
  - a stream slot is free again at once when its caller goes away (a FIN
    or a reset while /slow or /sse waits), and when a caller does not
    read an answer for DEMO_SEND_STALL_SECS;
  - /ws/echo: the RFC 6455 handshake and its refusals, text, binary,
    fragmented and 1 MiB messages, ping and pong, the Close handshake from
    either side, a Close before the end of the connection when the client
    just disconnects, protocol errors (an unmasked frame: 1002; a message
    over the limit: 1009), every Close code a peer may send (1012 to 1014
    included), and the hello message's identity;
  - /ws/term is 404 unless DEMO_TERMINAL=1;
  - /ws/term: bash on a pty in the terminal protocol: input and output,
    resize (stty size), at most 2 sessions, and every way a session ends
    (exit, also while a job holds the terminal; the client's Close, also
    while the terminal takes no input; the client's disconnect; the idle
    and time limits, also while the client reads nothing; too much input
    the terminal does not take) sends a Close (or, to a client that does
    not read, ends the connection) and leaves no shell and no process of
    the session behind: neither one that ignores SIGHUP, left the shell's
    session or dropped the session's marker; a client gone before the
    101 leaves no shell and frees its slot.

Usage: python3 tests/e2e-local/demo_agent_test.py
"""

import base64
import contextlib
import errno
import hashlib
import http.client
import importlib.util
import io
import json
import os
import re
import socket
import struct
import subprocess
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

AGENT = Path(__file__).resolve().parents[2] / "examples" / "demo-agent" / "server.py"


def load_agent():
    spec = importlib.util.spec_from_file_location("demo_agent", AGENT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


agent = load_agent()
# Never route the tests' own requests or the agent's through a proxy.
NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))
for var in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"):
    os.environ.pop(var, None)


def free_port():
    """A port on 127.0.0.1 that nothing listens on."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@contextlib.contextmanager
def refused_port():
    """A port on 127.0.0.1 that refuses connections for the block: bound
    but not listening, so no server started meanwhile (an AgentServer on
    port 0, say) can be given it."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        yield s.getsockname()[1]


@contextlib.contextmanager
def environment(**values):
    """Sets environment variables for the block, then restores them."""
    old = {k: os.environ.get(k) for k in values}
    os.environ.update({k: str(v) for k, v in values.items()})
    try:
        yield
    finally:
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def wait_for(condition, timeout=10, what="condition"):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = condition()
        if value:
            return value
        time.sleep(0.05)
    raise AssertionError("timed out waiting for %s" % what)


def alive(pid):
    """True while the process exists and is not a zombie."""
    try:
        with open("/proc/%d/stat" % pid) as f:
            return f.read().rsplit(")", 1)[1].split()[0] != "Z"
    except FileNotFoundError:
        return False


def marker_of(pid):
    """The terminal session marker in the environment of a session's shell
    (once it has started)."""
    def marker():
        with open("/proc/%d/environ" % pid, "rb") as f:
            for entry in f.read().split(b"\0"):
                if entry.startswith(agent.TERM_MARKER.encode() + b"="):
                    return entry.split(b"=", 1)[1].decode()
        return None

    return wait_for(marker, what="%s in the environment of %d" % (agent.TERM_MARKER, pid))


def live_processes(match):
    """PIDs of live processes (not zombies) for which match(argv, environ)
    holds."""
    pids = []
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            with open("/proc/%s/cmdline" % name, "rb") as f:
                argv = f.read().split(b"\0")[:-1]
            with open("/proc/%s/environ" % name, "rb") as f:
                environ = f.read()
        except OSError:
            continue
        if alive(int(name)) and match(argv, environ):
            pids.append(int(name))
    return pids


TERM_UPGRADE = (b"GET /ws/term HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")


class Silent:
    """A listener that accepts connections and never answers."""

    def __init__(self):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]

    def close(self):
        self.sock.close()


class DeniedPort:
    """Fails connects to one port with EACCES, as the sandbox's mediated
    connect does for a destination the policy denies."""

    def __init__(self, port):
        self.port = port
        self.real = socket.create_connection

    def __enter__(self):
        def create_connection(address, *args, **kwargs):
            if address[1] == self.port:
                raise PermissionError(errno.EACCES, "Permission denied")
            return self.real(address, *args, **kwargs)

        socket.create_connection = create_connection
        return self

    def __exit__(self, *exc):
        socket.create_connection = self.real


class AgentServer:
    """The agent on an ephemeral port, in a thread. What it writes to
    stderr meanwhile (request and session logs) is kept in `log`."""

    def __init__(self, service=""):
        self.service = service
        self.stderr = io.StringIO()

    def __enter__(self):
        self.redirect = contextlib.redirect_stderr(self.stderr)
        self.redirect.__enter__()
        self.httpd = agent.DemoServer(("127.0.0.1", 0), self.service)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        return self

    @property
    def log(self):
        return self.stderr.getvalue()

    def get(self, path):
        url = "http://127.0.0.1:%d%s" % (self.port, path)
        try:
            with NO_PROXY.open(url, timeout=30) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as e:
            with e:
                return e.code, json.loads(e.read())

    def raw(self, method, target, body=None, headers=None):
        """Sends `target` as the request target unchanged (no
        normalization); returns the status and the JSON answer."""
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        try:
            if body is None and method == "POST":
                body = b""
            conn.request(method, target, body=body, headers=headers or {})
            resp = conn.getresponse()
            return resp.status, json.loads(resp.read())
        finally:
            conn.close()

    def exchange(self, data, half_close=True, timeout=30):
        """Sends raw bytes, optionally ends the sending side, and returns
        everything the agent sent until it closed the connection."""
        with socket.create_connection(("127.0.0.1", self.port), timeout=timeout) as s:
            s.sendall(data)
            if half_close:
                s.shutdown(socket.SHUT_WR)
            out = b""
            while True:
                piece = s.recv(65536)
                if not piece:
                    return out
                out += piece

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.redirect.__exit__(*exc)


def framed(test, raw):
    """(status, headers, body) of a complete answer; fails unless its body
    is framed by Content-Length or chunked coding and nothing follows."""
    head, sep, rest = raw.partition(b"\r\n\r\n")
    test.assertTrue(sep, "no end of header: %r" % raw[:200])
    lines = head.split(b"\r\n")
    match = re.fullmatch(rb"HTTP/1\.1 ([0-9]{3}) .*", lines[0])
    test.assertIsNotNone(match, lines[0])
    status = int(match.group(1))
    headers = {}
    for line in lines[1:]:
        name, _, value = line.partition(b":")
        headers.setdefault(name.strip().lower().decode(), []).append(value.strip().decode())
    te, cl = headers.get("transfer-encoding"), headers.get("content-length")
    test.assertTrue(te or cl, "close-delimited answer (%d): %r" % (status, head))
    test.assertFalse(te and cl, "both Content-Length and Transfer-Encoding")
    if cl:
        test.assertEqual(len(cl), 1)
        test.assertEqual(len(rest), int(cl[0]), "body length differs from Content-Length")
        return status, headers, rest
    test.assertEqual(te, ["chunked"])
    body = b""
    while True:
        line, _, rest = rest.partition(b"\r\n")
        size = int(line, 16)
        if size == 0:
            test.assertEqual(rest, b"\r\n", "no end of chunked body, or data after it")
            return status, headers, body
        body += rest[:size]
        test.assertEqual(rest[size:size + 2], b"\r\n")
        rest = rest[size + 2:]


class ChunkReader:
    """Reads a chunked answer piece by piece, noting when each arrived."""

    def __init__(self, port, target, timeout=30):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        self.sock.sendall(b"GET %s HTTP/1.1\r\nHost: agent\r\n\r\n" % target.encode())
        self.file = self.sock.makefile("rb")
        self.status = int(self.file.readline().split()[1])
        self.headers = {}
        while True:
            line = self.file.readline()
            if line in (b"\r\n", b""):
                break
            name, _, value = line.decode().partition(":")
            self.headers[name.strip().lower()] = value.strip()
        self.head_at = time.monotonic()

    def chunk(self):
        """(data, arrival time), or (None, time) after the last chunk."""
        size = int(self.file.readline(), 16)
        if size == 0:
            assert self.file.readline() == b"\r\n"
            return None, time.monotonic()
        data = self.file.read(size)
        arrived = time.monotonic()
        assert self.file.read(2) == b"\r\n"
        return data, arrived

    def close(self):
        self.file.close()
        self.sock.close()


def download_sha256(n):
    return hashlib.sha256((bytes(range(251)) * (n // 251 + 1))[:n]).hexdigest()


class WsClient:
    """A minimal RFC 6455 client: masks its frames, reads unmasked ones."""

    def __init__(self, port, path, key=None, extra=b"", version=b"13"):
        self.key = key or base64.b64encode(os.urandom(16))
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=15)
        self.sock.sendall(b"GET " + path.encode() + b" HTTP/1.1\r\nHost: agent\r\nUpgrade: websocket\r\n"
                          b"Connection: Upgrade\r\nSec-WebSocket-Key: " + self.key +
                          b"\r\nSec-WebSocket-Version: " + version + b"\r\n" + extra + b"\r\n")
        self.file = self.sock.makefile("rb")
        self.status = int(self.file.readline().split()[1])
        self.headers = {}
        while True:
            line = self.file.readline()
            if line in (b"\r\n", b""):
                break
            name, _, value = line.decode().partition(":")
            self.headers[name.strip().lower()] = value.strip()

    def send(self, opcode, payload, fin=True, mask=True):
        if isinstance(payload, str):
            payload = payload.encode()
        n = len(payload)
        b0 = (0x80 if fin else 0) | opcode
        mbit = 0x80 if mask else 0
        if n < 126:
            header = struct.pack("!BB", b0, mbit | n)
        elif n < 1 << 16:
            header = struct.pack("!BBH", b0, mbit | 126, n)
        else:
            header = struct.pack("!BBQ", b0, mbit | 127, n)
        if mask:
            key = os.urandom(4)
            payload = bytes(b ^ key[i % 4] for i, b in enumerate(payload)) if n < 4096 else \
                agent.WebSocket._unmask(payload, key)
            header += key
        self.sock.sendall(header + payload)

    def frame(self):
        """(fin, opcode, payload) of the next frame, or None at the end of
        the connection."""
        head = self.file.read(2)
        if len(head) < 2:
            return None
        b0, b1 = head
        assert not b1 & 0x80, "the agent masked a frame"
        n = b1 & 0x7F
        if n == 126:
            n = struct.unpack("!H", self.file.read(2))[0]
        elif n == 127:
            n = struct.unpack("!Q", self.file.read(8))[0]
        payload = self.file.read(n)
        assert len(payload) == n, "frame cut short"
        return bool(b0 & 0x80), b0 & 0x0F, payload

    def close_code(self, payload):
        return struct.unpack("!H", payload[:2])[0], payload[2:].decode()

    def close(self, code=1000):
        self.send(0x8, struct.pack("!H", code))

    def shut(self):
        self.file.close()
        self.sock.close()


class Classify(unittest.TestCase):
    def failure_of(self, url, timeout=2):
        try:
            agent.fetch(url, timeout=timeout)
        except OSError as e:
            return agent.classify(e)
        raise AssertionError("%s did not fail" % url)

    def test_eacces_is_the_only_denial(self):
        port = free_port()
        with DeniedPort(port):
            r = self.failure_of("http://127.0.0.1:%d/" % port)
        self.assertEqual((r["denied"], r["failure"], r["errno"]), (True, "policy_denied", errno.EACCES))

    def test_refused_is_not_a_denial(self):
        with refused_port() as port:
            r = self.failure_of("http://127.0.0.1:%d/" % port)
        self.assertEqual((r["denied"], r["failure"]), (False, "refused"))

    def test_timeout_is_not_a_denial(self):
        silent = Silent()
        try:
            r = self.failure_of("http://127.0.0.1:%d/" % silent.port, timeout=0.5)
        finally:
            silent.close()
        self.assertEqual((r["denied"], r["failure"]), (False, "timeout"))

    def test_dns_failure_is_not_a_denial(self):
        r = self.failure_of("http://vopenshell-test.invalid/")
        self.assertEqual((r["denied"], r["failure"]), (False, "dns"))


class Routes(unittest.TestCase):
    def tearDown(self):
        os.environ.pop("DEMO_BLOCKED_URL", None)

    def test_blocked_reports_a_denial(self):
        with refused_port() as port, DeniedPort(port), AgentServer() as srv:
            os.environ["DEMO_BLOCKED_URL"] = "http://127.0.0.1:%d/" % port
            status, body = srv.get("/blocked")
        self.assertEqual(status, 200)
        self.assertEqual((body["denied"], body["failure"], body["errno"]), (True, "policy_denied", 13))

    def test_blocked_does_not_report_a_refused_connection_as_denied(self):
        with refused_port() as port, AgentServer() as srv:
            os.environ["DEMO_BLOCKED_URL"] = "http://127.0.0.1:%d/" % port
            status, body = srv.get("/blocked")
        self.assertEqual(status, 502)
        self.assertEqual((body["denied"], body["failure"]), (False, "refused"))

    def test_blocked_does_not_report_a_dns_failure_as_denied(self):
        os.environ["DEMO_BLOCKED_URL"] = "http://vopenshell-test.invalid/"
        with AgentServer() as srv:
            status, body = srv.get("/blocked")
        self.assertEqual(status, 502)
        self.assertEqual((body["denied"], body["failure"]), (False, "dns"))

    def test_blocked_reports_egress_that_succeeded(self):
        with AgentServer() as upstream, AgentServer() as srv:
            os.environ["DEMO_BLOCKED_URL"] = "http://127.0.0.1:%d/healthz" % upstream.port
            status, body = srv.get("/blocked")
        self.assertEqual(status, 200)
        self.assertEqual((body["denied"], body["unexpected"], body["status"]), (False, "egress succeeded", 200))


class Identity(unittest.TestCase):
    def setUp(self):
        os.environ["DEMO_SANDBOX"] = "sandbox-x"

    def tearDown(self):
        os.environ.pop("DEMO_SANDBOX", None)

    def test_root_reports_the_sandbox_and_the_query(self):
        with AgentServer() as srv:
            status, body = srv.raw("GET", "/?from=e2e&q=a%2Fb")
        self.assertEqual(status, 200)
        self.assertEqual((body["sandbox"], body["target"]), ("sandbox-x", "/?from=e2e&q=a%2Fb"))
        self.assertEqual((body["service"], body["port"], body["agent"]), ("", srv.port, agent.SERVICE))

    def test_unknown_route_reports_the_sandbox_and_the_raw_target(self):
        with AgentServer() as srv:
            status, body = srv.raw("GET", "/../sandbox-y/")
        self.assertEqual(status, 404)
        self.assertEqual((body["sandbox"], body["target"]), ("sandbox-x", "/../sandbox-y/"))

    def test_unknown_post_route_reports_the_sandbox_and_the_raw_target(self):
        with AgentServer() as srv:
            status, body = srv.raw("POST", "/../sandbox-y/echo?x=1")
        self.assertEqual(status, 404)
        self.assertEqual((body["sandbox"], body["target"]), ("sandbox-x", "/../sandbox-y/echo?x=1"))

    def test_headers_reports_every_header_line_in_order(self):
        sent = [("X-Vos-Caller", "verified"), ("x_vos_caller", "forged"), ("Origin", "https://o.example"),
                ("X-Vos-Caller", "again")]
        with AgentServer() as srv:
            conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=30)
            try:
                conn.putrequest("GET", "/headers?x=1", skip_host=True, skip_accept_encoding=True)
                conn.putheader("Host", "agent.test")
                for name, value in sent:
                    conn.putheader(name, value)
                conn.endheaders()
                resp = conn.getresponse()
                status, body = resp.status, json.loads(resp.read())
            finally:
                conn.close()
        self.assertEqual(status, 200)
        self.assertEqual(body["headers"], [["Host", "agent.test"]] + [list(h) for h in sent])
        self.assertEqual((body["sandbox"], body["target"]), ("sandbox-x", "/headers?x=1"))

    def test_sandbox_is_null_without_demo_sandbox(self):
        os.environ.pop("DEMO_SANDBOX", None)
        with AgentServer() as srv:
            status, body = srv.raw("GET", "/")
        self.assertEqual(status, 200)
        self.assertEqual((body["sandbox"], body["target"]), (None, "/"))

    def test_each_listener_reports_its_service_and_port(self):
        with AgentServer() as main, AgentServer("admin") as admin:
            _, a = main.raw("GET", "/")
            _, b = admin.raw("GET", "/x")
        self.assertEqual((a["service"], a["port"]), ("", main.port))
        self.assertEqual((b["service"], b["port"], b["target"]), ("admin", admin.port, "/x"))

    def test_the_program_starts_a_second_listener_with_demo_port2(self):
        p1, p2 = free_port(), free_port()
        env = dict(os.environ, DEMO_PORT2=str(p2), DEMO_SERVICE="", DEMO_SERVICE2="admin", PYTHONDONTWRITEBYTECODE="1")
        proc = subprocess.Popen([sys.executable, "-I", str(AGENT), "--host", "127.0.0.1", "--port", str(p1)],
                                env=env, stderr=subprocess.PIPE, text=True)
        try:
            lines = [proc.stderr.readline(), proc.stderr.readline()]
            self.assertIn("listening on 127.0.0.1:%d (service '')" % p1, lines[0])
            self.assertIn("listening on 127.0.0.1:%d (service 'admin')" % p2, lines[1])
            for port, service in ((p1, ""), (p2, "admin")):
                with NO_PROXY.open("http://127.0.0.1:%d/" % port, timeout=10) as resp:
                    body = json.loads(resp.read())
                self.assertEqual((body["service"], body["port"], body["sandbox"]), (service, port, "sandbox-x"))
        finally:
            proc.kill()
            proc.wait()
            proc.stderr.close()

    def test_the_program_refuses_settings_out_of_range(self):
        for name, value in (("DEMO_PORT2", "70000"), ("DEMO_MAX_STREAMS", "0"), ("DEMO_TERM_IDLE_SECS", "1x"),
                            ("DEMO_MAX_SLOW_SECS", "99999999"), ("DEMO_SEND_STALL_SECS", "0"),
                            ("DEMO_TERMINAL", "yes"), ("DEMO_TERMINAL", "2")):
            env = dict(os.environ, **{name: value})
            r = subprocess.run([sys.executable, "-I", str(AGENT), "--port", str(free_port())], env=env,
                               capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 2, name)
            self.assertIn(name, r.stderr)


class Framing(unittest.TestCase):
    def test_every_answer_is_framed_and_closes_the_connection(self):
        requests = [
            b"GET / HTTP/1.1\r\nHost: a\r\n\r\n",
            b"GET /healthz HTTP/1.1\r\nHost: a\r\n\r\n",
            b"GET /nosuch HTTP/1.1\r\nHost: a\r\n\r\n",
            b"GET /uploads HTTP/1.1\r\nHost: a\r\n\r\n",
            b"GET /sse?n=2&interval_ms=0 HTTP/1.1\r\nHost: a\r\n\r\n",
            b"GET /sse?n=0 HTTP/1.1\r\nHost: a\r\n\r\n",
            b"GET /sse?n=1&n=2 HTTP/1.1\r\nHost: a\r\n\r\n",
            b"GET /slow?seconds=0 HTTP/1.1\r\nHost: a\r\n\r\n",
            b"GET /slow?seconds=0.2&heartbeat=0.05 HTTP/1.1\r\nHost: a\r\n\r\n",
            b"GET /download?bytes=100000 HTTP/1.1\r\nHost: a\r\n\r\n",
            b"GET /download HTTP/1.1\r\nHost: a\r\n\r\n",
            b"GET /ws/echo HTTP/1.1\r\nHost: a\r\n\r\n",
            b"GET /ws/term HTTP/1.1\r\nHost: a\r\n\r\n",
            b"POST /echo HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\nabc",
            b"POST /echo HTTP/1.1\r\nHost: a\r\nContent-Length: 2000000\r\n\r\n",
            b"POST /upload HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
            b"POST /upload HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n\r\n",
            b"POST /relay HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n",
            b"PUT / HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n",
            b"GET /sse HTTP/1.0\r\n\r\n",
            b"GET /\r\n",
            b"BROKEN\r\n\r\n",
            b"GET / HTTP/1.1 x\r\n\r\n",
            b"GET / FOO/1.1\r\n\r\n",
        ]
        with AgentServer() as srv:
            for request in requests:
                with self.subTest(request=request[:40]):
                    # Without a half-close: /slow and /sse take the end of
                    # the caller's side for the caller leaving.
                    status, headers, _ = framed(self, srv.exchange(request, half_close=False))
                    self.assertEqual(headers.get("connection"), ["close"])
                    self.assertGreaterEqual(status, 200)


class Streams(unittest.TestCase):
    def test_sse_sends_each_event_when_it_is_made(self):
        with AgentServer() as srv:
            r = ChunkReader(srv.port, "/sse?n=4&interval_ms=300&id=s1")
            try:
                self.assertEqual((r.status, r.headers["content-type"], r.headers["transfer-encoding"]),
                                 (200, "text/event-stream", "chunked"))
                events = []
                while True:
                    data, at = r.chunk()
                    if data is None:
                        break
                    fields = dict(line.split(": ", 1) for line in data.decode().strip().split("\n"))
                    events.append((fields, at))
            finally:
                r.close()
        ticks = [(json.loads(f["data"]), at) for f, at in events if f["event"] == "tick"]
        self.assertEqual([t["seq"] for t, _ in ticks], [1, 2, 3, 4])
        self.assertEqual([f["id"] for f, _ in events if f["event"] == "tick"], ["1", "2", "3", "4"])
        self.assertTrue(all(t["id"] == "s1" and t["n"] == 4 for t, _ in ticks))
        # Sent when made: the first right away, then one per interval.
        self.assertLess(ticks[0][1] - r.head_at, 0.25)
        for (a, at_a), (b, at_b) in zip(ticks, ticks[1:]):
            self.assertGreaterEqual(at_b - at_a, 0.2)
            self.assertGreaterEqual(b["mono_ms"] - a["mono_ms"], 280)
        self.assertEqual(events[-1][0]["event"], "end")
        self.assertEqual(json.loads(events[-1][0]["data"])["events"], 4)

    def test_sse_refuses_bad_parameters(self):
        with AgentServer() as srv, environment(DEMO_MAX_SLOW_SECS="1"):
            for target in ("/sse?n=0", "/sse?n=10001", "/sse?interval_ms=60001", "/sse?n=x",
                           "/sse?n=3&interval_ms=600", "/sse?id=" + "x" * 129):
                with self.subTest(target=target):
                    self.assertEqual(srv.raw("GET", target)[0], 400)

    def test_slow_answers_after_the_time_asked(self):
        with AgentServer() as srv:
            started = time.monotonic()
            status, body = srv.raw("GET", "/slow?seconds=0.6&id=w1", headers={"x-vos-caller": "Zm9v"})
            took = time.monotonic() - started
        self.assertEqual(status, 200)
        self.assertGreaterEqual(took, 0.6)
        self.assertGreaterEqual(body["elapsed"], 0.6)
        self.assertEqual((body["id"], body["heartbeats"], body["caller"]), ("w1", 0, "Zm9v"))

    def test_slow_with_heartbeat_starts_at_once_and_sends_newlines(self):
        with AgentServer() as srv:
            r = ChunkReader(srv.port, "/slow?seconds=1&heartbeat=0.2&id=w2")
            try:
                pieces = []
                while True:
                    data, at = r.chunk()
                    if data is None:
                        break
                    pieces.append((data, at))
            finally:
                r.close()
        beats = [at for data, at in pieces if data == b"\n"]
        self.assertEqual(len(beats), 4)
        self.assertLess(beats[0] - r.head_at, 0.35)
        body = json.loads(b"".join(data for data, _ in pieces))
        self.assertEqual((body["heartbeats"], body["id"]), (4, "w2"))
        self.assertGreaterEqual(body["elapsed"], 1)

    def test_slow_refuses_more_than_its_limit(self):
        with AgentServer() as srv, environment(DEMO_MAX_SLOW_SECS="2"):
            self.assertEqual(srv.raw("GET", "/slow?seconds=2.5")[0], 400)
            self.assertEqual(srv.raw("GET", "/slow?seconds=1&heartbeat=0.01")[0], 400)
            self.assertEqual(srv.raw("GET", "/slow?seconds=-1")[0], 400)

    def test_download_sends_the_documented_pattern(self):
        with AgentServer() as srv:
            for n in (0, 1, 250, 251, 65536, 1_000_003):
                with self.subTest(n=n):
                    status, headers, body = framed(self, srv.exchange(
                        b"GET /download?bytes=%d&id=d HTTP/1.1\r\nHost: a\r\n\r\n" % n))
                    self.assertEqual(status, 200)
                    self.assertEqual(headers["transfer-encoding"], ["chunked"])
                    self.assertEqual((len(body), hashlib.sha256(body).hexdigest()), (n, download_sha256(n)))
            with environment(DEMO_MAX_DOWNLOAD_BYTES="100"):
                self.assertEqual(srv.raw("GET", "/download?bytes=101")[0], 400)

    def test_a_listener_answers_503_when_its_stream_slots_are_taken(self):
        with environment(DEMO_MAX_STREAMS="1"), AgentServer() as srv:
            r = ChunkReader(srv.port, "/slow?seconds=1&heartbeat=0.5")
            try:
                status, body = srv.raw("GET", "/sse?n=1")
                self.assertEqual((status, body["max_streams"]), (503, 1))
            finally:
                r.close()

    def test_a_caller_that_goes_away_frees_its_slot_at_once(self):
        with environment(DEMO_MAX_STREAMS="1"), AgentServer() as srv:
            for target, leave in (("/slow?seconds=60", "fin"), ("/slow?seconds=60", "reset"),
                                  ("/slow?seconds=60&heartbeat=20", "fin"), ("/sse?n=3&interval_ms=60000", "reset")):
                with self.subTest(target=target, leave=leave):
                    s = socket.create_connection(("127.0.0.1", srv.port), timeout=10)
                    try:
                        s.sendall(b"GET %s HTTP/1.1\r\nHost: a\r\n\r\n" % target.encode())
                        # Wait for the request to hold the slot without
                        # asking for it: a probe sent before the request
                        # took it would take the slot itself, for a
                        # moment, and the request would get 503.
                        wait_for(lambda: srv.httpd.streams._value == 0, what="the slot taken")
                        self.assertEqual(srv.raw("GET", "/slow?seconds=0")[0], 503)
                        if leave == "fin":
                            # OpenShell's relay half-closes the agent's
                            # connection when the caller's side ends.
                            s.shutdown(socket.SHUT_WR)
                        else:
                            s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                        left = time.monotonic()
                    finally:
                        s.close()
                    wait_for(lambda: srv.raw("GET", "/slow?seconds=0")[0] == 200, timeout=5, what="the slot freed")
                    self.assertLess(time.monotonic() - left, 3)
            self.assertEqual(srv.log.count("answer aborted, the caller went away"), 4)

    def test_an_answer_the_caller_does_not_read_is_aborted(self):
        with environment(DEMO_MAX_STREAMS="1", DEMO_SEND_STALL_SECS="1"), AgentServer() as srv:
            s = socket.socket()
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            s.settimeout(10)
            s.connect(("127.0.0.1", srv.port))
            try:
                s.sendall(b"GET /download?bytes=1000000000 HTTP/1.1\r\nHost: a\r\n\r\n")
                wait_for(lambda: "GET /download: answer aborted" in srv.log, timeout=30, what="the stalled answer's end")
                self.assertEqual(srv.raw("GET", "/slow?seconds=0")[0], 200)
            finally:
                s.close()


class Uploads(unittest.TestCase):
    def last_upload(self, srv):
        return srv.raw("GET", "/uploads")[1]["uploads"][-1]

    def test_upload_hashes_content_length_and_chunked_bodies(self):
        data = os.urandom(5 * 1024 * 1024 + 7)
        digest = hashlib.sha256(data).hexdigest()
        with AgentServer() as srv:
            status, body = srv.raw("POST", "/upload?id=u1", body=data)
            self.assertEqual(status, 200)
            self.assertEqual((body["length"], body["sha256"], body["complete"], body["outcome"], body["id"]),
                             (len(data), digest, True, "complete", "u1"))
            self.assertIsNone(body["matches_endpoint_hash"])

            def pieces():
                for i in range(0, len(data), 300_000):
                    yield data[i:i + 300_000]

            # http.client sends an iterable in chunks.
            status, body = srv.raw("POST", "/upload?id=u2", body=pieces())
            self.assertEqual((status, body["sha256"], body["complete"]), (200, digest, True))
            entry = self.last_upload(srv)
            self.assertEqual((entry["id"], entry["chunked"], entry["declared_length"], entry["length"]),
                             ("u2", True, None, len(data)))

    def test_upload_compares_the_endpoint_hash(self):
        data = b"x" * 70000
        digest = hashlib.sha256(data).hexdigest()
        with AgentServer() as srv:
            status, body = srv.raw("POST", "/upload?id=h1", body=data, headers={"x-vos-body-sha256": digest})
            self.assertEqual((status, body["complete"], body["matches_endpoint_hash"]), (200, True, True))
            wrong = hashlib.sha256(b"other").hexdigest()
            status, body = srv.raw("POST", "/upload?id=h2", body=data, headers={"x-vos-body-sha256": wrong})
            self.assertEqual((status, body["complete"], body["matches_endpoint_hash"], body["outcome"]),
                             (400, False, False, "hash_mismatch"))
            entry = self.last_upload(srv)
            self.assertEqual((entry["id"], entry["complete"], entry["endpoint_sha256"], entry["sha256"]),
                             ("h2", False, wrong, digest))

    def test_a_short_read_is_never_complete(self):
        with AgentServer() as srv:
            # The connection ends after 600 of 1000 declared bytes.
            status, _, body = framed(self, srv.exchange(
                b"POST /upload?id=s1 HTTP/1.1\r\nHost: a\r\nContent-Length: 1000\r\n\r\n" + b"y" * 600))
            answer = json.loads(body)
            self.assertEqual((status, answer["aborted"], answer["outcome"], answer["received"]),
                             (400, True, "short_read", 600))
            entry = self.last_upload(srv)
            self.assertEqual((entry["id"], entry["complete"], entry["outcome"], entry["length"],
                              entry["declared_length"]), ("s1", False, "short_read", 600, 1000))
            # A chunked body without its last chunk.
            status, _, body = framed(self, srv.exchange(
                b"POST /upload?id=s2 HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nabcd\r\n"))
            self.assertEqual((status, json.loads(body)["outcome"]), (400, "short_read"))
            self.assertEqual((self.last_upload(srv)["id"], self.last_upload(srv)["complete"]), ("s2", False))
            # A chunked body cut after a chunk's data, before or inside
            # its CRLF.
            for cut in (b"5\r\nhello", b"5\r\nhello\r"):
                status, _, body = framed(self, srv.exchange(
                    b"POST /upload?id=s4 HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n" + cut))
                self.assertEqual((status, json.loads(body)["outcome"]), (400, "short_read"))
                self.assertEqual(self.last_upload(srv)["outcome"], "short_read")
            # A broken chunk.
            status, _, body = framed(self, srv.exchange(
                b"POST /upload?id=s3 HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nabcdXY0\r\n\r\n"))
            self.assertEqual((status, json.loads(body)["outcome"]), (400, "bad_chunk"))

    def test_a_reset_connection_is_never_complete(self):
        with AgentServer() as srv:
            s = socket.create_connection(("127.0.0.1", srv.port))
            s.sendall(b"POST /upload?id=r1 HTTP/1.1\r\nHost: a\r\nContent-Length: 100000\r\n\r\n" + b"z" * 5000)
            time.sleep(0.2)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            s.close()
            entry = wait_for(lambda: next((u for u in srv.raw("GET", "/uploads")[1]["uploads"]
                                           if u["id"] == "r1"), None), what="the upload's record")
        self.assertFalse(entry["complete"])
        self.assertIn(entry["outcome"], ("connection_error", "short_read"))
        self.assertEqual(entry["length"], 5000)

    def test_a_stalled_body_is_aborted(self):
        with environment(DEMO_BODY_IDLE_SECS="1"), AgentServer() as srv:
            with socket.create_connection(("127.0.0.1", srv.port), timeout=10) as s:
                s.sendall(b"POST /upload?id=t1 HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\nabc")
                answer = s.makefile("rb").read()
            status, _, body = framed(self, answer)
            self.assertEqual((status, json.loads(body)["outcome"]), (400, "stalled"))
            entry = self.last_upload(srv)
            self.assertEqual((entry["outcome"], entry["length"], entry["complete"]), ("stalled", 3, False))

    def test_a_body_over_the_limit_is_refused_before_it_is_read(self):
        with environment(DEMO_MAX_UPLOAD_BYTES="1000"), AgentServer() as srv:
            # The declared length alone: no body byte is sent.
            status, _, body = framed(self, srv.exchange(
                b"POST /upload?id=b1 HTTP/1.1\r\nHost: a\r\nContent-Length: 1001\r\n\r\n", half_close=False))
            self.assertEqual((status, json.loads(body)["limit"]), (413, 1000))
            self.assertEqual((self.last_upload(srv)["outcome"], self.last_upload(srv)["length"]), ("too_large", 0))
            status, _ = srv.raw("POST", "/upload?id=b2", body=iter([b"a" * 600, b"b" * 600]))
            self.assertEqual(status, 413)
            self.assertEqual(self.last_upload(srv)["outcome"], "too_large")

    def test_upload_can_stop_reading_for_a_while(self):
        data = os.urandom(3 * 1024 * 1024)
        with AgentServer() as srv:
            started = time.monotonic()
            status, body = srv.raw("POST", "/upload?id=p1&pause_after=1048576&pause_secs=1.5", body=data)
            took = time.monotonic() - started
            self.assertEqual((status, body["complete"], body["length"], body["sha256"]),
                             (200, True, len(data), hashlib.sha256(data).hexdigest()))
            self.assertGreaterEqual(body["paused_ms"], 1500)
            self.assertGreaterEqual(took, 1.5)
            self.assertEqual(self.last_upload(srv)["paused_ms"], body["paused_ms"])
            # Without a pause: paused_ms is null.
            status, body = srv.raw("POST", "/upload?id=p2", body=b"abc")
            self.assertEqual((status, body["paused_ms"]), (200, None))
            # A pause out of range is refused before the body is read.
            for bad in ("pause_secs=-1", "pause_secs=99999", "pause_after=x&pause_secs=1"):
                status, _, answer = framed(self, srv.exchange(
                    b"POST /upload?id=p3&%s HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\nabc" % bad.encode()))
                self.assertEqual(status, 400, bad)

    def test_uploads_keeps_the_last_64(self):
        with AgentServer() as srv:
            for i in range(70):
                srv.raw("POST", "/upload?id=k%d" % i, body=b"%d" % i)
            status, body = srv.raw("GET", "/uploads")
        self.assertEqual(status, 200)
        ids = [u["id"] for u in body["uploads"] if (u["id"] or "").startswith("k")]
        self.assertEqual(len(body["uploads"]), 64)
        self.assertEqual(ids[-64:], ["k%d" % i for i in range(6, 70)])

    def test_echo_does_not_hash_a_short_body(self):
        with AgentServer() as srv:
            status, _, body = framed(self, srv.exchange(
                b"POST /echo HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\nabc"))
            self.assertEqual(status, 400)
            self.assertNotIn("sha256", json.loads(body))
            status, body = srv.raw("POST", "/echo", body=b"abc")
            self.assertEqual((status, body["length"], body["sha256"]),
                             (200, 3, hashlib.sha256(b"abc").hexdigest()))
            status, body = srv.raw("POST", "/echo", body=iter([b"ab", b"c"]))
            self.assertEqual((status, body["length"]), (200, 3))


class WebSocketEcho(unittest.TestCase):
    def test_handshake(self):
        with AgentServer() as srv:
            ws = WsClient(srv.port, "/ws/echo", key=b"dGhlIHNhbXBsZSBub25jZQ==")
            try:
                self.assertEqual(ws.status, 101)
                self.assertEqual(ws.headers["sec-websocket-accept"], "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
                self.assertEqual((ws.headers["upgrade"].lower(), ws.headers["connection"].lower()),
                                 ("websocket", "upgrade"))
                self.assertNotIn("sec-websocket-extensions", ws.headers)
            finally:
                ws.shut()
            refusals = [
                (b"GET /ws/echo HTTP/1.1\r\nHost: a\r\n\r\n", 400),
                (b"GET /ws/echo HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                 b"Sec-WebSocket-Version: 13\r\n\r\n", 400),
                (b"GET /ws/echo HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                 b"Sec-WebSocket-Key: c2hvcnQ=\r\nSec-WebSocket-Version: 13\r\n\r\n", 400),
                (b"GET /ws/echo HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                 b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 8\r\n\r\n", 426),
                (b"GET /ws/echo HTTP/1.1\r\nHost: a\r\nUpgrade: h2c\r\nConnection: Upgrade\r\n"
                 b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n", 400),
                (b"GET /ws/echo HTTP/1.0\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                 b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n", 400),
            ]
            for request, expected in refusals:
                with self.subTest(request=request):
                    status, _, _ = framed(self, srv.exchange(request))
                    self.assertEqual(status, expected)

    def test_echo_ping_and_close_from_the_client(self):
        with AgentServer() as srv:
            ws = WsClient(srv.port, "/ws/echo")
            try:
                ws.send(0x1, "héllo")
                self.assertEqual(ws.frame(), (True, 0x1, "héllo".encode()))
                big = os.urandom(1 << 20)
                ws.send(0x2, big)
                self.assertEqual(ws.frame(), (True, 0x2, big))
                ws.send(0x1, "frag", fin=False)
                ws.send(0x9, b"p1")
                ws.send(0x0, "mented")
                self.assertEqual(ws.frame(), (True, 0xA, b"p1"))
                self.assertEqual(ws.frame(), (True, 0x1, b"fragmented"))
                ws.close(1000)
                fin, opcode, payload = ws.frame()
                self.assertEqual((opcode, ws.close_code(payload)[0]), (0x8, 1000))
                self.assertIsNone(ws.frame())
            finally:
                ws.shut()
            wait_for(lambda: "ws /ws/echo end" in srv.log, what="the session's end")
        self.assertIn("reason='client sent Close 1000'", srv.log)
        self.assertIn("in 3 messages", srv.log)

    def test_close_from_the_agent_and_hello(self):
        with AgentServer("chat") as srv:
            ws = WsClient(srv.port, "/ws/echo?close_after=1&hello=1", extra=b"x-vos-caller: Y2FsbGVy\r\n")
            try:
                fin, opcode, payload = ws.frame()
                hello = json.loads(payload)
                self.assertEqual((opcode, hello["caller"], hello["service"], hello["port"], hello["route"]),
                                 (0x1, "Y2FsbGVy", "chat", srv.port, "/ws/echo"))
                ws.send(0x1, "one")
                self.assertEqual(ws.frame()[1:], (0x1, b"one"))
                fin, opcode, payload = ws.frame()
                self.assertEqual((opcode, ws.close_code(payload)), (0x8, (1000, "close_after reached")))
                ws.close(1000)
                self.assertIsNone(ws.frame())
            finally:
                ws.shut()
            wait_for(lambda: "ws /ws/echo end" in srv.log, what="the session's end")
        self.assertIn("caller=Y2FsbGVy", srv.log)
        self.assertIn("agent closed after 1 echoes", srv.log)

    def test_a_client_that_disconnects_still_gets_a_close(self):
        with AgentServer() as srv:
            ws = WsClient(srv.port, "/ws/echo")
            try:
                ws.sock.shutdown(socket.SHUT_WR)
                fin, opcode, payload = ws.frame()
                self.assertEqual(opcode, 0x8)
                self.assertIsNone(ws.frame())
            finally:
                ws.shut()

    def test_protocol_errors_close_the_session(self):
        with AgentServer() as srv, environment(DEMO_WS_MAX_MESSAGE_BYTES="1000"):
            for send, code in ((lambda ws: ws.send(0x1, "x", mask=False), 1002),
                               (lambda ws: ws.send(0x2, b"x" * 1001), 1009),
                               (lambda ws: ws.send(0x1, b"\xff\xfe"), 1007),
                               (lambda ws: ws.send(0x0, b"x"), 1002),
                               (lambda ws: ws.send(0x3, b"x"), 1002)):
                ws = WsClient(srv.port, "/ws/echo")
                try:
                    send(ws)
                    fin, opcode, payload = ws.frame()
                    self.assertEqual((opcode, ws.close_code(payload)[0]), (0x8, code))
                finally:
                    ws.shut()

    def test_every_close_code_a_peer_may_send_is_answered(self):
        with AgentServer() as srv:
            for code, answer in ((1001, 1001), (1012, 1012), (1013, 1013), (1014, 1014), (3000, 3000),
                                 (4999, 4999), (1004, 1002), (1005, 1002), (1006, 1002), (1015, 1002),
                                 (2999, 1002), (5000, 1002)):
                with self.subTest(code=code):
                    ws = WsClient(srv.port, "/ws/echo")
                    try:
                        ws.close(code)
                        fin, opcode, payload = ws.frame()
                        self.assertEqual((opcode, ws.close_code(payload)[0]), (0x8, answer))
                    finally:
                        ws.shut()

    def test_an_idle_session_is_closed(self):
        with AgentServer() as srv, environment(DEMO_WS_IDLE_SECS="1"):
            ws = WsClient(srv.port, "/ws/echo")
            try:
                fin, opcode, payload = ws.frame()
                self.assertEqual((opcode, ws.close_code(payload)), (0x8, (1001, "idle limit")))
            finally:
                ws.shut()


class TerminalOff(unittest.TestCase):
    def test_the_terminal_is_off_unless_demo_terminal_is_1(self):
        saved = os.environ.pop("DEMO_TERMINAL", None)
        try:
            with AgentServer() as srv:
                for value in (None, "0"):
                    with self.subTest(value=value), environment(**({} if value is None else {"DEMO_TERMINAL": value})):
                        status, _, body = framed(self, srv.exchange(TERM_UPGRADE, half_close=False))
                        self.assertEqual(status, 404)
                        self.assertIn("DEMO_TERMINAL", json.loads(body)["error"])
            self.assertNotIn("ws /ws/term", srv.log)
        finally:
            if saved is not None:
                os.environ["DEMO_TERMINAL"] = saved


class Terminal(unittest.TestCase):
    def setUp(self):
        on = environment(DEMO_TERMINAL="1")
        on.__enter__()
        self.addCleanup(on.__exit__, None, None, None)

    def read_until(self, ws, pattern, timeout=10):
        """Terminal output until `pattern` (a regex) matches it; fails on
        a Close or the end of the connection first."""
        out = b""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            frame = ws.frame()
            self.assertIsNotNone(frame, "connection ended; output so far: %r" % out)
            self.assertNotEqual(frame[1], 0x8, "closed: %r; output so far: %r" % (frame[2], out))
            if frame[1] == 0x2:
                out += frame[2]
                match = re.search(pattern, out)
                if match:
                    return match
        self.fail("no %r in %r" % (pattern, out))

    def shell_pid(self, srv):
        match = wait_for(lambda: re.search(r"ws /ws/term start: .* pid=(\d+)", srv.log), what="the session's start")
        return int(match.group(1))

    def wait_closed(self, ws):
        """The agent's Close (code, reason), skipping output before it."""
        while True:
            frame = ws.frame()
            self.assertIsNotNone(frame, "connection ended without a Close")
            if frame[1] == 0x8:
                return ws.close_code(frame[2])

    def test_input_output_and_resize(self):
        with AgentServer() as srv:
            ws = WsClient(srv.port, "/ws/term")
            try:
                self.assertEqual(ws.status, 101)
                pid = self.shell_pid(srv)
                ws.send(0x2, b"stty size; echo MARK$((6*7))\r")
                self.assertEqual(self.read_until(ws, rb"(\d+) (\d+)\r\n(?:.*\r\n)?MARK42").group(1, 2), (b"24", b"80"))
                ws.send(0x1, json.dumps({"type": "resize", "cols": 132, "rows": 40}))
                ws.send(0x1, "not json")
                ws.send(0x1, json.dumps({"type": "resize", "cols": 0, "rows": 40}))
                ws.send(0x2, b"stty size; echo DONE$((1+1))\r")
                self.assertEqual(self.read_until(ws, rb"(\d+) (\d+)\r\n(?:.*\r\n)?DONE2").group(1, 2), (b"40", b"132"))
                ws.send(0x2, b"exit\r")
                self.assertEqual(self.wait_closed(ws), (1000, "shell exited"))
                ws.close(1000)
                self.assertIsNone(ws.frame())
            finally:
                ws.shut()
            wait_for(lambda: "ws /ws/term end" in srv.log, what="the session's end")
        self.assertFalse(alive(pid))
        self.assertIn("shell exited; shell exited (wait status 0)", srv.log)
        self.assertNotIn("MARK", srv.log)

    def test_a_close_from_the_client_hangs_the_terminal_up(self):
        with AgentServer() as srv:
            ws = WsClient(srv.port, "/ws/term")
            try:
                pid = self.shell_pid(srv)
                ws.send(0x2, b"sleep 1000 & echo JOB=$!; sleep 1000\r")
                job = int(self.read_until(ws, rb"JOB=(\d+)").group(1))
                self.assertTrue(alive(job))
                ws.close(1000)
                self.assertEqual(self.wait_closed(ws)[0], 1000)
                self.assertIsNone(ws.frame())
            finally:
                ws.shut()
            wait_for(lambda: "ws /ws/term end" in srv.log, what="the session's end")
            wait_for(lambda: not alive(job), what="the background job's end")
        self.assertFalse(alive(pid))
        self.assertIn("client sent Close 1000", srv.log)

    def test_a_client_that_disconnects_ends_the_session(self):
        with AgentServer() as srv:
            ws = WsClient(srv.port, "/ws/term")
            try:
                pid = self.shell_pid(srv)
                ws.sock.shutdown(socket.SHUT_WR)
                self.assertEqual(self.wait_closed(ws), (1000, "session ended"))
            finally:
                ws.shut()
            wait_for(lambda: "ws /ws/term end" in srv.log, what="the session's end")
        self.assertFalse(alive(pid))

    def test_at_most_two_sessions_and_the_idle_limit(self):
        with AgentServer() as srv, environment(DEMO_TERM_IDLE_SECS="2"):
            first, second = WsClient(srv.port, "/ws/term"), WsClient(srv.port, "/ws/term")
            try:
                self.assertEqual((first.status, second.status), (101, 101))
                status, _, body = framed(self, srv.exchange(
                    b"GET /ws/term HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                    b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"))
                self.assertEqual(status, 503)
                for ws in (first, second):
                    self.assertEqual(self.wait_closed(ws), (1000, "idle limit (2 s)"))
                    ws.close(1000)
            finally:
                first.shut()
                second.shut()
            wait_for(lambda: srv.log.count("ws /ws/term end") == 2, what="both sessions' end")
            third = WsClient(srv.port, "/ws/term")
            try:
                self.assertEqual(third.status, 101)
            finally:
                third.shut()
            wait_for(lambda: srv.log.count("ws /ws/term end") == 3, what="the third session's end")
        self.assertEqual(srv.log.count("idle limit (2 s)"), 2)

    def test_a_client_gone_before_the_upgrade_is_answered_leaves_no_shell(self):
        real = agent.Handler.ws_switch

        def gone(handler, accept):
            raise ConnectionResetError(errno.ECONNRESET, "Connection reset by peer")

        with AgentServer() as srv:
            agent.Handler.ws_switch = gone
            try:
                for _ in range(3):
                    with socket.create_connection(("127.0.0.1", srv.port), timeout=10) as s:
                        s.sendall(TERM_UPGRADE)
                        self.assertEqual(s.recv(100), b"")
                wait_for(lambda: srv.log.count("ws /ws/term aborted") == 3, what="three aborted sessions")
            finally:
                agent.Handler.ws_switch = real
            pids = [int(p) for p in re.findall(r"ws /ws/term aborted: .* pid=(\d+)", srv.log)]
            self.assertEqual(len(pids), 3)
            self.assertFalse([p for p in pids if alive(p)])
            # Both session slots are free again.
            first, second = WsClient(srv.port, "/ws/term"), WsClient(srv.port, "/ws/term")
            try:
                self.assertEqual((first.status, second.status), (101, 101))
            finally:
                first.shut()
                second.shut()
            wait_for(lambda: srv.log.count("ws /ws/term end") == 2, what="both sessions' end")

    def test_the_limits_end_a_session_whose_client_reads_nothing(self):
        with AgentServer() as srv, environment(DEMO_TERM_IDLE_SECS="2", DEMO_TERM_MAX_SECS="4"):
            ws = WsClient(srv.port, "/ws/term")
            try:
                ws.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
                pid = self.shell_pid(srv)
                marker = marker_of(pid)
                ws.send(0x2, b"yes\r")
                # The client reads nothing more.
                wait_for(lambda: "ws /ws/term end" in srv.log, timeout=20, what="the session's end")
            finally:
                ws.shut()
        self.assertRegex(srv.log, r"reason=.(idle limit \(2 s\)|session time limit \(4 s\))")
        self.assertFalse(alive(pid))
        self.assertEqual(live_processes(lambda argv, env: marker.encode() in env), [])

    def test_the_session_ends_when_the_shell_exits_though_a_job_holds_the_terminal(self):
        with AgentServer() as srv, environment(DEMO_TERM_IDLE_SECS="60"):
            ws = WsClient(srv.port, "/ws/term")
            try:
                pid = self.shell_pid(srv)
                ws.send(0x2, b"sleep 1000 & echo JOB=$!\r")
                job = int(self.read_until(ws, rb"JOB=(\d+)").group(1))
                exited = time.monotonic()
                ws.send(0x2, b"exit\r")
                self.assertEqual(self.wait_closed(ws), (1000, "shell exited"))
                self.assertLess(time.monotonic() - exited, 5)
                ws.close(1000)
                self.assertIsNone(ws.frame())
            finally:
                ws.shut()
            wait_for(lambda: "ws /ws/term end" in srv.log, what="the session's end")
        self.assertFalse(alive(pid))
        self.assertFalse(alive(job))
        self.assertIn("shell exited; shell exited (wait status 0); killed 1 left behind", srv.log)

    def test_what_a_session_leaves_is_killed_though_a_hangup_does_not_reach_it(self):
        # Inside OpenShell, bash's SIGHUP to its jobs (a process group) is
        # refused; jobs that ignore SIGHUP or left the terminal's session
        # stand in for that here.
        jobs = [b"1101", b"1102", b"1103"]
        with AgentServer() as srv:
            ws = WsClient(srv.port, "/ws/term")
            try:
                self.shell_pid(srv)
                ws.send(0x2, b"nohup sleep 1101 >/dev/null 2>&1 & setsid nohup sleep 1102 >/dev/null 2>&1 & "
                             b"env -u " + agent.TERM_MARKER.encode() + b" nohup sleep 1103 >/dev/null 2>&1 & "
                             b"echo STARTED$((1+2))\r")
                self.read_until(ws, rb"STARTED3")
                left = lambda: live_processes(lambda argv, env: argv[:1] == [b"sleep"] and argv[1:] in ([j] for j in jobs))
                wait_for(lambda: len(left()) == 3, what="the three jobs")
                ws.close(1000)
                self.assertEqual(self.wait_closed(ws)[0], 1000)
            finally:
                ws.shut()
            wait_for(lambda: "ws /ws/term end" in srv.log, what="the session's end")
        self.assertEqual(left(), [])
        self.assertRegex(srv.log, r"killed [3-9] left behind")

    def test_a_close_is_answered_while_the_terminal_takes_no_input(self):
        with AgentServer() as srv:
            ws = WsClient(srv.port, "/ws/term")
            try:
                self.shell_pid(srv)
                ws.send(0x2, b"stty -echo; sleep 30\r")
                time.sleep(0.5)
                # 400 kB of lines that sleep never reads: more than the pty
                # takes.
                for _ in range(100):
                    ws.send(0x2, (b"y" * 99 + b"\n") * 40)
                closed = time.monotonic()
                ws.close(1000)
                self.assertEqual(self.wait_closed(ws)[0], 1000)
                self.assertLess(time.monotonic() - closed, 5)
            finally:
                ws.shut()
            wait_for(lambda: "ws /ws/term end" in srv.log, what="the session's end")
        self.assertIn("client sent Close 1000", srv.log)

    def test_input_the_terminal_does_not_take_is_bounded(self):
        with AgentServer() as srv, environment(DEMO_WS_MAX_MESSAGE_BYTES="1000"):
            ws = WsClient(srv.port, "/ws/term")
            try:
                pid = self.shell_pid(srv)
                ws.send(0x2, b"stty -echo; sleep 30\r")
                time.sleep(0.5)
                try:
                    for _ in range(400):
                        ws.send(0x2, b"z" * 999 + b"\n")
                except OSError:
                    pass
                self.assertEqual(self.wait_closed(ws), (1008, "terminal input not read (over 2000 bytes waiting)"))
            finally:
                ws.shut()
            wait_for(lambda: "ws /ws/term end" in srv.log, what="the session's end")
        self.assertFalse(alive(pid))


if __name__ == "__main__":
    unittest.main(verbosity=2)
