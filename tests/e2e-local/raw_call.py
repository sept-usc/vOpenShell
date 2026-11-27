#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Sends one hand-built signed agent call to a vopenshell endpoint, without
the client's evidence checks, to test that the endpoint itself enforces the
call signature and the access mode.

The call is signed the way the client signs it on a boot of this release
(`vopenshell_protocol::call::call_v2_signing_message`, call signature v2):

  "vopenshell.call.v2\\0" || kind || "\\0" || METHOD || "\\0" || PATH || "\\0"
    || body_len (decimal) || "\\0" || SHA-256(body) || "\\0" || nonce[16]
    || "\\0" || ts || "\\0" || SHA-256(endpoint SPKI)

with kind `request`, a random 16-byte nonce and the endpoint's SPKI taken
from this TLS connection, sent with x-vos-ts, x-vos-sig, x-vos-body-len,
x-vos-body-sha256 (64 lowercase hex), x-vos-nonce (32 lowercase hex) and
Content-Length. Options change one thing at a time:

  --sign-path P     sign P but send --path (a signature for /agent/a/ sent
                    to /agent/b/ must be refused)
  --sign-body TEXT  declare and sign TEXT (its length and hash) but send
                    --data (a body that differs from the signed one)
  --kind K          sign as `request` (default) or `websocket` (a call
                    signed as an upgrade must be refused)
  --unsigned        send no signature headers at all (no x-vos-*): a
                    public caller, or a request the endpoint must refuse
                    before its body
  --corrupt-sig     change one byte of the signature after signing (still
                    valid base64)
  --no-content-length
                    omit Content-Length (a signed call must send it)
  --declare-len N   declare a body of N bytes (x-vos-body-len and
                    Content-Length) whatever body is sent; the signature
                    still covers the body sent (a declared length over a
                    route's limit must be refused before the body)
  --key-header H    x-vos-key: `self` (the signing key; default for a
                    caller), `none` (absent: the owner key), or a base64 key
                    (a key other than the one that signed)
  --ts-offset S     timestamp now + S seconds (the endpoint allows 300)
  --repeat N        send the same signed headers N times (replays)
  --then-unsigned P after the call(s), on the same connection, send GET P
                    with no x-vos-* header at all; may repeat. Prints "then
                    HTTP <status> <body>" with the answer's x-vos-conn-key
                    appended. This script sends no connection proof (design
                    D.5.1: Python's ssl cannot export the TLS exporter
                    value), so its calls must bind nothing
  --then-key FILE   after that, on the same connection, a GET of --path
                    signed by the key in FILE (with x-vos-key)
  --header H:V      an extra header, sent unsigned after the others (for
                    example a forged x-vos-caller the endpoint must replace;
                    `Host` replaces the default Host); may repeat a name
  --omit NAME       leave out the generated header NAME (x-vos-nonce,
                    Content-Length, ...)
  --twice NAME      send the generated header NAME twice (same value)
  --set NAME:VALUE  send VALUE for the generated header NAME (a malformed
                    value); the signature is unchanged
  --chunked         send the body with Transfer-Encoding: chunked and no
                    Content-Length (the endpoint refuses that framing)
  --body-bytes N    the body is N bytes of the demo agent's download pattern
                    (byte k is k mod 251) instead of --data; with
                    --flip-last its last byte is changed after signing (a
                    body of the signed length whose hash differs: a body
                    over 4 MiB streams to the agent, which must never see
                    it complete)
  --upgrade         send a WebSocket upgrade (GET, Upgrade: websocket,
                    Connection: Upgrade, Sec-WebSocket-Version: 13, a new
                    Sec-WebSocket-Key), signed as kind `websocket` unless
                    --kind says otherwise; a 101 is printed as
                    `HTTP 101 accept=ok|bad` and the connection closed

How the body goes out (at most one of these):

  --early SECS      after the request head, wait up to SECS seconds for an
                    answer before sending any of the body; an answer that
                    comes first is printed with `[answered before the
                    body]` and the body is not sent (a refusal before the
                    body must come without it)
  --pause-before-last SECS
                    send all of the body but its last byte, wait SECS
                    seconds (so that what was sent can travel on to the
                    agent), then send the last byte
  --abort-after N   send the first N bytes of the body, then close the
                    connection without reading an answer; prints `aborted
                    after N bytes` (a client that leaves mid-upload)
  --rate B          send the body at about B bytes per second (a slow
                    upload still running when something else happens);
                    a connection the endpoint ends meanwhile prints
                    `transport error after N bytes of the body: ...`

How the answer is read:

  --show-header NAME
                    append the answer's NAME header to the printed line,
                    ` [name: value]` (` [name: -]` when absent)
  --body-steps S    read the answer's body in steps, comma-separated: N
                    (read N more bytes), pS (stop reading for S seconds:
                    a client that stops reading; `pausing S s` is printed
                    when it starts), drain (read to the end); prints one
                    line per step and, for drain, whether the body ended
                    complete or was cut (`incomplete`)
  --concurrent N    N requests at once, each on its own connection and
                    signed on its own (fresh nonces); `{i}` in --path and
                    --sign-path becomes 1..N. Prints `sent N` once every
                    request (head and body) is out, then one line per
                    answer as it comes, `HTTP <status> [i] <body>`. With
                    --upgrade each 101 connection stays open while
                    --hold-file exists (at most --hold-max seconds,
                    default 600), then closes
  --timeout SECS    the socket timeout (default 120)

Prints one line per send, `HTTP <status> <body, at most 4000 characters>`,
and exits 0 for any HTTP answer, 3 on a transport error. When the endpoint
closes the connection before the whole body went out (a refusal while the
body still flows), the answer is read if it arrived and the line ends with
`[the body was cut short: <error>]`. Needs the `cryptography` module.

Usage:
  raw_call.py --endpoint 127.0.0.1:8443 --key caller.key --path /agent/a/ \\
      [--method GET] [--data TEXT | --body-bytes N [--flip-last]] [--sign-path P] \\
      [--sign-body TEXT] [--kind request|websocket] [--upgrade] \\
      [--unsigned] [--corrupt-sig] [--declare-len N] \\
      [--no-content-length] [--chunked] [--omit NAME] [--twice NAME] [--set NAME:VALUE] \\
      [--key-header self|none|B64] [--ts-offset S] [--repeat N] [--header NAME:VALUE] \\
      [--early S | --pause-before-last S | --abort-after N | --rate B] \\
      [--show-header NAME] [--body-steps STEPS] [--concurrent N [--hold-file F]]
"""
import argparse
import base64
import hashlib
import http.client
import os
import secrets
import socket
import ssl
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from raw_deploy import load_ed25519_pem  # noqa: E402

PRINT_LOCK = threading.Lock()


def say(line):
    with PRINT_LOCK:
        print(line, flush=True)


def context():
    # The endpoint certificate is self-signed per boot; the real client pins
    # its SPKI after appraising evidence. This test only needs the SPKI hash.
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def spki_sha256(der_cert):
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    cert = x509.load_der_x509_certificate(der_cert)
    spki = cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(spki).digest()


def signing_message_v2(kind, method, path, body, nonce, ts, spki):
    return (
        b"vopenshell.call.v2\0" + kind.encode() + b"\0" + method.encode() + b"\0"
        + path.encode() + b"\0" + str(len(body)).encode() + b"\0"
        + hashlib.sha256(body).digest() + b"\0" + nonce + b"\0" + str(ts).encode()
        + b"\0" + spki
    )


def pattern(n):
    """n bytes of the demo agent's download pattern: byte k is k mod 251."""
    block = bytes(range(251))
    return (block * (n // 251 + 1))[:n]


def one_line(data):
    return data.decode("utf-8", "replace").replace("\r", " ").replace("\n", " ").strip()


class Request:
    """One request as it goes out: its method, target, header pairs (in
    order) and body, and the Sec-WebSocket-Accept a 101 must carry."""

    def __init__(self, a, key, pub, spki, i=None):
        fill = (lambda p: p.replace("{i}", str(i))) if i is not None else (lambda p: p)
        self.method = a.method
        self.path = fill(a.path)
        if a.body_bytes is not None:
            body = pattern(a.body_bytes)
        else:
            body = a.data.encode()
        signed_body = body if a.sign_body is None else a.sign_body.encode()
        if a.flip_last and body:
            body = body[:-1] + bytes([body[-1] ^ 0x01])
        self.body = body
        signed_path = fill(a.sign_path) if a.sign_path else self.path
        kind = a.kind or ("websocket" if a.upgrade else "request")
        ts = int(time.time()) + a.ts_offset
        headers = []
        if not a.unsigned:
            nonce = secrets.token_bytes(16)
            msg = signing_message_v2(kind, a.method, signed_path, signed_body, nonce, ts, spki)
            headers = [
                ("x-vos-ts", str(ts)),
                ("x-vos-sig", self.corrupt(a, key.sign(msg))),
                ("x-vos-body-len", str(len(signed_body))),
                ("x-vos-body-sha256", hashlib.sha256(signed_body).hexdigest()),
                ("x-vos-nonce", nonce.hex()),
            ]
        if a.declare_len is not None:
            headers = [(n, str(a.declare_len) if n == "x-vos-body-len" else v) for n, v in headers]
        if a.upgrade:
            headers += [
                ("Upgrade", "websocket"),
                ("Connection", "Upgrade"),
                ("Sec-WebSocket-Version", "13"),
                ("Sec-WebSocket-Key", base64.b64encode(secrets.token_bytes(16)).decode()),
            ]
        if a.declare_len is not None:
            headers.append(("Content-Length", str(a.declare_len)))
        elif not a.no_content_length and not a.chunked and not (a.upgrade and not body):
            headers.append(("Content-Length", str(len(body))))
        if not a.unsigned:
            if a.key_header == "self":
                headers.append(("x-vos-key", base64.b64encode(pub).decode()))
            elif a.key_header != "none":
                headers.append(("x-vos-key", a.key_header))
        for item in a.set:
            name, _, value = item.partition(":")
            headers = [(n, value.strip() if n.lower() == name.strip().lower() else v) for n, v in headers]
        omit = {n.lower() for n in a.omit}
        headers = [(n, v) for n, v in headers if n.lower() not in omit]
        twice = {n.lower() for n in a.twice}
        headers = [h for n, v in headers for h in ([(n, v)] * (2 if n.lower() in twice else 1))]
        for h in a.header:
            name, _, value = h.partition(":")
            headers.append((name.strip(), value.strip()))
        if a.chunked:
            headers.append(("Transfer-Encoding", "chunked"))
        self.headers = headers
        self.accept = None
        for (n, v) in headers:
            if n.lower() == "sec-websocket-key":
                self.accept = base64.b64encode(
                    hashlib.sha1(v.encode() + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest()).decode()

    @staticmethod
    def corrupt(a, sig):
        if a.corrupt_sig:
            sig = bytes([sig[0] ^ 0x01]) + sig[1:]
        return base64.b64encode(sig).decode()


def send_head(conn, req):
    """Sends the request head with exactly `req.headers` (http.client adds
    nothing but Host when none is given)."""
    names = {n.lower() for n, _ in req.headers}
    conn.putrequest(req.method, req.path, skip_host="host" in names, skip_accept_encoding=True)
    for name, value in req.headers:
        conn.putheader(name, value)
    conn.endheaders()


def early_answer(sock, secs):
    """An answer that arrives within `secs` after the request head, before
    any of the body was sent: (status, headers, body), or None. It is read
    from the socket directly (http.client would wait for the body's end);
    TLS records that carry no data, such as session tickets, do not
    count."""
    sock.settimeout(secs)
    try:
        data = sock.recv(65536)
    except (socket.timeout, TimeoutError):
        return None
    if not data:
        return (0, [], b"(the connection closed)")
    deadline = time.monotonic() + 10
    while b"\r\n\r\n" not in data and time.monotonic() < deadline:
        sock.settimeout(max(0.1, deadline - time.monotonic()))
        try:
            more = sock.recv(65536)
        except (socket.timeout, TimeoutError, OSError):
            break
        if not more:
            break
        data += more
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    status = int(lines[0].split(" ")[1])
    headers = [tuple(x.strip() for x in l.split(":", 1)) for l in lines[1:] if ":" in l]
    length = next((int(v) for n, v in headers if n.lower() == "content-length"), None)
    while length is not None and len(body) < length and time.monotonic() < deadline:
        sock.settimeout(max(0.1, deadline - time.monotonic()))
        try:
            more = sock.recv(65536)
        except (socket.timeout, TimeoutError, OSError):
            break
        if not more:
            break
        body += more
    return (status, headers, body)


def show(a, headers):
    """` [name: value]` for each --show-header (headers: pairs)."""
    out = ""
    for want in a.show_header:
        vals = [v for n, v in headers if n.lower() == want.lower()]
        out += f" [{want.lower()}: {', '.join(vals) if vals else '-'}]"
    return out


def send_body(conn, req, a, tag=""):
    """Sends the body as the options say. Returns "answered" after an early
    answer (already printed), "aborted" after --abort-after, None when the
    whole body went out."""
    body = req.body
    sock = conn.sock
    if a.early is not None:
        ans = early_answer(sock, a.early)
        sock.settimeout(a.timeout)
        if ans is not None:
            status, headers, text = ans
            say(f"HTTP {status}{tag} {one_line(text)[:4000]}{show(a, headers)} [answered before the body]")
            return "answered"
    if a.chunked:
        for i in range(0, len(body), 65536):
            piece = body[i:i + 65536]
            conn.send(b"%x\r\n%s\r\n" % (len(piece), piece))
        conn.send(b"0\r\n\r\n")
        return None
    if a.abort_after is not None:
        n = min(a.abort_after, len(body))
        for i in range(0, n, 1 << 20):
            conn.send(body[i:min(n, i + (1 << 20))])
        say(f"aborted after {n} bytes{tag}")
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        conn.close()
        return "aborted"
    if a.pause_before_last is not None and body:
        for i in range(0, len(body) - 1, 1 << 20):
            conn.send(body[i:min(len(body) - 1, i + (1 << 20))])
        time.sleep(a.pause_before_last)
        conn.send(body[-1:])
        return None
    if a.rate:
        piece = max(1024, min(65536, a.rate // 4))
        started = time.monotonic()
        sent = 0
        try:
            while sent < len(body):
                chunk = body[sent:sent + piece]
                conn.send(chunk)
                sent += len(chunk)
                ahead = sent / a.rate - (time.monotonic() - started)
                if ahead > 0:
                    time.sleep(ahead)
        except OSError as e:
            say(f"transport error after {sent} bytes of the body{tag}: {e}")
            raise SystemExit(3)
        return None
    for i in range(0, len(body), 1 << 20):
        conn.send(body[i:i + (1 << 20)])
    return None


def read_steps(resp, steps, started):
    """--body-steps: reads the body as `steps` says, one line per step."""
    total = 0
    for step in steps.split(","):
        at = time.monotonic() - started
        if step.startswith("p"):
            say(f"pausing {step[1:]} s at {at:.1f} s")
            time.sleep(float(step[1:]))
            say(f"pause {step[1:]} s (from {at:.1f} s)")
        elif step == "drain":
            n = 0
            why = None
            try:
                while True:
                    piece = resp.read(65536)
                    if not piece:
                        break
                    n += len(piece)
            except (http.client.HTTPException, OSError, ValueError) as e:
                why = type(e).__name__
            total += n
            end = time.monotonic() - started
            say(f"drain: {n} more bytes (total {total}), then "
                + (f"incomplete ({why})" if why else "complete") + f" at {end:.1f} s")
        else:
            want = int(step)
            got = 0
            try:
                while got < want:
                    piece = resp.read(min(65536, want - got))
                    if not piece:
                        break
                    got += len(piece)
            except (http.client.HTTPException, OSError, ValueError) as e:
                say(f"read: error {type(e).__name__} after {got} bytes")
            total += got
            say(f"read {got} bytes (total {total}) at {time.monotonic() - started:.1f} s")


def connect(host, port, a):
    conn = http.client.HTTPSConnection(host, int(port), timeout=a.timeout, context=context())
    conn.connect()
    return conn, spki_sha256(conn.sock.getpeercert(binary_form=True))


def single(a, host, port, key, pub):
    conn, spki = connect(host, port, a)
    try:
        req = Request(a, key, pub, spki)
        started = time.monotonic()
        for _ in range(a.repeat):
            send_head(conn, req)
            cut = ""
            try:
                done = send_body(conn, req, a)
            except OSError as e:
                # The endpoint may answer and close before it has read the
                # whole body (a body over the route's limit): its answer
                # can still be read.
                done = None
                cut = f" [the body was cut short: {e.strerror or e}]"
            if done == "aborted":
                return 0
            if done == "answered":
                conn.close()
                conn, _ = connect(host, port, a)
                continue
            resp = conn.getresponse()
            if resp.status == 101:
                got = resp.getheader("sec-websocket-accept")
                say(f"HTTP 101 accept={'ok' if got == req.accept else 'bad'}{show(a, resp.getheaders())}")
                conn.close()
            elif a.body_steps:
                say(f"HTTP {resp.status} (reading the body by steps){show(a, resp.getheaders())}")
                read_steps(resp, a.body_steps, started)
            else:
                text = one_line(resp.read())
                say(f"HTTP {resp.status} {text[:4000]}{show(a, resp.getheaders())}{cut}")
            if resp.status == 101 or resp.getheader("connection", "").lower() == "close":
                conn.close()
                conn, _ = connect(host, port, a)
        for path in a.then_unsigned:
            conn.putrequest("GET", path, skip_accept_encoding=True)
            conn.endheaders()
            resp = conn.getresponse()
            text = one_line(resp.read())
            say(f"then HTTP {resp.status} {text[:4000]} [x-vos-conn-key: {resp.getheader('x-vos-conn-key', '-')}]")
        if a.then_key:
            other = load_ed25519_pem(a.then_key)
            from cryptography.hazmat.primitives import serialization

            opub = other.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            ts = int(time.time())
            nonce = secrets.token_bytes(16)
            msg = signing_message_v2("request", "GET", a.path, b"", nonce, ts, spki)
            conn.putrequest("GET", a.path, skip_accept_encoding=True)
            for name, value in [
                ("x-vos-ts", str(ts)),
                ("x-vos-sig", base64.b64encode(other.sign(msg)).decode()),
                ("x-vos-body-len", "0"),
                ("x-vos-body-sha256", hashlib.sha256(b"").hexdigest()),
                ("x-vos-nonce", nonce.hex()),
                ("Content-Length", "0"),
                ("x-vos-key", base64.b64encode(opub).decode()),
            ]:
                conn.putheader(name, value)
            conn.endheaders()
            resp = conn.getresponse()
            say(f"then-key HTTP {resp.status} {one_line(resp.read())[:4000]}")
    finally:
        conn.close()
    return 0


def concurrent(a, host, port, key, pub):
    n = a.concurrent
    sent = threading.Semaphore(0)
    failures = []

    def one(i):
        tag = f" [{i}]"
        try:
            conn, spki = connect(host, port, a)
        except OSError as e:
            failures.append(i)
            say(f"transport error{tag}: {e}")
            sent.release()
            return
        released = False
        try:
            req = Request(a, key, pub, spki, i)
            send_head(conn, req)
            done = send_body(conn, req, a, tag)
            sent.release()
            released = True
            if done:
                return
            resp = conn.getresponse()
            if resp.status == 101:
                got = resp.getheader("sec-websocket-accept")
                say(f"HTTP 101{tag} accept={'ok' if got == req.accept else 'bad'}")
                deadline = time.monotonic() + a.hold_max
                while a.hold_file and os.path.exists(a.hold_file) and time.monotonic() < deadline:
                    time.sleep(0.2)
                say(f"closed{tag}")
            else:
                text = one_line(resp.read())
                say(f"HTTP {resp.status}{tag} {text[:4000]}")
        except (OSError, http.client.HTTPException) as e:
            failures.append(i)
            say(f"transport error{tag}: {e}")
        finally:
            if not released:
                sent.release()
            conn.close()

    threads = [threading.Thread(target=one, args=(i,)) for i in range(1, n + 1)]
    for t in threads:
        t.start()
    for _ in threads:
        sent.acquire()
    say(f"sent {n}")
    for t in threads:
        t.join()
    return 3 if failures else 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--endpoint", required=True)
    ap.add_argument("--key", required=True, help="signing key (PKCS#8 PEM)")
    ap.add_argument("--path", required=True, help="request target sent, /agent/<sandbox>/...")
    ap.add_argument("--method", default="GET")
    ap.add_argument("--data", default="", help="request body (text)")
    ap.add_argument("--body-bytes", type=int, help="a body of N pattern bytes instead of --data")
    ap.add_argument("--flip-last", action="store_true", help="change the body's last byte after signing")
    ap.add_argument("--sign-path", help="path to sign (default: --path)")
    ap.add_argument("--sign-body", help="body to declare and sign (default: --data)")
    ap.add_argument("--kind", choices=["request", "websocket"])
    ap.add_argument("--unsigned", action="store_true")
    ap.add_argument("--corrupt-sig", action="store_true")
    ap.add_argument("--declare-len", type=int)
    ap.add_argument("--upgrade", action="store_true", help="send a WebSocket upgrade")
    ap.add_argument("--no-content-length", action="store_true")
    ap.add_argument("--chunked", action="store_true")
    ap.add_argument("--omit", action="append", default=[], metavar="NAME")
    ap.add_argument("--twice", action="append", default=[], metavar="NAME")
    ap.add_argument("--set", action="append", default=[], metavar="NAME:VALUE")
    ap.add_argument("--key-header", default="self", help="self, none, or a base64 key")
    ap.add_argument("--ts-offset", type=int, default=0)
    ap.add_argument("--repeat", type=int, default=1)
    ap.add_argument("--then-unsigned", action="append", default=[], metavar="PATH")
    ap.add_argument("--then-key", metavar="FILE")
    ap.add_argument("--header", action="append", default=[], help="NAME:VALUE, sent as is")
    ap.add_argument("--early", type=float, metavar="SECS")
    ap.add_argument("--pause-before-last", type=float, metavar="SECS")
    ap.add_argument("--abort-after", type=int, metavar="N")
    ap.add_argument("--rate", type=int, metavar="B")
    ap.add_argument("--show-header", action="append", default=[], metavar="NAME")
    ap.add_argument("--body-steps", metavar="STEPS")
    ap.add_argument("--concurrent", type=int, metavar="N")
    ap.add_argument("--hold-file", metavar="FILE")
    ap.add_argument("--hold-max", type=float, default=600)
    ap.add_argument("--timeout", type=float, default=120)
    a = ap.parse_args()
    if sum(x is not None for x in (a.early, a.pause_before_last, a.abort_after, a.rate)) > 1:
        ap.error("--early, --pause-before-last, --abort-after and --rate exclude each other")
    host, _, port = a.endpoint.rpartition(":")
    key = load_ed25519_pem(a.key)
    from cryptography.hazmat.primitives import serialization

    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    try:
        if a.concurrent:
            return concurrent(a, host, port, key, pub)
        return single(a, host, port, key, pub)
    except (OSError, http.client.HTTPException) as e:
        say(f"transport error: {e}")
        return 3


if __name__ == "__main__":
    sys.exit(main())
