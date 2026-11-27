#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Sends a hand-built POST /v1/deploy to a vopenshell endpoint, without the
client's evidence and policy checks, to test that the endpoint and the
controller refuse it themselves.

The request is a DeployRequest of version 5 (crates/protocol/src/deploy.rs):
one image, uploaded (`--image TAR`), and one sandbox (`--name`, default `agent`) with the
policy file given, no providers, and the demo agent's command unless
`--command` is given. Its routes are the `--service` flags, in the order
given (the protocol wants them sorted by name, the default route "" first;
another order tests the refusal), or else the default route to port 8080.
It is signed with the given Ed25519 key (PKCS#8 PEM, as written by
`vopenshell keygen`) over `"vopenshell.deploy.v5\\0" ||
SHA-256(canonical(request))`. `--request-version N` sends version N
instead of 5, in the same form, so that the endpoint's refusal of it can
be tested. In restricted access the callers are the `--caller` keys, or
else the signing key's own public key (an owner-only deployment);
`--no-callers` sends none, to test the refusal.

An upload is sent with `Expect: 100-continue`: the endpoint checks the
headers (signature, boot, access, policy, sizes) before it reads the
body, so a refused request never uploads anything. What happens after
`100 Continue` depends on --upload:

  none     (default) do not send the body. Meant for requests the endpoint
           is expected to refuse; if it accepts one anyway, the script
           closes the connection (TLS close_notify, then TCP), so that the
           endpoint sees the short upload at once and the controller
           refuses the deployment before ADMIT, and waits until /v1/status
           shows deploy open again (at most --reopen-wait seconds, default
           120).
  exact    send the tar as signed.
  corrupt  send the tar with its first byte flipped (same length), so the
           controller's hash check refuses the deployment before ADMIT.

--hold GATE (with exact or corrupt) holds the session open until the
caller releases it: it sends all of the body except its last 64 KiB,
prints `held: ...` (flushed) and waits while the file GATE exists. Every
20 s it sends one more byte of the held part, so that the controller,
which ends an upload idle for 120 s, keeps the session; the last byte is
never sent while holding. When GATE is removed it prints `hold released`
and sends the rest. --hold-max (default 900 s) is only a safety cap: when
it is reached the script prints `hold expired ...` and closes the
connection without the rest, as for an accepted request with --upload
none, so even an exact upload never completes on its own. While it holds,
the endpoint has a deploy session in progress and nothing is recorded
(ADMIT follows only the whole upload), so a test can send competing
requests at a known moment. Every line that ends a hold starts with
`hold `. With `--upload corrupt` the deployment is refused before ADMIT
once released.

--replay-admit EVIDENCE re-sends the signed request exactly as the ADMIT
event of that evidence bundle records it (request and signature), with
empty secrets.

Prints one line `HTTP <status> <body>` and exits 0 for any HTTP answer, 3 on
a transport error. When it closed an accepted session without the whole
body, the line is `HTTP 100 ACCEPTED (<why>; ...)` with the outcome of the
wait, and it exits 0 if deploy reopened with nothing recorded, 4 if not.
Needs the `cryptography` module.

Usage:
  raw_deploy.py --endpoint 127.0.0.1:8443 --key owner.key --access restricted \\
      --image TAR --policy policy.yaml [--name SANDBOX] \\
      [--service NAME:PORT[:MAX_REQUEST_BYTES[:ws[:MAX_SESSIONS]]]]... [--interactive] \\
      [--caller B64]... [--env K=V]... [--command ARG]... [--boot-id ID] \\
      [--request-version N] \\
      [--upload none|exact|corrupt] [--hold GATE [--hold-max SECONDS]] [--reopen-wait SECONDS]
  raw_deploy.py --endpoint 127.0.0.1:8443 --replay-admit evidence.json

--service NAME:PORT[:MAX_REQUEST_BYTES[:ws[:MAX_SESSIONS]]] adds a route;
NAME may be empty (the default route), and an empty MAX_REQUEST_BYTES or
MAX_SESSIONS takes deploy.toml's default (4 MiB; 4 sessions with `ws`,
else 0).
"""
import argparse
import base64
import hashlib
import json
import os
import socket
import ssl
import sys
import time

DEMO_COMMAND = ["/usr/local/bin/python3", "/app/server.py", "--host", "127.0.0.1", "--port", "8080"]
# The request format and its signing domain (crates/protocol: common.rs
# DEPLOY_REQUEST_VERSION, encoding.rs domain::DEPLOY).
REQUEST_VERSION = 5
DEPLOY_DOMAIN = b"vopenshell.deploy.v5\0"
# deploy.toml's route defaults (crates/protocol DEFAULT_ROUTE_*).
DEFAULT_MAX_REQUEST_BYTES = 4 * 1024 * 1024
DEFAULT_WEBSOCKET_SESSIONS = 4


def load_ed25519_pem(path):
    """Returns the key from a PKCS#8 PEM. `vopenshell keygen` writes the
    RFC 5958 v2 form (with the public key attached), which `cryptography`
    does not parse, so the 32-byte seed is taken from the DER directly: it is
    the OCTET STRING (04 20 || seed) wrapped in the privateKey OCTET STRING
    (04 22) after the Ed25519 algorithm identifier (06 03 2b 65 70)."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    with open(path, encoding="ascii") as f:
        lines = [l.strip() for l in f if l.strip() and not l.startswith("-----")]
    der = base64.b64decode("".join(lines))
    marker = bytes.fromhex("06032b6570") + bytes.fromhex("04220420")
    i = der.find(marker)
    if i < 0:
        raise SystemExit(f"{path}: not an Ed25519 PKCS#8 key")
    seed = der[i + len(marker) : i + len(marker) + 32]
    if len(seed) != 32:
        raise SystemExit(f"{path}: truncated Ed25519 key")
    return Ed25519PrivateKey.from_private_bytes(seed)


def canon(v):
    """Canonical JSON as crates/protocol writes it (sorted keys, no
    whitespace, UTF-8, serde_json's string escaping: Python's with
    ensure_ascii=False escapes the same characters the same way)."""
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def connect(endpoint):
    host, _, port = endpoint.rpartition(":")
    ctx = ssl.create_default_context()
    # The endpoint uses a per-boot self-signed certificate. This script tests
    # the endpoint's own authorization, not the channel.
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols(["http/1.1"])
    raw = socket.create_connection((host, int(port)), timeout=600)
    return ctx.wrap_socket(raw, server_hostname=host)


def read_response(sock, skip_continue=False):
    """Reads one response head and its Content-Length body. A `100 Continue`
    interim response is returned as status 100 with an empty body, or
    skipped with `skip_continue`."""
    buf = b""
    while True:
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf += chunk
        head, _, rest = buf.partition(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")
        status = int(lines[0].split(" ")[1]) if lines and lines[0] else 0
        if status != 100:
            break
        if not skip_continue:
            return status, b"", rest
        buf = rest
    length = 0
    for line in lines[1:]:
        k, _, v = line.partition(":")
        if k.strip().lower() == "content-length":
            length = int(v.strip())
    while len(rest) < length:
        chunk = sock.recv(4096)
        if not chunk:
            break
        rest += chunk
    return status, rest[:length], b""


def status(endpoint):
    s = connect(endpoint)
    try:
        s.sendall(f"GET /v1/status HTTP/1.1\r\nHost: {endpoint}\r\nConnection: close\r\n\r\n".encode())
        code, body, _ = read_response(s)
    finally:
        s.close()
    if code != 200:
        raise OSError(f"status: HTTP {code}")
    return json.loads(body)


def close_cleanly(sock):
    """Ends an upload early: TLS close_notify (the endpoint sees the end of
    the stream at once), then TCP shutdown and close."""
    try:
        sock.settimeout(5)
        sock = sock.unwrap()
    except (OSError, ValueError):
        pass
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    sock.close()


def wait_reopen(endpoint, before, limit):
    """After an accepted session was closed without its whole body: waits
    until /v1/status shows deploy open again. Returns (ok, text); ok only
    if it reopened with the ledger as long as before the request."""
    if before is None:
        return False, "the deploy state before the request is unknown"
    start = time.monotonic()
    while True:
        try:
            st = status(endpoint)
        except (OSError, ValueError):
            st = None
        waited = time.monotonic() - start
        if st is not None:
            if st["ledger_len"] != before["ledger_len"]:
                return False, f"the ledger changed meanwhile ({before['ledger_len']} -> {st['ledger_len']} events)"
            if st["deploy_open"]:
                return True, f"deploy reopened after {waited:.1f} s, nothing recorded ({st['ledger_len']} events)"
        if waited >= limit:
            return False, f"deploy did not reopen within {limit:g} s"
        time.sleep(0.5)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_service(value):
    """`NAME:PORT[:MAX_REQUEST_BYTES[:ws[:MAX_SESSIONS]]]` -> ServiceSpec."""
    parts = value.split(":")
    bad = SystemExit(f"bad --service {value!r}: use NAME:PORT[:MAX_REQUEST_BYTES[:ws[:MAX_SESSIONS]]]")
    if not 2 <= len(parts) <= 5 or not parts[1].isdigit():
        raise bad
    size = parts[2] if len(parts) > 2 else ""
    ws = parts[3] if len(parts) > 3 else ""
    sessions = parts[4] if len(parts) > 4 else ""
    if ws not in ("", "ws") or not (size == "" or size.isdigit()) or not (sessions == "" or sessions.isdigit()):
        raise bad
    websocket = ws == "ws"
    return {
        "name": parts[0],
        "port": int(parts[1]),
        "websocket": websocket,
        "max_request_bytes": int(size) if size else DEFAULT_MAX_REQUEST_BYTES,
        "max_sessions": int(sessions) if sessions else (DEFAULT_WEBSOCKET_SESSIONS if websocket else 0),
    }


def build_request(a, current):
    image = {"upload": {"tar_sha256": sha256_file(a.image), "tar_size": os.path.getsize(a.image)}}
    env = {}
    for item in a.env:
        k, sep, v = item.partition("=")
        if not sep or not k:
            raise SystemExit(f"bad --env {item!r}: use K=V")
        env[k] = v
    with open(a.policy, encoding="utf-8") as f:
        policy_yaml = f.read()
    callers = list(a.caller)
    if a.access == "restricted" and not callers and not a.no_callers:
        from cryptography.hazmat.primitives import serialization

        own = load_ed25519_pem(a.key).public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        callers = [base64.b64encode(own).decode()]
    request = {
        "version": a.request_version,
        "boot_id": a.boot_id or current["boot_id"],
        "access": a.access,
        "callers": callers,
        "image": image,
        "providers": [],
        "sandbox": {
            "name": a.name,
            "policy_yaml": policy_yaml,
            "command": a.command or DEMO_COMMAND,
            "env": env,
            "services": [parse_service(s) for s in a.service] or [{
                "name": "", "port": 8080, "websocket": False,
                "max_request_bytes": DEFAULT_MAX_REQUEST_BYTES, "max_sessions": 0}],
            "interactive": a.interactive,
        },
    }
    key = load_ed25519_pem(a.key)
    msg = DEPLOY_DOMAIN + hashlib.sha256(canon(request)).digest()
    return {"request": request, "signature_b64": base64.b64encode(key.sign(msg)).decode()}


def replayed_request(path):
    with open(path, encoding="utf-8") as f:
        bundle = json.load(f)
    for ev in bundle["ledger"]:
        if ev["kind"] == "ADMIT":
            body = ev["body"]
            return {"request": body["request"], "signature_b64": body["signature_b64"]}
    raise SystemExit(f"{path}: no ADMIT")


def secrets_header(a):
    secrets = {"provider_credentials": {}}
    return base64.b64encode(canon(secrets)).decode()


# Bytes of the body kept back while --hold waits.
HOLD_TAIL = 64 * 1024
# Seconds between the bytes sent while holding: the controller ends an
# upload that stays idle for 120 s.
KEEPALIVE = 20


def hold(sock, gate, limit, tail, sent, total):
    """Holds while `gate` exists, at most `limit` seconds, sending one byte
    of `tail` every KEEPALIVE seconds (never its last byte). Returns how
    many bytes of `tail` it sent and whether the hold was released."""
    print(f"held: {sent} of {total} bytes sent at {time.strftime('%H:%M:%S')}; waiting while {gate} exists (at most {limit:g} s)", flush=True)
    start = time.monotonic()
    next_byte = start + KEEPALIVE
    n = 0
    while os.path.exists(gate):
        now = time.monotonic()
        if now - start >= limit:
            print(f"hold expired after {limit:g} s; closing the upload without its last {len(tail) - n} bytes", flush=True)
            return n, False
        if now >= next_byte and n < len(tail) - 1:
            try:
                sock.sendall(tail[n : n + 1])
            except OSError as e:
                print(f"hold ended at {time.strftime('%H:%M:%S')}: the endpoint closed the upload ({e})", flush=True)
                return n, False
            n += 1
            next_byte = now + KEEPALIVE
        time.sleep(0.1)
    print(f"hold released after {time.monotonic() - start:.0f} s ({n} keepalive byte(s) sent)", flush=True)
    return n, True


def body_chunks(tar, corrupt):
    """The tar, its first byte flipped with `corrupt`."""
    first = True
    with open(tar, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            if corrupt and first:
                chunk = bytes([chunk[0] ^ 0x01]) + chunk[1:]
            first = False
            yield chunk


def send_body(sock, tar, corrupt, gate=None, hold_max=900):
    """Sends the body; with `gate`, holds before its last HOLD_TAIL bytes.
    False if a hold expired and the rest was not sent."""
    total = os.path.getsize(tar)
    hold_at = max(total - HOLD_TAIL, 0) if gate else None
    sent = 0
    chunks = body_chunks(tar, corrupt)
    for chunk in chunks:
        if hold_at is not None and sent + len(chunk) > hold_at:
            cut = hold_at - sent
            sock.sendall(chunk[:cut])
            # The rest of the body (HOLD_TAIL bytes at most).
            tail = chunk[cut:] + b"".join(chunks)
            n, released = hold(sock, gate, hold_max, tail, hold_at, total)
            if not released:
                return False
            sock.sendall(tail[n:])
            return True
        sock.sendall(chunk)
        sent += len(chunk)
    return True


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--endpoint", required=True)
    p.add_argument("--key", help="owner key (PKCS#8 PEM) to sign with")
    p.add_argument("--access", choices=["restricted", "public"])
    p.add_argument("--image", metavar="TAR", help="upload this docker save tar")
    p.add_argument("--name", default="agent", help="sandbox name (default agent)")
    p.add_argument("--policy", metavar="POLICY_FILE", help="OpenShell policy YAML of the sandbox")
    p.add_argument("--service", action="append", default=[],
                   help="NAME:PORT[:MAX_REQUEST_BYTES[:ws[:MAX_SESSIONS]]] (NAME may be empty)")
    p.add_argument("--interactive", action="store_true", help="declare the sandbox interactive")
    p.add_argument("--caller", action="append", default=[],
                   help="base64 caller key (restricted default: the signing key's own)")
    p.add_argument("--no-callers", action="store_true", help="restricted access without callers (a refusal test)")
    p.add_argument("--env", action="append", default=[], help="K=V, an environment entry of the sandbox")
    p.add_argument("--command", action="append", default=[], metavar="ARG",
                   help="one argument of the sandbox's command (default: the demo agent's)")
    p.add_argument("--boot-id", help="override the boot ID (default: the endpoint's)")
    p.add_argument("--request-version", type=int, default=REQUEST_VERSION,
                   help="deploy request version (default 5; another value tests the refusal)")
    p.add_argument("--upload", choices=["none", "exact", "corrupt"], default="none")
    p.add_argument("--hold", metavar="GATE", help="hold the upload before its last 64 KiB while GATE exists")
    p.add_argument("--hold-max", type=float, default=900, help="safety cap of a hold in seconds (default 900)")
    p.add_argument("--reopen-wait", type=float, default=120,
                   help="after closing an accepted session early, wait this long for deploy to reopen (default 120)")
    p.add_argument("--replay-admit", metavar="EVIDENCE", help="evidence bundle whose ADMIT to re-send")
    a = p.parse_args()

    if a.replay_admit:
        if a.image:
            p.error("--replay-admit re-sends the recorded request; --image does not apply")
    elif not (a.key and a.access and a.policy and a.image):
        p.error("--key, --access, --policy and --image are required unless --replay-admit is given")
    if a.hold and a.upload == "none":
        p.error("--hold needs --upload exact or corrupt")
    try:
        before = status(a.endpoint)
    except (OSError, ValueError) as e:
        if not a.replay_admit:
            print(f"transport error: {e}")
            return 3
        before = None
    signed = replayed_request(a.replay_admit) if a.replay_admit else build_request(a, before)
    image = signed["request"]["image"]
    upload_len = image["upload"]["tar_size"] if "upload" in image else 0
    hdr_deploy = base64.b64encode(canon(signed)).decode()
    hdr_secrets = secrets_header(a)
    # An upload waits for 100 Continue; a replayed request without an
    # upload (an old pull) has no body to wait with.
    expect = "Expect: 100-continue\r\n" if upload_len else ""

    try:
        s = connect(a.endpoint)
        s.sendall(
            (
                "POST /v1/deploy HTTP/1.1\r\n"
                f"Host: {a.endpoint}\r\n"
                f"x-vos-deploy: {hdr_deploy}\r\n"
                f"x-vos-secrets: {hdr_secrets}\r\n"
                "Content-Type: application/octet-stream\r\n"
                f"Content-Length: {upload_len}\r\n"
                f"{expect}"
                "Connection: close\r\n\r\n"
            ).encode()
        )
        code, body, _ = read_response(s, skip_continue=not upload_len)
        abandoned = None
        if code == 100 and a.upload == "none":
            abandoned = "the endpoint asked for the body; not sent"
        elif code == 100:
            if send_body(s, a.image, a.upload == "corrupt", a.hold, a.hold_max):
                code, body, _ = read_response(s)
            else:
                abandoned = "the hold expired; the rest of the body was not sent"
        if abandoned:
            close_cleanly(s)
        else:
            s.close()
    except OSError as e:
        print(f"transport error: {e}")
        return 3
    if abandoned:
        # The endpoint sees a short upload and the controller refuses the
        # deployment before ADMIT; wait for the session to end, so that it
        # does not block what the caller does next.
        ok, outcome = wait_reopen(a.endpoint, before, a.reopen_wait)
        print(f"HTTP 100 ACCEPTED ({abandoned}; connection closed; {outcome})")
        return 0 if ok else 4
    print(f"HTTP {code} {body.decode('utf-8', 'replace')}")
    return 0


def report_signals():
    """Prints which signal ends this process, with the time, so a
    transcript shows why a held upload stopped (exit 128 + signal)."""
    import signal

    def on_signal(signum, _frame):
        name = signal.Signals(signum).name
        print(f"stopped by {name} at {time.strftime('%H:%M:%S')} (pid {os.getpid()}, parent {os.getppid()})", flush=True)
        os._exit(128 + signum)

    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, on_signal)


if __name__ == "__main__":
    report_signals()
    sys.exit(main())
