#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Sends hand-built agent calls to a vopenshell endpoint, without the
client's evidence checks, to test that the endpoint itself enforces the
access mode and the call signature (design appendix A).

Each signed case signs its call the way the client does on a boot of
this release (`vopenshell_protocol::call::call_v2_signing_message`, call
signature v2):

  "vopenshell.call.v2\\0" || kind || "\\0" || METHOD || "\\0" || PATH || "\\0"
    || body_len (decimal) || "\\0" || SHA-256(body) || "\\0" || nonce[16]
    || "\\0" || ts || "\\0" || SHA-256(endpoint SPKI)

with kind `request`, a random nonce and the SPKI of the endpoint's TLS
certificate, sent with x-vos-body-len, x-vos-body-sha256, x-vos-nonce and
Content-Length, and changes one thing.
Every case gets its own query string, so no two cases send the same
signature (the endpoint refuses a repeated signature as a replay). The
cases depend on --access:

restricted (the owner's key, which the deployment lists):
  owner-ok             GET /agent/A/: 200, and the agent sees the owner key
                       in x-vos-caller
  owner-replay         the owner-ok request sent again unchanged: 401
  owner-named          the owner key named in x-vos-key: 200
  stale-ts             a timestamp 600 s in the past: 401
  future-ts            a timestamp 600 s in the future: 401
  wrong-spki           bound to another TLS key: 401
  wrong-path           signed for /agent/A/echo, sent to /agent/A/: 401
  wrong-body           POST /agent/A/echo with another body of the same
                       length than signed: 400 (the signature verifies over
                       the declared hash; the body does not match it)
  wrong-length         POST /agent/A/echo with a body of another length
                       than signed: 400 (Content-Length differs from
                       x-vos-body-len)
  websocket-kind       a call signed as a WebSocket upgrade: 401
  other-as-owner       signed by --other-key, no x-vos-key (verified as the
                       owner's signature): 401
  other-named          signed by --other-key, which x-vos-key names: 401
  forged-caller        a valid call with x-vos-caller naming --other-key:
                       200, and the agent still sees the owner key
  unsigned             no signature: 401
  unknown-sandbox      a signed call to a sandbox that is not serving: 404
  legacy-path          a signed call to /agent/: 404

restricted, several requests on ONE connection (design D.5.1: only a
signed call with a connection proof over the connection's TLS exporter
value binds it; Python's ssl module cannot export that value, so these
calls carry no proof and must bind nothing):
  nobind-first         owner-signed GET without a proof: 200, and the
                       answer carries no x-vos-conn-key
  nobind-unsigned      then GET with no x-vos-* header: 401
  nobind-other         (with --caller-key) then a GET signed by the caller,
                       named in x-vos-key: 200 (nothing bound the connection)
  nobind-unsigned-post last, POST /agent/A/echo, unsigned, a 5-byte body: 401
                       (refused before its body, after which the endpoint may
                       close the connection)
  bad-proof            a signed GET with an x-vos-conn-sig that is not a
                       valid proof for this connection: 401
  fresh-unsigned       GET with no x-vos-* header on a NEW connection: 401

restricted with --caller-key (another caller the deployment lists):
  caller-ok            signed by the caller, named in x-vos-key: 200, and
                       the agent sees the caller's key
  caller-replay        the caller-ok request sent again: 401
  caller-unnamed       the caller's signature without x-vos-key (verified
                       as the owner's): 401
  impostor             signed by --other-key, x-vos-key naming the caller:
                       401
  caller-forged        the caller's call with x-vos-caller naming the owner:
                       200, and the agent sees the caller's key

public (calls take no signature):
  unsigned             200, and x-vos-caller is absent (null)
  ignored-signature    a garbage x-vos-ts, x-vos-sig and x-vos-key: 200,
                       caller null
  forged-caller        x-vos-caller naming the owner key: 200, caller null
  unknown-sandbox      404
  legacy-path          404

Prints one line per case, `<case> HTTP <status> expected <status> ok|MISMATCH`
(with the reason of a mismatch), and exits 1 if any case did not get its
expected answer, 3 on a transport error. The agent must be the demo agent
(examples/demo-agent), whose `GET /` answers JSON with `caller`. Needs the
`cryptography` module.

Usage:
  raw_call.py --endpoint HOST:443 --access restricted|public \\
      --owner-key owner.key --other-key other.key --sandbox A \\
      [--caller-key caller.key]
"""
import argparse
import base64
import hashlib
import http.client
import json
import secrets
import socket
import ssl
import sys
import time

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def load_ed25519_pem(path):
    """Returns the key from the RFC 5958 v2 PKCS#8 PEM that `vopenshell
    keygen` writes. `cryptography` does not parse that form (it carries the
    public key), so the 32-byte seed is taken from the DER directly: the
    OCTET STRING (04 20 || seed) inside the privateKey OCTET STRING (04 22)
    after the Ed25519 algorithm identifier (06 03 2b 65 70)."""
    with open(path, encoding="ascii") as f:
        lines = [l.strip() for l in f if l.strip() and not l.startswith("-----")]
    der = base64.b64decode("".join(lines))
    marker = bytes.fromhex("06032b6570") + bytes.fromhex("04220420")
    at = der.find(marker)
    if at < 0:
        raise SystemExit(f"{path}: not an Ed25519 PKCS#8 key")
    seed = der[at + len(marker) : at + len(marker) + 32]
    if len(seed) != 32:
        raise SystemExit(f"{path}: truncated Ed25519 key")
    return Ed25519PrivateKey.from_private_bytes(seed)


def public_b64(key):
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode()


def context():
    # The endpoint certificate is self-signed per boot; the real client pins
    # its SPKI after appraising evidence. This test only needs the SPKI hash.
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def endpoint_spki_sha256(host, port):
    with socket.create_connection((host, port), timeout=30) as raw:
        with context().wrap_socket(raw, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
    cert = x509.load_der_x509_certificate(der)
    spki = cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(spki).digest()


def signing_message(kind, method, path, body, nonce, ts, spki_sha256):
    return (
        b"vopenshell.call.v2\0"
        + kind.encode()
        + b"\0"
        + method.encode()
        + b"\0"
        + path.encode()
        + b"\0"
        + str(len(body)).encode()
        + b"\0"
        + hashlib.sha256(body).digest()
        + b"\0"
        + nonce
        + b"\0"
        + str(ts).encode()
        + b"\0"
        + spki_sha256
    )


# `caller` value meaning "do not look at the agent's answer".
ANY = object()


class Case:
    """One call: what is signed, what is sent and what the endpoint must
    answer. `caller` is the x-vos-caller value the agent must report on a
    200 (None: absent), or ANY for no check."""

    def __init__(self, name, path, want, method="GET", body=b"", key=None, key_header=None,
                 sign_path=None, sign_body=None, ts_offset=0, spki=None, headers=None,
                 caller=ANY, replay_of=None, kind="request"):
        self.name, self.path, self.want = name, path, want
        self.method, self.body = method, body
        self.key, self.key_header = key, key_header
        self.sign_path, self.sign_body = sign_path, sign_body
        self.ts_offset, self.spki = ts_offset, spki
        self.headers = headers or {}
        self.caller = caller
        self.replay_of = replay_of
        self.kind = kind
        self.sent_headers = None


def build_headers(case, spki):
    if case.replay_of is not None:
        return dict(case.replay_of.sent_headers)
    headers = dict(case.headers)
    if case.key is not None:
        ts = int(time.time()) + case.ts_offset
        signed_body = case.body if case.sign_body is None else case.sign_body
        signed_path = case.sign_path or case.path
        bound = case.spki if case.spki is not None else spki
        nonce = secrets.token_bytes(16)
        msg = signing_message(case.kind, case.method, signed_path, signed_body, nonce, ts, bound)
        headers["x-vos-body-len"] = str(len(signed_body))
        headers["x-vos-body-sha256"] = hashlib.sha256(signed_body).hexdigest()
        headers["x-vos-nonce"] = nonce.hex()
        headers["x-vos-ts"] = str(ts)
        headers["x-vos-sig"] = base64.b64encode(case.key.sign(msg)).decode()
        # A signed call declares its framing.
        headers["Content-Length"] = str(len(case.body))
        if case.key_header is not None:
            headers["x-vos-key"] = case.key_header
    return headers


def send(host, port, case, headers):
    conn = http.client.HTTPSConnection(host, port, timeout=60, context=context())
    try:
        conn.request(case.method, case.path, body=case.body or None, headers=headers)
        resp = conn.getresponse()
        return resp.status, resp.read().decode("utf-8", "replace")
    finally:
        conn.close()


def cases_for(a, owner, other, caller):
    tag = secrets.token_hex(4)

    def q(name, rest=""):
        return f"/agent/{a.sandbox}/{rest}?rc={name}-{tag}"

    owner_pub, other_pub = public_b64(owner), public_b64(other)
    if a.access == "public":
        return [
            Case("unsigned", q("unsigned"), 200, caller=None),
            Case("ignored-signature", q("ignored-signature"), 200, caller=None,
                 headers={"x-vos-ts": "1", "x-vos-sig": "AAAA", "x-vos-key": owner_pub}),
            Case("forged-caller", q("forged-caller"), 200, caller=None,
                 headers={"x-vos-caller": owner_pub}),
            Case("unknown-sandbox", f"/agent/nosuch-{tag}/?rc=unknown", 404),
            Case("legacy-path", f"/agent/?rc=legacy-{tag}", 404),
        ]

    ok = Case("owner-ok", q("owner-ok"), 200, key=owner, caller=owner_pub)
    out = [
        ok,
        Case("owner-replay", ok.path, 401, replay_of=ok),
        Case("owner-named", q("owner-named"), 200, key=owner, key_header=owner_pub, caller=owner_pub),
        Case("stale-ts", q("stale-ts"), 401, key=owner, ts_offset=-600),
        Case("future-ts", q("future-ts"), 401, key=owner, ts_offset=600),
        Case("wrong-spki", q("wrong-spki"), 401, key=owner, spki=bytes(32)),
        Case("wrong-path", q("wrong-path"), 401, key=owner, sign_path=q("wrong-path", rest="echo")),
        Case("wrong-body", q("wrong-body", rest="echo"), 400, method="POST", body=b"sent body!!",
             key=owner, sign_body=b"signed body"),
        Case("wrong-length", q("wrong-length", rest="echo"), 400, method="POST", body=b"sent body",
             key=owner, sign_body=b"signed body"),
        Case("websocket-kind", q("websocket-kind"), 401, key=owner, kind="websocket"),
        Case("other-as-owner", q("other-as-owner"), 401, key=other),
        Case("other-named", q("other-named"), 401, key=other, key_header=other_pub),
        Case("forged-caller", q("forged-caller"), 200, key=owner, caller=owner_pub,
             headers={"x-vos-caller": other_pub}),
        Case("unsigned", q("unsigned"), 401),
        Case("unknown-sandbox", f"/agent/nosuch-{tag}/?rc=unknown", 404, key=owner),
        Case("legacy-path", f"/agent/?rc=legacy-{tag}", 404, key=owner),
    ]
    if caller is not None:
        caller_pub = public_b64(caller)
        cok = Case("caller-ok", q("caller-ok"), 200, key=caller, key_header=caller_pub, caller=caller_pub)
        out += [
            cok,
            Case("caller-replay", cok.path, 401, replay_of=cok),
            Case("caller-unnamed", q("caller-unnamed"), 401, key=caller),
            Case("impostor", q("impostor"), 401, key=other, key_header=caller_pub),
            Case("caller-forged", q("caller-forged"), 200, key=caller, key_header=caller_pub,
                 caller=caller_pub, headers={"x-vos-caller": owner_pub}),
        ]
    return out


def bound_cases(a, host, port, spki, owner, caller):
    """The connection-binding cases (module docs): yields (name, status,
    want, reason or None), all but the last two on one connection."""
    tag = secrets.token_hex(4)
    owner_pub = public_b64(owner)
    conn = http.client.HTTPSConnection(host, port, timeout=60, context=context())

    def go(case, headers):
        conn.request(case.method, case.path, body=case.body or None, headers=headers)
        resp = conn.getresponse()
        return resp.status, resp.read().decode("utf-8", "replace"), resp.getheader("x-vos-conn-key")

    def path(name, rest=""):
        return f"/agent/{a.sandbox}/{rest}?rc={name}-{tag}"

    try:
        first = Case("nobind-first", path("nobind-first"), 200, key=owner, caller=owner_pub)
        status, text, ck = go(first, build_headers(first, spki))
        reason = judge(first, status, text) or (None if ck is None else f"x-vos-conn-key {ck!r}")
        yield first.name, status, first.want, reason
        unsigned = Case("nobind-unsigned", path("nobind-unsigned"), 401)
        status, text, _ = go(unsigned, {})
        yield unsigned.name, status, unsigned.want, judge(unsigned, status, text)
        if caller is not None:
            cpub = public_b64(caller)
            other = Case("nobind-other", path("nobind-other"), 200, key=caller, key_header=cpub, caller=cpub)
            status, text, _ = go(other, build_headers(other, spki))
            yield other.name, status, other.want, judge(other, status, text)
        # Last on this connection: the endpoint refuses it before its body,
        # and may then close the connection rather than read the body.
        post = Case("nobind-unsigned-post", path("nobind-unsigned-post", rest="echo"), 401, method="POST",
                    body=b"hello")
        status, text, _ = go(post, {"Content-Length": "5"})
        yield post.name, status, post.want, judge(post, status, text)
    finally:
        conn.close()
    bad = Case("bad-proof", path("bad-proof"), 401, key=owner,
               headers={"x-vos-conn-sig": base64.b64encode(bytes(64)).decode()})
    status, text = send(host, port, bad, build_headers(bad, spki))
    yield bad.name, status, bad.want, judge(bad, status, text)
    fresh = Case("fresh-unsigned", path("fresh-unsigned"), 401)
    status, text = send(host, port, fresh, {})
    yield fresh.name, status, fresh.want, judge(fresh, status, text)


def judge(case, status, text):
    """Returns None if the answer is the expected one, else the reason."""
    if status != case.want:
        return f"status {status}"
    if status != 200 or case.caller is ANY:
        return None
    try:
        seen = json.loads(text).get("caller")
    except (ValueError, AttributeError):
        return "the agent's answer is not a JSON object"
    if seen != case.caller:
        return f"the agent saw caller {seen!r}, expected {case.caller!r}"
    return None


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--endpoint", required=True, help="HOST:PORT")
    ap.add_argument("--access", required=True, choices=["restricted", "public"])
    ap.add_argument("--owner-key", required=True, help="the boot's owner key (PKCS#8 PEM)")
    ap.add_argument("--other-key", required=True, help="a key that is neither the owner nor a caller")
    ap.add_argument("--sandbox", required=True, help="the serving sandbox, running the demo agent")
    ap.add_argument("--caller-key", help="restricted: another listed caller key (caller cases)")
    a = ap.parse_args()
    if a.caller_key and a.access != "restricted":
        ap.error("--caller-key needs --access restricted")
    host, _, port = a.endpoint.rpartition(":")
    port = int(port or 443)

    owner = load_ed25519_pem(a.owner_key)
    other = load_ed25519_pem(a.other_key)
    caller = load_ed25519_pem(a.caller_key) if a.caller_key else None
    try:
        spki = endpoint_spki_sha256(host, port)
    except OSError as e:
        print(f"transport error: {e}", file=sys.stderr)
        return 3

    failed = 0
    for case in cases_for(a, owner, other, caller):
        case.sent_headers = build_headers(case, spki)
        try:
            status, text = send(host, port, case, case.sent_headers)
        except OSError as e:
            print(f"transport error in {case.name}: {e}", file=sys.stderr)
            return 3
        reason = judge(case, status, text)
        failed += reason is not None
        verdict = "ok" if reason is None else f"MISMATCH ({reason})"
        print(f"{case.name} HTTP {status} expected {case.want} {verdict}", flush=True)
    if a.access == "restricted":
        try:
            for name, status, want, reason in bound_cases(a, host, port, spki, owner, caller):
                failed += reason is not None
                verdict = "ok" if reason is None else f"MISMATCH ({reason})"
                print(f"{name} HTTP {status} expected {want} {verdict}", flush=True)
        except (OSError, http.client.HTTPException) as e:
            print(f"transport error in the binding cases: {e}", file=sys.stderr)
            return 3
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
