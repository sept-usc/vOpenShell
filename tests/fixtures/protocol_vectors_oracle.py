#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Independent oracle for the vopenshell-protocol test vectors.

Recomputes, with the Python standard library only, the fixed vectors that
crates/protocol/src/vectors.rs asserts, prints them, and compares them with
that file. Run: python3 tests/fixtures/protocol_vectors_oracle.py

The comparison reads only the string literals of vectors.rs, never its
code: every printed digest (64 or more hex digits) must be a hex string of
vectors.rs, and every hex string of 64 or more digits in vectors.rs must be
printed, as a digest or inside a canonical encoding (the fixed inputs such
as "44..44"). Every printed canonical encoding must be a string literal of
vectors.rs, or consecutive literals joined (concat!), except those named in
CANONICAL_DIGEST_ONLY, which vectors.rs checks only through a digest the
comparison covers. Any difference, a format changed on one side only, fails
the run (exit 1) and names the vector. Each run first checks that the
comparison finds one changed digit of a digest, and one changed character
of a canonical encoding, on either side.

The Ed25519 public keys below are the raw keys of the secret keys [1]*32
(owner) and [2]*32 (caller); they are data here, nothing is signed.

Every structure here is a JSON object. The Rust parsers also refuse any
second encoding of a value that canonical JSON alone would allow, such as a
struct written as an array of its fields: the parsed value must re-encode to
the input bytes (crates/protocol/src/canonical.rs). That rule adds no vector.
"""
import hashlib
import json
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
VECTORS_RS = os.path.join(HERE, "..", "..", "crates", "protocol", "src", "vectors.rs")
# The printed lines, for the comparison with vectors.rs.
OUT = []


def emit(line):
    OUT.append(line)
    print(line)


def canon(v):
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def lp(b):
    return struct.pack(">I", len(b)) + b


def sha256(b):
    return hashlib.sha256(b).digest()


def sha512(b):
    return hashlib.sha512(b).digest()


def event_digest(seq, kind, body):
    return sha256(b"vopenshell.ev.v1\0" + struct.pack(">Q", seq) + lp(kind.encode()) + lp(canon(body)))


def extend(old, d):
    return sha256(old + d)


OWNER_PUB = "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w="
CALLER_PUB = "gTl3Dqh9F19Wo1Rmw0x+zMuNipG07jeiXfYPW4/Js5Q="

# Ledger: GENESIS, OWNER_KEY (access mode), ENDPOINT_KEY.
boot_id = bytes.fromhex("00112233445566778899aabbccddeeff")
genesis = {
    "boot_id": boot_id.hex(),
    "platform": "gcp-snp",
    "release_id": "unmeasured",
    "pcr8_start": "00" * 32,
    "attestd_version": "0.1.0",
}
owner = {"owner_pubkey_b64": OWNER_PUB, "access": "restricted"}
endpoint = {"spki_sha256": sha256(b"spki").hex()}
events = [("GENESIS", genesis), ("OWNER_KEY", owner), ("ENDPOINT_KEY", endpoint)]
head = b"\0" * 32
for seq, (kind, body) in enumerate(events):
    d = event_digest(seq, kind, body)
    emit(f"event[{seq}] {kind} canonical={canon(body).decode()}")
    emit(f"event[{seq}] digest={d.hex()}")
    head = extend(head, d)
    emit(f"head after {seq}={head.hex()}")

# GENESIS of a gcp-tdx boot: the same body with the other platform tag.
genesis_tdx = dict(genesis, platform="gcp-tdx")
emit(f"genesis gcp-tdx canonical={canon(genesis_tdx).decode()}")
emit(f"genesis gcp-tdx digest@0={event_digest(0, 'GENESIS', genesis_tdx).hex()}")

# Deployment events with fixed bodies.
gateway_ready = {
    "gateway_version": "openshell-gateway 0.1.3",
    "gateway_toml_sha256": "33" * 32,
    "ca_cert_sha256": "44" * 32,
    "ca_key_destroyed": True,
    "provision_cert_sha256": "66" * 32,
    "provision_cert_not_after": 1760086400,
}
emit(f"gateway_ready canonical={canon(gateway_ready).decode()}")
emit(f"gateway_ready digest@3={event_digest(3, 'GATEWAY_READY', gateway_ready).hex()}")

# IMAGE: the image ID.
image = {"image_id": "sha256:" + "88" * 32, "repo_digests": []}
emit(f"image canonical={canon(image).decode()}")
emit(f"image digest@5={event_digest(5, 'IMAGE', image).hex()}")

# The sandbox's service routes as READBACK records them, and the state
# CLOSED repeats, with services_sha256 = SHA-256(canonical(services)).
services = [
    {"name": "", "target_port": 8080, "authorization_mode": "strip"},
    {"name": "term", "target_port": 7681, "authorization_mode": "strip"},
]
emit(f"services canonical={canon(services).decode()}")
services_sha256 = sha256(canon(services))
emit(f"services_sha256={services_sha256.hex()}")
state = {
    "sandbox": "demo",
    "admission": {
        "state": "accepted",
        "policy_version": 1,
        "policy_hash": "abc",
        "config_revision": 2,
        "provider_env_revision": 3,
    },
    "effective_policy_sha256": sha256(b'{"version":1}').hex(),
    "settings_sha256": sha256(b'{"settings":{}}').hex(),
    "services_sha256": services_sha256.hex(),
}
# CLOSED: the identity destroyed, both probes refused, the sandbox state and
# SHA-256(canonical(READBACK.settings_global)) repeated.
settings_global = {"settings": {"agent_policy_proposals_enabled": "false"}}
settings_global_sha256 = sha256(canon(settings_global))
emit(f"settings_global_sha256={settings_global_sha256.hex()}")
closed = {
    "destroyed": ["provision-cli-home", "provision-client-key", "provision-client-key-file"],
    "admin_rpc_without_cert_refused": True,
    "server_cert_as_client_refused": True,
    "sandbox": state,
    "settings_global_sha256": settings_global_sha256.hex(),
}
emit(f"closed canonical={canon(closed).decode()}")
emit(f"closed digest@7={event_digest(7, 'CLOSED', closed).hex()}")

live = {
    "containers": [
        {
            "id": "c1",
            "name": "sandbox-demo",
            "running": True,
            "started_at": "2026-10-06T00:00:00.000000000Z",
            "restart_count": 0,
            "image_id": "sha256:00",
            "role": "workload",
            "owner": "demo",
        }
    ],
    "units": {"dockerd": "aa", "openshell_gateway": "bb", "vopenshell_guest": "cc"},
}
live_hash = sha256(canon(live))
emit(f"live_hash={live_hash.hex()}")

nonce = bytes(range(32))
ak = sha256(b"ak-public")
spki = sha256(b"spki")
rd = sha512(
    b"vopenshell.rd.v1\0" + lp(nonce) + boot_id + ak + spki + live_hash + struct.pack(">Q", 3) + head
)
emit(f"rd={rd.hex()}")
report = b"\x5a" * 1184
qd = sha256(b"vopenshell.qd.v1\0" + rd + sha256(report))
emit(f"qd={qd.hex()}")
# qd hashes the whole hardware evidence blob, whatever its length: here a
# blob of the size of a gcp-tdx quote (6173 bytes), not an SNP report.
tdx_quote = b"\xa5" * 6173
qd_tdx = sha256(b"vopenshell.qd.v1\0" + rd + sha256(tdx_quote))
emit(f"qd tdx-quote-sized={qd_tdx.hex()}")


def route(name, port, websocket, max_request_bytes, max_sessions):
    return {
        "name": name,
        "port": port,
        "websocket": websocket,
        "max_request_bytes": max_request_bytes,
        "max_sessions": max_sessions,
    }


# Deploy request v5: restricted with one caller, an uploaded image, a
# provider and the sandbox with two routes.
req = {
    "version": 5,
    "boot_id": "11" * 16,
    "access": "restricted",
    "callers": [CALLER_PUB],
    "image": {"upload": {"tar_sha256": "77" * 32, "tar_size": 1024}},
    "providers": [{"name": "gh", "type": "github"}],
    "sandbox": {
        "name": "demo",
        "policy_yaml": "version: 1\n",
        "command": ["python3", "-m", "http.server", "8080"],
        "env": {"LOG_LEVEL": "info"},
        "services": [route("", 8080, False, 4194304, 0), route("term", 7681, True, 1048576, 1)],
        "interactive": True,
    },
}
emit(f"deploy_upload canonical={canon(req).decode()}")
deploy_digest = sha256(canon(req))
emit(f"deploy_upload_digest={deploy_digest.hex()}")
emit(f"deploy_upload_msg_sha256={sha256(b'vopenshell.deploy.v5' + bytes([0]) + deploy_digest).hex()}")


# Call signature v2: the kind, the declared body length and SHA-256 and a
# 16-byte nonce are signed instead of the body.
def call_v2(kind, method, path, body, nonce, ts):
    return (
        b"vopenshell.call.v2\0"
        + kind
        + b"\0"
        + method
        + b"\0"
        + path
        + b"\0"
        + str(len(body)).encode()
        + b"\0"
        + sha256(body)
        + b"\0"
        + nonce
        + b"\0"
        + str(ts).encode()
        + b"\0"
        + spki
    )


call_v2_request = call_v2(b"request", b"POST", b"/agent/demo--api/run?x=1", b'{"q":1}', bytes(range(16)), 1760000000)
emit(f"call_v2_request_msg_sha256={sha256(call_v2_request).hex()}")
call_v2_websocket = call_v2(b"websocket", b"GET", b"/agent/demo--term/", b"", bytes(range(16, 32)), 1760000001)
emit(f"call_v2_websocket_msg_sha256={sha256(call_v2_websocket).hex()}")



# ---------------------------------------------------------------- comparison with vectors.rs

HEX = re.compile(r"(?<![0-9a-f])[0-9a-f]{64,}(?![0-9a-f])")
# The printed canonical encodings that vectors.rs holds in no string
# literal, each with how vectors.rs checks it instead.
CANONICAL_DIGEST_ONLY = {
    "event[1] OWNER_KEY": "a format! string; the event's digest",
    "event[2] ENDPOINT_KEY": "the event's digest",
}
ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "0": "\0", "\\": "\\", "'": "'", '"': '"'}


def rust_strings(src):
    """The decoded string literals of a Rust source file: ordinary and byte
    strings with their escapes (a backslash before a line break skips the
    break and the next line's leading whitespace) and raw strings r#"..."#.
    Comments and character literals are skipped. Enough for vectors.rs,
    which uses no other literal forms; an escape this does not know fails
    the run."""
    out, i, n = [], 0, len(src)
    while i < n:
        c = src[i]
        if src.startswith("//", i):
            i = src.find("\n", i)
            i = n if i < 0 else i
        elif src.startswith("/*", i):
            i = src.index("*/", i) + 2
        elif re.match(r"b?r#*\"", src[i:]) and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")):
            m = re.match(r"b?r(#*)\"", src[i:])
            end = src.index('"' + m.group(1), i + m.end())
            out.append(src[i + m.end() : end])
            i = end + 1 + len(m.group(1))
        elif c == '"' or (src.startswith('b"', i) and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_"))):
            i += 1 if c == '"' else 2
            buf = []
            while src[i] != '"':
                if src[i] == "\\":
                    e = src[i + 1]
                    if e == "\n":
                        i += 2
                        while src[i] in " \t\n\r":
                            i += 1
                        continue
                    if e == "x":
                        buf.append(chr(int(src[i + 2 : i + 4], 16)))
                        i += 4
                        continue
                    if e == "u":
                        end = src.index("}", i)
                        buf.append(chr(int(src[i + 3 : end], 16)))
                        i = end + 1
                        continue
                    buf.append(ESCAPES[e])
                    i += 2
                else:
                    buf.append(src[i])
                    i += 1
            out.append("".join(buf))
            i += 1
        elif c == "'" and re.match(r"'(\\.|[^\\'])'", src[i:]):
            i += len(re.match(r"'(\\.|[^\\'])'", src[i:]).group(0))
        else:
            i += 1
    return out


def held(value, literals):
    """value is one literal, or consecutive literals joined."""
    for i in range(len(literals)):
        joined, j = literals[i], i
        while value.startswith(joined):
            if joined == value:
                return True
            j += 1
            if j == len(literals):
                break
            joined += literals[j]
    return False


def compare(lines, rust_src):
    """The numbers of printed digests and of canonical encodings compared,
    and the differences from vectors.rs."""
    literals = rust_strings(rust_src)
    rust_hex = set()
    for literal in literals:
        rust_hex.update(HEX.findall(literal))
    text = "\n".join(lines)
    problems, digests, canonicals = [], 0, 0
    for line in lines:
        name, sep, value = line.partition(" canonical=")
        if sep:
            if name in CANONICAL_DIGEST_ONLY:
                continue
            canonicals += 1
            if not held(value, literals):
                problems.append(f"{name}: the oracle encodes {value}, which no string literal of vectors.rs holds")
            continue
        name, sep, value = line.partition("=")
        if sep and re.fullmatch(r"[0-9a-f]{64,}", value):
            digests += 1
            if value not in rust_hex:
                problems.append(f"{name}: the oracle computes {value}, which vectors.rs does not hold")
    for h in sorted(rust_hex):
        if h not in text:
            problems.append(f"vectors.rs holds {h}, which the oracle does not compute")
    printed = {l.partition(" canonical=")[0] for l in lines}
    for name in sorted(set(CANONICAL_DIGEST_ONLY) - printed):
        problems.append(f"{name}: named in CANONICAL_DIGEST_ONLY but not printed")
    return digests, canonicals, problems


def comparison_can_fail(lines, rust_src):
    """One changed digit of a digest, and one changed character of a
    canonical encoding that vectors.rs holds whole, in vectors.rs or in the
    oracle's output, are found."""
    found = []
    line = next(l for l in lines if re.fullmatch(r"[^=]+=[0-9a-f]{64}", l))
    name, _, value = line.partition("=")
    changed = value[:-1] + ("1" if value[-1] == "0" else "0")
    assert value in rust_src, value
    found.append(compare(lines, rust_src.replace(value, changed))[2])
    found.append(compare([f"{name}={changed}" if l == line else l for l in lines], rust_src)[2])
    line = next(l for l in lines if " canonical=" in l and l.partition(" canonical=")[2] in rust_src)
    name, _, value = line.partition(" canonical=")
    k = next(i for i, c in enumerate(value) if c.isalpha())
    changed = value[:k] + value[k].swapcase() + value[k + 1 :]
    found.append(compare(lines, rust_src.replace(value, changed))[2])
    found.append(compare([f"{name} canonical={changed}" if l == line else l for l in lines], rust_src)[2])
    return all(found)


rust_src = open(VECTORS_RS, encoding="utf-8").read()
digests, canonicals, problems = compare(OUT, rust_src)
if not comparison_can_fail(OUT, rust_src):
    problems.append("the comparison does not find a changed digit or character (self-check)")
if problems:
    print("MISMATCH with crates/protocol/src/vectors.rs:", file=sys.stderr)
    for p in problems:
        print(f"  {p}", file=sys.stderr)
    sys.exit(1)
print(
    f"ok: the {digests} digests and {canonicals} canonical encodings above and every hex string"
    " of crates/protocol/src/vectors.rs agree"
)
