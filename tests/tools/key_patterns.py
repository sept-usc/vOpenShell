#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Prints, one per line, the strings that would show an Ed25519 private key
of `vopenshell keygen` (PKCS#8 PEM) if it leaked into a file, for the
secrecy checks of both end-to-end tests (`grep -F -f`):

  - the PEM armor `PRIVATE KEY`;
  - per key, its 32-byte seed in base64 and in base64url, each at the three
    byte offsets the seed can have in a longer encoded string (offset 0, 1
    or 2 modulo 3): the 42 characters that only the seed's bits decide, so
    the seed alone, padded or not, and the seed inside any longer base64
    string both match. The PKCS#8 body holds the seed at byte 16 (offset 1),
    so a PEM key, v1 or v2, matches too: those 42 characters are in its
    first line;
  - per key, its seed in lowercase and uppercase hex.

Usage: key_patterns.py KEY_FILE...       patterns on standard output
       key_patterns.py --self-test       checks this script on a fixed key

A file that is not an Ed25519 PKCS#8 PEM key fails the run (exit 1), so a
secrecy check never runs with fewer patterns than keys. The patterns are
secrets: write them to a private file and delete it after use. Standard
library only.
"""

import base64
import sys

# The DER of an Ed25519 PKCS#8 key up to the seed: SEQUENCE, version
# (0 for v1, RFC 8410; 1 for v2 with the public key attached, RFC 5958,
# which `vopenshell keygen` writes), the algorithm identifier (1.3.101.112)
# and the privateKey OCTET STRING holding the OCTET STRING of the 32-byte
# seed. v2 then holds [1] with the 32-byte public key.
PREFIX_V1 = bytes.fromhex("302e020100300506032b657004220420")
PREFIX_V2 = bytes.fromhex("3051020101300506032b657004220420")
PUBLIC_V2 = bytes.fromhex("812100")


def seed_of(der):
    """The 32-byte seed of an Ed25519 PKCS#8 DER in exactly one of the two
    forms, or None."""
    if len(der) == 48 and der[:16] == PREFIX_V1:
        return der[16:48]
    if len(der) == 83 and der[:16] == PREFIX_V2 and der[48:51] == PUBLIC_V2:
        return der[16:48]
    return None


def b64_forms(seed, encode):
    """The characters of encode(prefix + seed + suffix) that only the
    seed's bits decide, for a prefix of 0, 1 and 2 bytes: from the first
    character after the prefix's bits to the last before the suffix's."""
    out = []
    for k in (0, 1, 2):
        text = encode(bytes(k) + seed).decode()
        out.append(text[(8 * k + 5) // 6 : 8 * (k + len(seed)) // 6])
    return out


def patterns_of_pem(text):
    """The patterns of one PEM key, or raises ValueError."""
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    if not lines or lines[0] != "-----BEGIN PRIVATE KEY-----" or lines[-1] != "-----END PRIVATE KEY-----":
        raise ValueError("not a PKCS#8 PEM private key")
    body = "".join(lines[1:-1])
    der = base64.b64decode(body, validate=True)
    seed = seed_of(der)
    if seed is None:
        raise ValueError("not an Ed25519 PKCS#8 key")
    return (
        b64_forms(seed, base64.b64encode)
        + b64_forms(seed, base64.urlsafe_b64encode)
        + [seed.hex(), seed.hex().upper()]
    )


def self_test():
    # RFC 8032, test 1: the seed and its public key.
    seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    pub = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    v2 = bytes.fromhex("3051020101300506032b657004220420") + seed + bytes.fromhex("812100") + pub
    b64 = base64.b64encode(v2).decode()
    pem = "-----BEGIN PRIVATE KEY-----\n%s\n%s\n-----END PRIVATE KEY-----\n" % (b64[:64], b64[64:])
    got = patterns_of_pem(pem)
    assert len(got) == 8 and all(len(p) == 42 for p in got[:6]), got
    assert "nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2" in got, got
    assert "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2" in got, got
    assert seed.hex() in got and seed.hex().upper() in got, got
    # A JSON document that holds the seed in any of these forms matches;
    # one with only the public key, which evidence holds, does not.
    for leaked in (
        '{"callers":["nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A="]}',
        '{"callers":["nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"]}',
        '{"k":"%s"}' % seed.hex(),
        '{"k":"%s"}' % seed.hex().upper(),
        '{"pem":"%s\\n%s"}' % (b64[:64], b64[64:]),
        '{"k":"%s"}' % base64.b64encode(PREFIX_V1 + seed).decode(),
    ):
        assert any(p in leaked for p in got), leaked
    # The seed inside a longer base64 or base64url string matches at any
    # byte offset and whatever follows it.
    for encode in (base64.b64encode, base64.urlsafe_b64encode):
        for before in range(6):
            for after in range(4):
                blob = encode(bytes(range(0xF0, 0xF0 + before)) + seed + b"\xff" * after).decode()
                assert any(p in blob for p in got), (before, after, blob)
    public = '{"callers":["%s"],"hex":"%s"}' % (base64.b64encode(pub).decode(), pub.hex())
    assert not any(p in public for p in got), public
    # What is not an Ed25519 PKCS#8 PEM key is refused.
    for bad in (
        "",
        base64.b64encode(pub).decode() + "\n",
        pem.replace("PRIVATE KEY", "PUBLIC KEY"),
        pem.replace(b64[:64], b64[:60]),
        "-----BEGIN PRIVATE KEY-----\n%s\n-----END PRIVATE KEY-----\n"
        % base64.b64encode(bytes.fromhex("3051020101300506032b657104220420") + seed).decode(),
    ):
        try:
            patterns_of_pem(bad)
        except (ValueError, base64.binascii.Error):
            continue
        raise AssertionError("accepted: %r" % bad)
    print("key_patterns self-test: ok")


def main(argv):
    if argv == ["--self-test"]:
        self_test()
        return 0
    if not argv or any(a.startswith("-") for a in argv):
        print(__doc__.strip(), file=sys.stderr)
        return 2
    out = ["PRIVATE KEY"]
    for path in argv:
        try:
            with open(path, encoding="ascii") as f:
                out.extend(patterns_of_pem(f.read()))
        except (OSError, UnicodeDecodeError, ValueError, base64.binascii.Error) as e:
            print("%s: %s" % (path, e), file=sys.stderr)
            return 1
    sys.stdout.write("".join(p + "\n" for p in out))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
