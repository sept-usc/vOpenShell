#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Sends one append request to attestd's Unix socket with a writer's
token, past the endpoint and the controller, to test that attestd and the
endpoint enforce the ledger themselves (tests/e2e-local, mock boots only:
there every writer runs as the test's uid and its token file is in the run
directory).

  attestd_append.py --socket SOCK --token-file FILE --admit-from EVIDENCE
      appends the ADMIT body that evidence bundle records, unchanged (a
      second ADMIT of a boot: attestd must refuse it, whatever the phase
      after GATEWAY_READY)
  attestd_append.py --socket SOCK --token-file FILE --fault WRITER REASON
      appends FAULT {"writer": WRITER, "reason": REASON}: a writer that
      records a FAULT, which the endpoint must act on (it ends every call
      and session and serves nothing more)

The request is one line of JSON (crates/protocol/src/attestd_api.rs):
{"op":"append","kind":KIND,"body":BODY,"token":TOKEN}, the body in
canonical form. Prints attestd's answer line and exits 0 for any answer,
3 on a transport error. Standard library only.
"""

import argparse
import json
import socket
import sys


def canon(v):
    """Canonical JSON as crates/protocol writes it (raw_deploy.py)."""
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def recorded_admit(path):
    with open(path, encoding="utf-8") as f:
        bundle = json.load(f)
    for ev in bundle["ledger"]:
        if ev["kind"] == "ADMIT":
            return ev["body"]
    raise SystemExit(f"{path}: no ADMIT")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--socket", required=True, help="attestd's Unix socket")
    p.add_argument("--token-file", required=True, help="the writer's token file")
    what = p.add_mutually_exclusive_group(required=True)
    what.add_argument("--admit-from", metavar="EVIDENCE", help="append the ADMIT this evidence bundle records")
    what.add_argument("--fault", nargs=2, metavar=("WRITER", "REASON"), help="append a FAULT")
    a = p.parse_args()
    with open(a.token_file, encoding="ascii") as f:
        token = f.read().strip()
    if a.admit_from:
        kind, body = "ADMIT", recorded_admit(a.admit_from)
    else:
        kind, body = "FAULT", {"writer": a.fault[0], "reason": a.fault[1]}
    line = '{"op":"append","kind":%s,"body":%s,"token":%s}\n' % (
        json.dumps(kind), canon(body), json.dumps(token))
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(30)
            s.connect(a.socket)
            s.sendall(line.encode())
            answer = b""
            while not answer.endswith(b"\n"):
                chunk = s.recv(65536)
                if not chunk:
                    break
                answer += chunk
    except OSError as e:
        print(f"transport error: {e}")
        return 3
    print(answer.decode("utf-8", "replace").strip())
    return 0


if __name__ == "__main__":
    sys.exit(main())
