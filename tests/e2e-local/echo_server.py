#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""An HTTP echo upstream for the local end-to-end test (tests/e2e-local):
the one destination a sandbox's policy allows besides the example's rules,
the positive control of the egress checks.

Answers every POST with 200 and the JSON `{"data": <body>, "path": <path>}`,
so a call through the demo agent's `POST /relay` shows the body as it left
the sandbox, and every GET with 200 and `{"path": <path>}`. It logs one
line per request to stderr (`POST <path> <body as JSON string>`, `GET
<path>`), so the test can also show what never reached the upstream.

It must listen on a non-loopback host address the sandbox's policy may name
(for example the docker0 bridge address): vopenshell refuses loopback and
link-local endpoints before ADMIT, and the upstream supervisor refuses them
at run time. Standard library only.

Usage: echo_server.py --listen HOST:PORT
Prints "echo listening on HOST:PORT" when ready and runs until killed.
"""

import argparse
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY = 1 << 20


class Handler(BaseHTTPRequestHandler):
    server_version = "vos-e2e-echo"
    sys_version = ""

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = -1
        if length < 0 or length > MAX_BODY:
            self.send_error(400)
            return
        body = self.rfile.read(length).decode("utf-8", "replace")
        sys.stderr.write("POST %s %s\n" % (self.path, json.dumps(body)))
        sys.stderr.flush()
        out = json.dumps({"data": body, "path": self.path}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def do_GET(self):
        sys.stderr.write("GET %s\n" % self.path)
        sys.stderr.flush()
        out = json.dumps({"path": self.path}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, fmt, *args):
        pass


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--listen", required=True, help="HOST:PORT to listen on")
    a = p.parse_args()
    host, _, port = a.listen.rpartition(":")
    server = ThreadingHTTPServer((host, int(port)), Handler)
    print(f"echo listening on {a.listen}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
