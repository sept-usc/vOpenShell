#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A relay in front of a vopenshell endpoint, for negative tests only.

  --mode tcp  forwards the bytes unchanged. The client's TLS session still
              ends at the endpoint, so the relay sees only ciphertext and the
              client verifies the endpoint it really talks to.
  --mode tls  terminates the client's TLS with its own certificate and opens
              its own TLS connection to the endpoint (no certificate check),
              forwarding the HTTP in between: a man in the middle that hands
              the client a genuine endpoint's evidence. The evidence binds the
              endpoint's TLS key, not the relay's, so verification must fail.

Prints "relay listening on HOST:PORT" when ready and runs until killed.
Standard library only (asyncio, one thread).
"""

import argparse
import asyncio
import ssl
import sys


async def pump(reader, writer):
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except (OSError, ssl.SSLError, asyncio.IncompleteReadError):
        pass
    finally:
        try:
            writer.close()
        except (OSError, RuntimeError):
            pass


async def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--listen", required=True, help="HOST:PORT to listen on")
    p.add_argument("--target", required=True, help="endpoint HOST:PORT")
    p.add_argument("--mode", choices=["tcp", "tls"], required=True)
    p.add_argument("--cert", help="certificate (PEM) the relay presents in tls mode")
    p.add_argument("--key", help="private key (PEM) of --cert")
    args = p.parse_args()

    server_ctx = client_ctx = None
    if args.mode == "tls":
        if not (args.cert and args.key):
            p.error("--mode tls needs --cert and --key")
        server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_ctx.load_cert_chain(args.cert, args.key)
        client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client_ctx.check_hostname = False
        client_ctx.verify_mode = ssl.CERT_NONE

    thost, tport = args.target.rsplit(":", 1)

    async def handle(creader, cwriter):
        try:
            ureader, uwriter = await asyncio.open_connection(
                thost, int(tport), ssl=client_ctx, server_hostname=thost if client_ctx else None
            )
        except (OSError, ssl.SSLError) as e:
            print(f"relay: cannot reach {args.target}: {e}", file=sys.stderr, flush=True)
            cwriter.close()
            return
        await asyncio.gather(pump(creader, uwriter), pump(ureader, cwriter))

    lhost, lport = args.listen.rsplit(":", 1)
    server = await asyncio.start_server(handle, lhost, int(lport), ssl=server_ctx)
    print(f"relay listening on {args.listen}", flush=True)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
