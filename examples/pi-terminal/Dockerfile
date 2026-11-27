# SPDX-License-Identifier: Apache-2.0
#
# Image of the pi-terminal example: the pi-agent example's image (Pi
# 1.1.0, examples/pi-agent) plus /app/terminal.mjs, a terminal server that
# runs Pi's terminal UI on a pty (util-linux's `script`, in the base) over a
# WebSocket. Nothing else changes: the same user (1500), workdir
# (/sandbox), environment and files; the command (documented below; the
# deploy file's `command` is what runs) starts the terminal server instead
# of the HTTP service.
#
# Build with scripts/build-pi-terminal.sh. It passes the pi-agent image by
# its ID, PI_AGENT_IMAGE=vopenshell/pi-agent:vos1@sha256:<image ID>
# (BuildKit takes it from the local image store and fails if the ID
# differs), and fixes file times, so the image ID is reproducible for the
# same pi-agent image.

ARG PI_AGENT_IMAGE
FROM ${PI_AGENT_IMAGE}

COPY --chmod=0444 terminal.mjs /app/

EXPOSE 7681
CMD ["/usr/local/bin/node", "/app/terminal.mjs", "--host", "127.0.0.1", "--port", "7681"]
