# SPDX-License-Identifier: Apache-2.0
#
# Demo agent image for the vopenshell examples private-agent, public-service
# and allowlist-team.
#
# OpenShell's Docker driver requirements: a standard Linux base, a non-root
# USER, and a working directory (/sandbox) writable by that user. The driver
# replaces CMD/ENTRYPOINT with the sandbox `command` from deploy.toml, so the
# CMD below only documents the intended command.
#
# Build with scripts/build-demo-agent.sh (pinned base, fixed timestamps, so
# the image ID is reproducible).

FROM python:3.13-slim-trixie@sha256:bf44cdfcb76cd3b41e879bc058fc37ec5872002ccfde7fcb765e218cde0cd79c

RUN groupadd --gid 1500 agent \
    && useradd --uid 1500 --gid 1500 --home-dir /sandbox --no-create-home --shell /usr/sbin/nologin agent \
    && install -d -o 1500 -g 1500 -m 0750 /sandbox \
    && install -d -o 0 -g 0 -m 0755 /app

COPY --chmod=0444 server.py /app/server.py

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /sandbox
USER 1500:1500
EXPOSE 8080
CMD ["/usr/local/bin/python3", "/app/server.py", "--host", "127.0.0.1", "--port", "8080"]
