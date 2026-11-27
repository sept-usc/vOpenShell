# SPDX-License-Identifier: Apache-2.0
#
# Pi coding agent image for the vopenshell pi-agent example: Pi
# (@earendil-works/pi-coding-agent, pinned with every dependency by
# package-lock.json) and server.mjs, an HTTP service that runs Pi once per
# request, with the fixed tasks of tasks.mjs and their fixtures (tasks/),
# which the opencode-agent example shares (examples/agent-tasks).
#
# OpenShell's Docker driver requirements: a standard Linux base, a non-root
# USER, and a working directory (/sandbox) writable by that user. The driver
# replaces CMD/ENTRYPOINT with the sandbox `command` from deploy.toml, so the
# CMD below only documents the intended command.
#
# Nothing is installed with apt: the base already has bash, GNU grep and
# find, and Pi runs with PI_OFFLINE=1, so it never downloads fd or ripgrep;
# server.mjs refuses to enable Pi's grep and find tools, which need them.
#
# Build with scripts/build-pi-agent.sh (pinned base, locked dependencies,
# fixed timestamps, so the image ID is reproducible). It passes the shared
# tasks as the named build context `tasks` (--build-context
# tasks=examples/agent-tasks); a build without it fails.

FROM node:24-bookworm-slim@sha256:d6aa754f16b3197301076f047b5def2f02ea1dbbc2ca920407d46d7ec7f87b20

RUN groupadd --gid 1500 agent \
    && useradd --uid 1500 --gid 1500 --home-dir /sandbox --no-create-home --shell /usr/sbin/nologin agent \
    && install -d -o 1500 -g 1500 -m 0750 /sandbox \
    && install -d -o 0 -g 0 -m 0755 /app /opt/pi

WORKDIR /opt/pi
COPY --chmod=0444 package.json package-lock.json ./
# --ignore-scripts: no dependency runs code at build time. The npm cache and
# logs (which hold timestamps) and Node's compile cache (npm 11 writes V8
# code caches to /tmp/node-compile-cache, which differ between builds) are
# kept out of the layer.
RUN NODE_DISABLE_COMPILE_CACHE=1 npm ci --omit=dev --ignore-scripts --no-audit --no-fund \
        --no-update-notifier --cache /tmp/npm-cache \
    && rm -rf /tmp/npm-cache /tmp/node-compile-cache /root/.npm

COPY --chmod=0444 server.mjs pi-settings.json /app/
# The shared tasks and their fixtures, read-only (files 0444, directories
# 0555) whatever the modes in the build context. Symbolic --chmod needs a
# recent Dockerfile frontend; tested with the one built into Docker 29.1.3
# (buildx 0.30.1).
COPY --from=tasks --chmod=0444 tasks.mjs /app/
COPY --from=tasks --chmod=a=rX tasks/ /app/tasks/

# server.mjs sets Pi's variables for each run itself, so Pi does not depend
# on the image's ENV reaching the workload.
ENV NODE_ENV=production \
    PI_OFFLINE=1 \
    PI_SKIP_VERSION_CHECK=1 \
    PI_TELEMETRY=0

WORKDIR /sandbox
USER 1500:1500
EXPOSE 8080
ENTRYPOINT []
CMD ["/usr/local/bin/node", "/app/server.mjs", "--host", "127.0.0.1", "--port", "8080"]
