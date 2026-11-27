# SPDX-License-Identifier: Apache-2.0
#
# opencode coding agent image for the vopenshell opencode-agent example:
# opencode (https://opencode.ai, the Linux x86-64 baseline build that the
# npm package opencode-ai installs, pinned by package-lock.json), ripgrep
# (opencode's grep and glob tools run it) and server.mjs, an HTTP service
# that runs `opencode run` once per request, with the fixed tasks of
# tasks.mjs and their fixtures (tasks/), which the pi-agent example shares
# (examples/agent-tasks).
#
# /usr/local/bin/opencode is the opencode executable itself, a regular file:
# the openrouter provider profile's network rule names that path, and the
# OpenShell supervisor matches the executable the kernel reports for a
# process (/proc/<pid>/exe), so a link or a launcher script there would not
# match. (`npm install -g opencode-ai` would make /usr/local/bin/opencode a
# link to a copy of this binary under /usr/local/lib/node_modules.)
#
# opencode's configuration directory (XDG_CONFIG_HOME=/opt/opencode/config,
# set by server.mjs for each run) is read-only: opencode installs its plugin
# package from the npm registry into every writable configuration
# directory at start, and skips one it cannot write.
#
# OpenShell's Docker driver requirements: a standard Linux base, a non-root
# USER, and a working directory (/sandbox) writable by that user. The driver
# replaces CMD/ENTRYPOINT with the sandbox `command` from deploy.toml, so the
# CMD below only documents the intended command.
#
# Build with scripts/build-opencode-agent.sh (pinned base, locked and
# checksummed downloads, fixed timestamps, so the image ID is reproducible).
# It passes the shared tasks as the named build context `tasks`
# (--build-context tasks=examples/agent-tasks); a build without it fails.

FROM node:24-bookworm-slim@sha256:d6aa754f16b3197301076f047b5def2f02ea1dbbc2ca920407d46d7ec7f87b20 AS fetch

WORKDIR /fetch
COPY --chmod=0444 package.json package-lock.json ./
# npm ci checks the tarball against the lockfile's integrity hash;
# --ignore-scripts: nothing runs at install time. Only the binary leaves
# this stage.
RUN NODE_DISABLE_COMPILE_CACHE=1 npm ci --omit=dev --ignore-scripts --no-audit --no-fund \
        --no-update-notifier --cache /tmp/npm-cache \
    && install -D -m 0755 node_modules/opencode-linux-x64-baseline/bin/opencode /out/opencode

# The ripgrep release opencode 1.18.35 itself downloads (from github.com,
# which the sandbox does not reach) when no rg is on PATH; the checksum is
# the one the release publishes.
ADD --checksum=sha256:1c9297be4a084eea7ecaedf93eb03d058d6faae29bbc57ecdaf5063921491599 \
    https://github.com/BurntSushi/ripgrep/releases/download/15.1.0/ripgrep-15.1.0-x86_64-unknown-linux-musl.tar.gz \
    /fetch/ripgrep.tar.gz
RUN tar -xzf ripgrep.tar.gz \
    && install -D -m 0755 ripgrep-15.1.0-x86_64-unknown-linux-musl/rg /out/rg

FROM node:24-bookworm-slim@sha256:d6aa754f16b3197301076f047b5def2f02ea1dbbc2ca920407d46d7ec7f87b20

RUN groupadd --gid 1500 agent \
    && useradd --uid 1500 --gid 1500 --home-dir /sandbox --no-create-home --shell /usr/sbin/nologin agent \
    && install -d -o 1500 -g 1500 -m 0750 /sandbox \
    && install -d -o 0 -g 0 -m 0755 /app /opt/opencode /opt/opencode/config /opt/opencode/config/opencode

COPY --from=fetch --chmod=0755 /out/opencode /out/rg /usr/local/bin/
COPY --chmod=0444 package.json package-lock.json /opt/opencode/
# The static configuration (server.mjs adds the run's tool permissions with
# OPENCODE_CONFIG_CONTENT) and the .gitignore opencode would otherwise try
# to write into the configuration directory at start.
COPY --chmod=0444 opencode.json /opt/opencode/config/opencode/
RUN printf '%s\n' node_modules package.json package-lock.json bun.lock .gitignore \
        >/opt/opencode/config/opencode/.gitignore \
    && chmod 0444 /opt/opencode/config/opencode/.gitignore

COPY --chmod=0444 server.mjs /app/
# The shared tasks and their fixtures, read-only (files 0444, directories
# 0555) whatever the modes in the build context. Symbolic --chmod needs a
# recent Dockerfile frontend; tested with the one built into Docker 29.1.3
# (buildx 0.30.1).
COPY --from=tasks --chmod=0444 tasks.mjs /app/
COPY --from=tasks --chmod=a=rX tasks/ /app/tasks/

# server.mjs sets opencode's variables for each run itself, so opencode
# does not depend on the image's ENV reaching the workload.
ENV NODE_ENV=production \
    OPENCODE_DISABLE_AUTOUPDATE=1 \
    OPENCODE_DISABLE_MODELS_FETCH=1 \
    BUN_RUNTIME_TRANSPILER_CACHE_PATH=0

WORKDIR /sandbox
USER 1500:1500
EXPOSE 8080
ENTRYPOINT []
CMD ["/usr/local/bin/node", "/app/server.mjs", "--host", "127.0.0.1", "--port", "8080"]
