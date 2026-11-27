# Example: an interactive sandbox, Pi's terminal UI over a WebSocket

The owner deploys the [Pi coding agent](../pi-agent/README.md)'s terminal UI in restricted access, with the owner as the only caller, and declares the sandbox *interactive*: its callers get a terminal. `vopenshell term` opens a WebSocket session to the sandbox through the attested endpoint, and the caller works in Pi's terminal UI as on a local machine, with a model on OpenRouter. The session runs inside the sandbox, under the signed policy; the endpoint authorizes it once, by the signature of a listed caller key (here the owner's) on the upgrade request.

## Files

- `Dockerfile`, `terminal.mjs`: the image, `vopenshell/pi-terminal:vos1`. It starts from the [pi-agent](../pi-agent/README.md) image by its image ID and adds `/app/terminal.mjs`, a terminal server that uses only Node.js's standard library and util-linux's `script` (already in the base) for the pty. Nothing else changes: the same Pi 1.1.0, user (1500), workdir (`/sandbox`) and environment. `scripts/build-pi-terminal.sh` builds it (and the pi-agent image first, if that is missing or stale), tests it, and saves `out/images/pi-terminal-vos1.tar` and `out/pi-terminal-artifacts.json` ([scripts/README.md](../../scripts/README.md#pi-terminal-example-the-pi-image-plus-a-terminal-server)).
- `policy.yaml`: the pi-agent example's policy plus `/dev/pts` and `/dev/tty` read-write ([why](#the-policy)).
- `deploy.toml` (format 5): the boot's one sandbox, `pi-term`, from the uploaded tar, in restricted access with `callers = ["owner"]`, with `interactive = true`, the `openrouter` provider (`OPENROUTER_API_KEY = "env:OPENROUTER_API_KEY"`), Pi's settings ([below](#settings)), and two routes to the terminal server's port 7681: the default route `/agent/pi-term/` (its status, plain HTTP) and `term`, `/agent/pi-term--term/`, with `websocket = true` and `max_sessions = 1`.

## The two policy layers

- **Outer: vOpenShell's policy**, `[policy]` in `deploy.toml`, signed by the owner into ADMIT: `access = "restricted"` and `callers = ["owner"]` (the access mode must equal the VM's, and the owner's key is the only caller, so only the owner's signed calls and upgrades reach the sandbox), `interactive = true` ([what it means](#what-interactive-means)), the two routes above (the endpoint forwards nothing else, and at most one session on `term`), and the provider `openrouter`, whose key the CVM hands only to OpenShell's credential store. The release fixes the rest: one sandbox, one image and one deployment per boot, the image size limits, the endpoint's session limits, the gateway's settings, inbound TCP 443 only.
- **Inner: OpenShell's sandbox policy**, `policy.yaml`, signed verbatim into ADMIT and enforced by OpenShell's supervisor on everything a session starts: Landlock, user 1500, writes only to `/sandbox`, `/tmp` and the terminal devices, egress only to `openrouter.ai` ([the policy](#the-policy)). READBACK records the effective policy, which the verifier compares with the signed one (claims `policy.effective` and `policy.landlock`).

## Build, deploy, open a terminal

```shell
scripts/build-pi-terminal.sh   # builds the pi-agent image first if needed
read -rs OPENROUTER_API_KEY && export OPENROUTER_API_KEY   # not echoed, not in the shell history
vopenshell deploy --endpoint HOST:443 --owner-key ~/.vopenshell/owner.key \
    --manifest out/gcp-snp/prod/release.json --deploy examples/pi-terminal/deploy.toml
unset OPENROUTER_API_KEY
vopenshell term --endpoint HOST:443 --owner-key ~/.vopenshell/owner.key \
    --manifest out/gcp-snp/prod/release.json --access restricted \
    --expect-policy examples/pi-terminal/policy.yaml \
    /agent/pi-term--term/
```

`deploy` verifies the VM at stage `pre-deploy`, sends the key only after that verification passed, over the attested TLS connection, waits for the deployment to close (ledger event CLOSED) and verifies again at stage `deployed`; the boot then takes no other deployment. `vopenshell term` verifies the CVM first, at stage `deployed`, as `call` does, and connects only to a route the verified deployment declares with WebSocket sessions, of a sandbox declared interactive. It puts the local terminal in raw mode, sends each window size change, and restores the terminal when the session ends. Quit Pi with ctrl+d on an empty prompt; the session then ends. `vopenshell call ... GET /agent/pi-term/` shows the server's status.

## The terminal server

`terminal.mjs` listens on 127.0.0.1:7681:

- `GET /`: the configuration (`pi_version`, `provider`, `model`, `thinking`, `tools`, `idle_secs`, `max_secs`), whether a session is running, the `caller` key the endpoint verified and `uid`; never a secret.
- `GET /` with a WebSocket upgrade (RFC 6455): a terminal session, one at a time (503 for a second). Binary messages carry terminal bytes both ways; a text message `{"type": "resize", "cols": C, "rows": R}` sets the window size (C and R from 1 to 1000; another size is ignored, and `vopenshell term` sends a larger window as 1000). This is the vopenshell terminal protocol, which `vopenshell term` speaks.

Each session runs `script -q -f -e -c "<Pi>" /dev/null`: `script` opens a new pty and starts Pi on it as the leader of a new session. Pi runs as the pi-agent example's service runs it (offline, no session file, no extensions, skills, prompt templates, themes, context files, MCP servers or project-local files), in its interactive mode, in an empty working directory with a new `HOME`, agent directory and temporary directory (`TMPDIR`; Pi writes the full output of a long `!` command there) under `/tmp`, all removed after the session (also a directory the session made read-only). When the session's directory cannot be made (a full `/tmp`), the upgrade is answered 503 and the server keeps serving. The server waits up to a second for the client's first window size, so Pi draws its first screen at that size; a later resize runs `stty -F /dev/pts/N rows R cols C` on the session's pty, which sends Pi `SIGWINCH`.

A session ends when the caller quits Pi or closes the session, when the connection ends, after `PI_TERMINAL_IDLE_SECS` without a byte either way, or after `PI_TERMINAL_MAX_SECS` in all. The server sends a WebSocket Close before it ends the connection, terminates `script` by its own process ID (`script` passes `SIGTERM` on to Pi; `SIGKILL` after 3 s), so the kernel hangs the terminal up, and kills what the session left: as one session runs at a time, every process of its user that was not running when the server started (the server and its ancestors excepted), whatever its environment, each by its own process ID. It never signals a process group: OpenShell's sandbox refuses `kill()` of a group. The server must therefore be the sandbox's only program (the deploy file's `command`): it kills any other process of its user started after it, also a command run in the sandbox as that user from outside (`docker exec` in a local test, say) that is still running when a session ends. Each session's start and end are logged (the caller's key, the reason, byte counts), never its content. The endpoint applies its own session limits too (at most 4 hours, 900 s idle).

## What `interactive` means

`interactive = true` is the owner's signed declaration that callers of the sandbox get a terminal: what they type runs inside the sandbox, within its policy, and not only through a model. Here that is literal: besides prompts, Pi's terminal UI runs what follows `!` with bash, as user 1500 (`!ls /sandbox`). The verifier shows the declaration; it cannot check what the image serves, so it is the owner's statement, like the rest of the image.

- **What still holds.** The sandbox policy applies to everything the session starts: writes only to `/sandbox`, `/tmp` and the terminal devices; egress only to `openrouter.ai`. A terminal is not an escape from Landlock, seccomp or the network rules.
- **Your OpenRouter credits.** A command run with `!` descends from Node.js, so the policy's rule for `/usr/local/bin/node` lets it reach `openrouter.ai`, where the supervisor puts your key in place of the placeholder in its environment. Use a key with a spending limit.
- **Who gets the terminal.** Exactly the listed callers, here only the owner; keep it so, or list caller keys only for people you would give a shell in the sandbox (and leave the owner out of `callers` if the owner should not have one). Callers are not isolated from each other: every session runs as the same user (1500), one after another, so what one session writes to `/sandbox` the next can read or change. The server removes each session's own directory and kills every process the session left, but `/sandbox` is shared.
- **Job control.** Shell job control (`fg`, `bg`, ctrl+z) does not work in OpenShell sandboxes.

## The policy

It is [pi-agent's policy](../pi-agent/policy.yaml) with two more read-write paths. `/dev/pts`: `script` opens a new pty through `/dev/ptmx`, which Docker makes a link to `pts/ptmx`, and a resize opens the session's `/dev/pts/N`. `/dev/tty`: a program on the terminal may open its controlling terminal by that name. Both are devices of the sandbox's own container, not of the VM, and Landlock still refuses every other path under `/dev` that the policy does not list. The working directory, `/sandbox`, is listed read-write (`include_workdir: true`), and Landlock is a hard requirement.

## Settings

`[agent] env` in `deploy.toml` is signed into ADMIT with the rest of the deployment. The server does not start if a setting is invalid.

| Variable | Default | Meaning |
|---|---|---|
| `PI_TERMINAL_PROVIDER` | `openrouter` | Pi's `--provider` |
| `PI_TERMINAL_MODEL` | `nvidia/nemotron-3.5-lightning:free` | Pi's `--model` |
| `PI_TERMINAL_THINKING` | `off` | Pi's `--thinking` |
| `PI_TERMINAL_TOOLS` | empty: no tools | The model's tools (`--tools`), from `read`, `bash`, `edit`, `write` and `ls`; empty gives `--no-tools`. Pi's `!` runs commands the caller types either way |
| `PI_TERMINAL_IDLE_SECS` | `900` | A session ends after this many seconds without a byte either way, 1 to 14400 |
| `PI_TERMINAL_MAX_SECS` | `3600` | A session ends after this many seconds, 1 to 14400 |
| `PI_TERMINAL_SANDBOX` | none | The sandbox name `GET /` reports |

## What a passing verification covers

The evidence records the image ID (rebuild it with `scripts/build-pi-terminal.sh` to compare, and pin it with `--expect-image sha256:<image ID>` from `out/pi-terminal-artifacts.json`), the signed and effective policies, the provider's name and type, the settings above, the routes (`/agent/pi-term/` and `/agent/pi-term--term/` to port 7681, WebSocket sessions on the second, at most one), and the owner's declaration that the sandbox is interactive. It does not cover what happens inside a session after its upgrade: the session is authorized and verified once, at its start, and its bytes are protected by the attested TLS channel only. Keystroke timing is visible to anyone who sees the encrypted traffic.

## Tests

- `tests/e2e-local/pi_terminal_test.mjs`: the terminal server's tests, run in the image without a network by the build script (no model is called: Pi's terminal UI starts and draws without one): settings refused at start, the status route, refused upgrades, Pi at the first window size, a resize, a command run with `!`, one session at a time, every way a session ends (the client's Close or disconnect, the time limit, Pi's exit, a protocol error) leaving no process and no session directory behind, and what a session may leave: a long `!` command's output file, a read-only directory, processes that left the session or dropped its environment; a session directory that cannot be made (503), and the Close codes a client may send. Inside OpenShell, Landlock and seccomp apply too; the end-to-end tests check the terminal there.
