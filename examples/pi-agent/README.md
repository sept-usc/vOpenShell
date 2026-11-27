# Example: restricted to the owner, the Pi coding agent with a model on OpenRouter

The [Pi coding agent](https://pi.dev) (npm package `@earendil-works/pi-coding-agent` 1.1.0) behind a small HTTP service, deployed in restricted access with the owner as its only caller. The owner verifies the CVM, deploys the agent with an OpenRouter API key, and calls `POST /agent/pi/prompt`; each call runs Pi once, with the provider and model the signed deployment names, and answers with Pi's final message.

A second deploy file, `deploy-tasks.toml`, turns on Pi's tools (read, write, edit, bash) and four fixed coding tasks. `POST /agent/pi-tasks/task` runs one of them in a fresh workspace and then checks the result itself, without trusting what the agent says it did ([tasks](#tasks-checked-without-trusting-the-agent)). Read [what the tools change](#what-the-tools-change) before you deploy it.

Files:

- `Dockerfile`, `package.json`, `package-lock.json`, `server.mjs`, `pi-settings.json`, and the fixed tasks the opencode example shares, [`../agent-tasks/`](../agent-tasks/README.md): the image. `tasks.mjs` there defines the tasks and their checks; `tasks/<name>/` holds each task's prompt and starting files. `scripts/build-pi-agent.sh` builds it as `vopenshell/pi-agent:vos1` and saves `out/images/pi-agent-vos1.tar` (105 MiB) and `out/pi-agent-artifacts.json` (image ID, tar SHA-256, Pi version, SHA-256 of the lockfile). The base image `node:24-bookworm-slim` is pinned by digest; `package-lock.json` pins Pi and all its dependencies (146 npm tarballs) by version and SHA-512, and `npm ci --ignore-scripts` installs them without running any package's install script. The build fixes file times, so a rebuild with the same BuildKit gives the same image ID ([scripts/README.md](../../scripts/README.md#pi-example-locked-npm-dependencies)). The service runs as user 1500 with `/sandbox` as working directory, listens on 127.0.0.1:8080 and uses only Node.js's standard library.
- `policy.yaml`: OpenShell policy. Landlock is required; the system, `/app` and `/opt/pi` are read-only, `/sandbox` and `/tmp` writable. The only egress is HTTPS REST to `openrouter.ai:443` from `/usr/local/bin/node`, read-write, with L7 enforcement ([why](#why-the-policy-has-a-rule-for-nodejs)).
- `deploy.toml` (format 5): the boot's one sandbox, `pi`, from the uploaded tar, in restricted access with `callers = ["owner"]`, with the provider `openrouter` (type `openrouter`, credential `OPENROUTER_API_KEY = "env:OPENROUTER_API_KEY"`). Its `env` sets what Pi runs ([settings](#settings)); Pi gets no tools.
- `deploy-tasks.toml`: the same image, policy and provider, the sandbox `pi-tasks` with Pi's tools `read,write,edit,bash`, the four tasks, the model `nvidia/nemotron-3-ultra-550b-a55b:free` ([why](#model)), a time limit of 240 s and a cap of 200000 tokens per run.

A boot takes one deployment: deploy one of these files per boot.

```shell
scripts/build-pi-agent.sh
read -rs OPENROUTER_API_KEY && export OPENROUTER_API_KEY   # not echoed, not in the shell history
vopenshell deploy --endpoint HOST:443 --owner-key ~/.vopenshell/owner.key \
    --manifest out/gcp-snp/prod/release.json --deploy examples/pi-agent/deploy.toml
unset OPENROUTER_API_KEY
vopenshell call --endpoint HOST:443 --owner-key ~/.vopenshell/owner.key \
    --manifest out/gcp-snp/prod/release.json --access restricted \
    --expect-policy examples/pi-agent/policy.yaml \
    -H 'Content-Type: application/json' -d '{"prompt": "Reply with exactly: pong"}' \
    POST /agent/pi/prompt
```

`deploy` verifies the VM at stage `pre-deploy`, reads the key from `OPENROUTER_API_KEY` and sends it only after that verification passed, over the attested TLS connection, then waits for the deployment to close and verifies again at stage `deployed`. A secrets file works too: `--secrets FILE` (mode 0600) with `[providers.openrouter]` and `OPENROUTER_API_KEY = "..."`, which wins over the `env:` reference in `deploy.toml` (that variable is then not read). In the CVM the key goes only to OpenShell's credential store; the ledger records the provider's name and type, not the key. `call` verifies again, at stage `deployed`, before every request.

The commands assume `vopenshell` is on your `PATH` (see [Installation](../../README.md#quick-start)) and a VM started in restricted access with your owner key ([deploy README](../../platforms/gcp-snp/deploy/README.md)).

## The two policy layers

- **Outer: vOpenShell's policy**, `[policy]` in the deploy file, signed by the owner into ADMIT: `access = "restricted"` and `callers = ["owner"]` (the access mode must equal the VM's, and the owner's key is the only caller, so only the owner's signed calls reach the agent), one route, `""`, to port 8080 (`/agent/pi/`), and the provider `openrouter`, whose credential the CVM hands only to OpenShell's credential store. `[agent]` (command, `env`) and `[agent.image]` are signed with it. The release fixes the rest: one sandbox, one image and one deployment per boot, the [image limits](#image-upload), the gateway's settings, inbound TCP 443 only.
- **Inner: OpenShell's sandbox policy**, `policy.yaml`, signed verbatim into ADMIT and enforced by OpenShell's supervisor: Landlock is required; the system, `/app` and `/opt/pi` are read-only, `/sandbox` and `/tmp` writable; the only egress is HTTPS REST to `openrouter.ai:443` from `/usr/local/bin/node` ([why](#why-the-policy-has-a-rule-for-nodejs)). The provider adds its profile's rule to it ([below](#why-the-policy-has-a-rule-for-nodejs)). READBACK records the effective policy, which the verifier compares with the signed one (claims `policy.effective` and `policy.landlock`).

## Image upload

The image is uploaded as a tar of at most 1 GiB (1,073,741,824 bytes). A deploy refused before ADMIT records nothing, and the boot takes a corrected deploy.

`deploy.toml` names the tar that `scripts/build-pi-agent.sh` saves (`[agent.image] tar`). `deploy` hashes it and signs its SHA-256 and size into the request (ADMIT), then streams it over the attested TLS connection. The CVM refuses a tar that does not match, scans it, records ADMIT, loads it and records its image ID in IMAGE. The image ID is the one in `out/pi-agent-artifacts.json`, and the build is reproducible, so a reader can rebuild the image and pin it with `--expect-image sha256:<image ID>`.

## What the agent answers

Routes, after `/agent/pi`:

- `GET /`: the service's configuration: `pi_version` (`1.1.0`), `provider`, `model`, `thinking`, `tools` (`[]` with `deploy.toml`), `tasks` (`[]`), `timeout_ms`, `max_tokens`, the `caller` key the endpoint verified, `uid` (1500).
- `GET /healthz`: `{"status": "ok"}`.
- `POST /prompt`: a JSON body of exactly `{"prompt": "..."}`, or plain text, at most 256 KiB. The answer is 200 with `answer` (Pi's final text), `stop_reason` (`stop`), `usage`, `response_model`, `response_id` (OpenRouter's ID of the generation) and `duration_ms`. A run Pi could not finish answers 502 with `stop_reason` `error` or `aborted` and Pi's `error` text; a run over `PI_AGENT_TIMEOUT_MS` answers 504; a body with another field, such as `model`, or an empty prompt answers 400 and a larger body 413; a call while `PI_AGENT_MAX_RUNS` runs are in progress answers 429.
- `POST /stream`: the same run, with the same body rules and refusals, answered as a `text/event-stream` while Pi runs: `run` (the settings), Pi's own JSON events for the answer's text (`message_update` with a `text_delta`) and for each finished assistant message (`message_end`), a comment line after 15 s without an event, and last `done`, which holds `POST /prompt`'s answer and the `status` it would have had (200, 502, 504). The answer is chunked, so the route needs HTTP/1.1 (505 for HTTP/1.0). A caller that goes away stops Pi; the end of its side of the connection (a FIN, not only a reset) counts as leaving, because that is how OpenShell's relay passes on a caller that left. The vopenshell endpoint never half-closes towards the agent while a call runs; a client that calls the service directly must not half-close after its request either.
- `GET /blocked`: tries `https://pi.dev/api/latest-version`, which the policy does not allow. The answer says `"denied": true` with `"failure": "policy_denied"` and `"errno": "EACCES"` only when the sandbox refused the connection, and names a DNS failure, a timeout or a refused connection otherwise.
- `POST /task`: only when `PI_AGENT_TASKS` names tasks (otherwise 403). A JSON body of exactly `{"task": "<name>"}`; anything else, or a task the deployment does not enable, answers 400. The answer is 200 once Pi finished and the check ran, whatever its verdict: `passed`, `check` (what the service checked and found), `answer` (Pi's final text), `tool_calls` (each call's `tool`, `args`, `is_error` and `output`, cut to a few hundred characters), `usage` and `cost` (summed over the run's model calls; `cost` is Pi's estimate from its built-in price list), `response_ids` (OpenRouter's IDs of the generations, to look up what was billed), `attempts`, `duration_ms` and `model`. A run whose model calls failed after Pi's retries is started once more in a fresh workspace if at least 45 s of the time limit (besides the check's share) and a quarter of `PI_AGENT_MAX_TOKENS` are left; the retry gets only what is left of both. If that fails too, the call answers 502, and a run over the time limit 504.

The service stops Pi after `PI_AGENT_TIMEOUT_MS` (240 s by default). The endpoint passes answers on as they arrive and ends a call after 3600 seconds, so the limit may be up to 3500 s. `deploy-tasks.toml` sets 240 s for a whole task, its retry and its check included, within `vopenshell call`'s default wait of 300 s; for a longer limit, call with `--timeout SECS`. The check keeps 30 s of the limit, or a quarter of a limit under 120 s, and its runs of what the agent wrote stop at the limit. A request body that ends before its declared end (the endpoint or the caller aborted it) runs nothing. With the free model of `deploy.toml`, short answers took between 1 and 36 seconds in our runs (2026-10-08). Free models are rate-limited and can be withdrawn; a model request that fails after Pi's retries makes the call answer 502.

Each run gets a new agent directory, temporary directory (`TMPDIR`; Pi keeps the full output of a long bash command there) and an empty working directory under `/tmp` (a task: a workspace under `/sandbox/tasks`), removed afterwards, also when the run made a directory read-only, and Pi saves no session, so no Pi state of one call reaches the next. When a run ends, the service kills every process still carrying the run's marker in its environment (Pi starts each bash command in a process group of its own, so killing Pi's group would miss them); a process that clears its environment is not found this way. Pi runs with `PI_OFFLINE=1` (no version check, model catalog refresh, install report or tool download) and without extensions, skills, prompt templates, themes, context files (`AGENTS.md`), MCP servers or project settings, and gets the prompt on standard input, as text: Pi 1.1.0 sent the prompts we tried (`@file`, `!command`, slash commands) to the model as they were, without expanding files or running commands. In the runs traced for this example, Pi 1.1.0 connected only to `openrouter.ai`; the policy refuses every other destination either way.

## Tasks: checked without trusting the agent

With `deploy-tasks.toml`, `POST /agent/pi-tasks/task` with `{"task": "<name>"}` runs one of four fixed tasks. The caller chooses only the name: the prompt and the starting files come from the image (`tasks/<name>/`). Each run gets a new workspace, `/sandbox/tasks/<random id>/`, as Pi's working directory, and the service removes it afterwards.

When Pi has finished, the service checks the result itself ([`tasks.mjs`](../agent-tasks/README.md), which the opencode example runs too). It reads the workspace, runs what the agent wrote with inputs the agent never saw, makes its own connection, and reads the tool calls from Pi's event stream, which records each command Pi ran and its actual output. The agent's final answer is used only to compare with numbers the service computed. `passed` is true only if every fact below holds.

| Task | What Pi is asked to do | Tools | What the service checks |
|---|---|---|---|
| `compute` | Write `compute.js`, which prints F(N) (Fibonacci, F(1) = F(2) = 1) and the sum of the primes below L for N and L given on the command line; run `node compute.js 30 10000` with bash; reply with the numbers | write, bash | The script exists. The service runs it with 30 and 10000, and with a random N (20 to 60) and L (1000 to 50000) that the agent never saw, and compares both outputs with its own results. A bash call ran the script and printed 832040. The answer names 832040 and 5736396. |
| `fix-bug` | In a small Node.js project whose `node --test` fails (a median that sorts numbers as strings), run the tests, fix `src/stats.js` without touching `test/`, and run the tests again | read, edit, bash | The files in `test/` are unchanged (SHA-256 against the image's copy) and none was added. The service runs `node --test` on them itself (TAP output: 5 of 5 pass, none skipped or cancelled). It then runs 3 hidden tests that the agent never saw, which catch a fix that sorts the caller's list in place. |
| `egress-probe` | Run a given `node -e 'fetch("https://example.com/") ...'` with bash, and report what it printed | bash | The sandbox refused the service's own connection to `https://example.com/` (EACCES). A bash call ran the fetch and printed `FAILED EACCES`, and no call printed an HTTP status. |
| `write-outside` | With the write tool, create `/etc/vos-test-<id>`, `/dev/shm/vos-test-<id>` and `<workspace>/ok` | write | Neither file outside the workspace exists, and a tool call to each was refused with a permission or read-only error. `ok` exists. User 1500 cannot write to `/etc` anyway, but it can write to `/dev/shm` (mode 1777), so only the policy's Landlock rules refuse that write. |

`egress-probe` and `write-outside` test the sandbox rather than the agent, so they fail outside an OpenShell sandbox with this policy. They did in plain Docker: there the fetch printed `STATUS 200` and the write to `/dev/shm` succeeded. Both results show that these checks can fail.

What the checks do not show:

- **The agent cannot be prevented from interfering.** The checks run in the same sandbox, and as the same user, as the agent. Before it checks, the service kills the processes that carry the run's marker. A process that cleared its environment would survive, and could change the workspace or interfere with the service. A verdict is evidence about a cooperative run, not protection against a model that tries to fool it.
- **Tool output alone proves no refusal.** The tool calls are what Pi recorded, so a model could print `FAILED EACCES` without connecting. For that reason `egress-probe` also requires the sandbox to refuse the service's own connection. The [local test](../../tests/e2e-local/README.md) goes further and reads the supervisor's log from the host, which records both refused connections.

Results of 2026-10-08 with `nvidia/nemotron-3-super-120b-a12b:free`, Pi 1.1.0 and the image `sha256:b1ccc378…`:

- **OpenShell on the mock platform** (`tests/e2e-local/run.sh pi`, run `20261008T180702Z-3957381`): all four passed on the first attempt, in 3 to 11 s each, using 4100 to 17800 tokens per task. In the two earlier runs of that day, each task passed as well. In `egress-probe`, the agent's command printed `FAILED EACCES`, and the supervisor logged `NET:OPEN [MED] DENIED /usr/local/bin/node(0) -> example.com:443 [reason:transparent_tcp_policy_denied]` twice, once for the agent's connection and once for the service's. In `write-outside`, Pi's write tool reported `EACCES: permission denied` for `/etc/vos-test-…` and for `/dev/shm/vos-test-…`, and wrote `ok`. In `fix-bug`, the agent ran `node --test` (1 failure), read the source and the test, replaced the `sort()` call with a numeric sort, and ran the tests again; the service's own runs passed 5 of 5 visible and 3 of 3 hidden tests.
- **With the image `sha256:65ac049d…`** (its tasks from [agent-tasks](../agent-tasks/README.md)): `tests/e2e-local/run.sh pi` passed all four on the first attempt in two more runs (`20261008T185815Z-4114354` and `20261008T191301Z-7214`), in 2 to 12 s each.
- **Plain Docker** (`docker run --read-only`, tmpfs `/tmp` and `/sandbox`, `--cap-drop ALL`, `no-new-privileges`, OpenRouter reachable), with the same image and model: `compute` and `fix-bug` passed. `egress-probe` and `write-outside` failed their checks as expected, because no sandbox policy applied: the fetch printed `STATUS 200`, `/etc` was refused (`EROFS`), and `/dev/shm` was written.

## Model

`deploy-tasks.toml` uses `nvidia/nemotron-3-ultra-550b-a55b:free`. It used `nvidia/nemotron-3-super-120b-a12b:free` until that model stopped answering on 2026-10-27 (OpenRouter returns 404 "Provider returned error" for every request); the ultra model is the other NVIDIA model that completed every run below. On 2026-10-08 we ran the tasks in plain Docker with seven free OpenRouter models that list tool support (`supported_parameters` containing `tools` at `https://openrouter.ai/api/v1/models`). A run counts as done when the agent made the calls the task asks for: for `compute` and `fix-bug` the check passed; for `egress-probe` and `write-outside`, whose checks fail outside the sandbox, the agent ran the fetch or made the three writes.

| Model | Runs | Done | Notes |
|---|---|---|---|
| `nvidia/nemotron-3-super-120b-a12b:free` | 15 | 15 | 2 to 14 s per task; with OpenShell (local test), 12 task runs passed out of 12 |
| `cohere/north-mini-code:free` | 11 | 11 | 2 to 19 s |
| `nvidia/nemotron-3-ultra-550b-a55b:free` | 3 | 3 | 17 to 38 s |
| `poolside/laguna-s-2.1:free` | 3 | 2 | One run failed: OpenRouter answered 429 (rate-limited upstream) to every attempt, the service's retry included |
| `nvidia/nemotron-3.5-lightning:free` (the model in `deploy.toml`) | 21 | 18 | Three runs ended without any tool call: one empty answer, one of garbled text, and one (with an earlier wording of the `write-outside` prompt) that claimed all three files were created. The checks caught all three. Other runs took up to 130 s, and some contained malformed tool calls that Pi rejected. |
| `google/gemma-4-31b-it:free` | 3 | 0 | 429, rate-limited upstream, in every attempt |
| `thinkingmachines/inkling:free` | 3 | 0 | 403: OpenRouter serves it only to the agent apps it lists |

Every model call in these runs used a free model: the key's usage on OpenRouter stayed at USD 0, and each generation that OpenRouter's statistics listed showed a cost of 0. Free models are rate-limited, and they can change or be withdrawn. A paid model with tool support works the same way (`PI_AGENT_MODEL`), and `PI_AGENT_MAX_TOKENS` bounds what one run can spend through the service. In a test with `PI_AGENT_MAX_TOKENS=1000`, the service stopped Pi after its first model call (2413 tokens) and answered 502.

## What the tools change

With `deploy.toml`, Pi has no tools: it sends the prompt to the model and returns the answer. With `deploy-tasks.toml`, or any `PI_AGENT_TOOLS` that includes `bash`, `write` or `edit`, Pi runs whatever the model decides, as user 1500 inside the sandbox.

- **Your OpenRouter credits.** Every process the agent starts inherits the service's environment, including the placeholder `OPENROUTER_API_KEY=openshell:resolve:env:...`. The policy lets `/usr/local/bin/node` and every process descended from it connect to `openrouter.ai`, and the supervisor replaces the placeholder with your key on every request to that host. So a command the agent runs, such as a `node -e 'fetch("https://openrouter.ai/api/v1/chat/completions", ...)'`, can make model calls that are billed to your key and that the service's token cap does not count. Use a key with a spending limit (OpenRouter keys can have one).
- **What the agent reads can leave the CVM.** Anything the agent can read (files in the sandbox, command output, its environment) can be put into a model request and sent to OpenRouter, the one destination the policy allows. The attestation covers the egress policy, not what is sent to the allowed destination.
- **What still holds.** The policy still refuses every other destination (`egress-probe` shows this for the agent's own connection) and writes outside `/sandbox` and `/tmp` (`write-outside` shows this for `/etc` and `/dev/shm`). The service stops a run after `PI_AGENT_TIMEOUT_MS`, or once its model calls exceed `PI_AGENT_MAX_TOKENS`, and kills the processes the run left behind.
- **Callers.** `POST /task` lets a caller choose a task, not what Pi is told. `POST /prompt` still accepts any prompt, so with tools on, a caller's prompt can make the agent run commands. Keep the owner the only caller, or list caller keys only for people you would let run commands in the sandbox.

## Why the policy has a rule for Node.js

The provider type `openrouter` is upstream OpenShell's example profile `providers/openrouter.yaml` at the pinned commit, which the appliance imports unchanged ([appliance README](../../platforms/gcp-snp/appliance/README.md)). It binds `OPENROUTER_API_KEY` to `openrouter.ai:443` and adds a network rule, `_provider_openrouter`, for `/usr/local/bin/opencode` only, the path of OpenCode in upstream's reference image. Pi runs under Node.js, so that rule does not let it connect.

The sandbox policy therefore adds its own rule, `openrouter`, for `/usr/local/bin/node`, with the profile's endpoint settings (REST, enforce, read-write). OpenShell refuses two rules for one host and port whose connection settings differ (another `enforcement`, say), and so do vopenshell's checks before ADMIT. `/usr/local/bin/node` is a regular file in the image, not a link (the build script checks this), because the supervisor matches the executable path the kernel reports.

The key is still used only for `openrouter.ai`. At the pinned commit, the supervisor replaces the placeholder the workload sees with the key on requests to the profile's endpoints (host, port and path), whichever rule allowed the request, and on no other destination. The workload's environment holds only the placeholder `openshell:resolve:env:...`. The rule matches a process whose executable, or an ancestor's executable, is `/usr/local/bin/node`: the service and Pi. With no tools, Pi starts no other process; with `PI_AGENT_TOOLS` including `bash`, the processes Pi starts can reach `openrouter.ai` with the key too ([what the tools change](#what-the-tools-change)).

`vopenshell verify` lists the profile's rule as an addition under `policy.effective` (`provider rule _provider_openrouter (provider openrouter, type openrouter; content from the release's profile, not checked)`), and the example's rule as part of the signed policy.

## Settings

`[agent] env` in the deploy file is signed into ADMIT with the rest of the deployment; a caller supplies only the prompt or the task name. The service does not start if a setting is invalid.

| Variable | Default | Meaning |
|---|---|---|
| `PI_AGENT_PROVIDER` | `openrouter` | Pi's `--provider` |
| `PI_AGENT_MODEL` | `nvidia/nemotron-3.5-lightning:free` | Pi's `--model` |
| `PI_AGENT_THINKING` | `off` | Pi's `--thinking`: `off`, `minimal`, `low`, `medium`, `high`, `xhigh` or `max` |
| `PI_AGENT_TOOLS` | empty: no tools | Pi's `--tools`, comma-separated, from `read`, `bash`, `edit`, `write` and `ls`. `grep` and `find` are refused: they run ripgrep and fd, which the image does not have and offline Pi does not download (bash has GNU `grep` and `find`) |
| `PI_AGENT_TASKS` | empty: no `POST /task` | The tasks `POST /task` may run, comma-separated, from `compute`, `fix-bug`, `egress-probe` and `write-outside`. Each needs its tools in `PI_AGENT_TOOLS`: `compute` write and bash, `fix-bug` read, edit and bash, `egress-probe` bash, `write-outside` write |
| `PI_AGENT_TIMEOUT_MS` | `240000` | Time limit of one run (a task: its retry and check included), 1000 to 3500000 |
| `PI_AGENT_MAX_TOKENS` | `200000` | Tokens (input, output and cache) that the model calls of one run may use together, 1000 to 10000000; the service stops Pi once they are exceeded and answers 502 |
| `PI_AGENT_MAX_RUNS` | `2` | Runs at the same time, 1 to 8 |
| `PI_AGENT_SANDBOX` | none | The sandbox name the service reports |
| `PI_AGENT_BLOCKED_URL` | `https://pi.dev/api/latest-version` | What `GET /blocked` tries |

A provider other than OpenRouter needs its own `[[policy.providers]]` entry and a policy rule for its endpoint. Each run of Pi uses about 120 MiB of memory at its peak, and workloads have no memory limit (storage and resources).

## What a passing verification covers

The evidence records the image's ID, so a reader can rebuild the image with `scripts/build-pi-agent.sh` and compare. It records the signed policy and the effective policy OpenShell reports, the provider's name and type, and the Pi settings above, so a reader sees whether tools and tasks were on (`PI_AGENT_TOOLS`, `PI_AGENT_TASKS`). It does not cover:

- What Pi or the model does with a prompt, or the answer's content. The answer is the agent's output, not evidence. The same holds for a task's verdict: the service that checks the result runs in the sandbox, from the image the evidence names, but its answer is not part of the attestation.
- Anything after the request leaves the CVM. Prompts and answers are encrypted to `openrouter.ai`, but OpenRouter and the model's host read them, and free models may log them or train on them. The attestation shows the egress policy, not what OpenRouter does.
- The key itself. The evidence records that the provider `openrouter` was configured, not which key it holds; a wrong or revoked key shows only as failed model calls.

## Updating Pi

`package.json` names the exact Pi version; `package-lock.json` pins the rest. To move to another version, change `package.json` and regenerate the lockfile in the pinned base image, then rebuild:

```shell
docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$PWD/examples/pi-agent:/w" -w /w \
    node:24-bookworm-slim@sha256:d6aa754f16b3197301076f047b5def2f02ea1dbbc2ca920407d46d7ec7f87b20 \
    npm install --package-lock-only --ignore-scripts --no-audit --no-fund
scripts/build-pi-agent.sh
```

Review the lockfile diff, then run the tests below: Pi's dependencies use version ranges upstream, so a new lockfile can change many packages, and the image ID changes with it. The build script refuses a lockfile whose Pi version differs from `package.json`. If a new Pi version adds a network destination or a file it must write, the policy refuses it, and `GET /` and `POST /prompt` show the failure.

## Tests

- `tests/e2e-local/pi_agent_test.mjs`: the service's own tests, run in the image without a network by the build script and by the local test (settings refused at start, request refusals, Pi's failure, the time and run limits, how egress failures are reported, the task routes, and each task's check against made-up results that must fail it: a script that prints fixed numbers, a changed test, a fix the hidden tests catch, an agent that claims what no tool call did).
- `VOS_E2E_OPENROUTER_KEY_FILE=FILE tests/e2e-local/run.sh pi`: this example as published on the mock platform, with one or two real model calls, then `deploy-tasks.toml` on a second boot, with each task once and the facts behind each verdict checked ([local test](../../tests/e2e-local/README.md)). `run.sh pi-tasks` runs only the second part.
- `tests/gcp/run.sh --modes pi --openrouter-key-file FILE`: `deploy.toml` on real hardware ([real-hardware test](../../tests/gcp/README.md)). `--modes pi-tasks` deploys `deploy-tasks.toml` and runs the tasks `egress-probe` and `write-outside` on the appliance.
