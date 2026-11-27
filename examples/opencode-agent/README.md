# Example: restricted to the owner, the opencode coding agent with a model on OpenRouter

[opencode](https://opencode.ai) 1.18.35 behind a small HTTP service, deployed in restricted access with the owner as its only caller, with its tools on. The owner verifies the CVM, deploys the agent with an OpenRouter API key, and calls `POST /agent/opencode/prompt` or `POST /agent/opencode/task`. Each call runs `opencode run` once, with the model the signed deployment names; `POST /task` runs one of the [pi-agent example](../pi-agent/README.md)'s four fixed coding tasks and then checks the result itself, without trusting what the agent says it did ([tasks](#tasks)). Read [what the tools change](#what-the-tools-change) before you deploy it.

This example needs no network rule of its own. Upstream's `openrouter` provider profile, which the appliance imports unchanged, already allows `/usr/local/bin/opencode` to reach `openrouter.ai`, and in this image that path is the opencode executable itself ([why that matters](#the-provider-profiles-rule-applies-unchanged)).

Files:

- `Dockerfile`, `package.json`, `package-lock.json`, `opencode.json`, `server.mjs`, and the fixed tasks the pi-agent example shares, [`../agent-tasks/`](../agent-tasks/README.md): the image. `scripts/build-opencode-agent.sh` builds it as `vopenshell/opencode-agent:vos1` and saves `out/images/opencode-agent-vos1.tar` (138 MiB) and `out/opencode-agent-artifacts.json` (image ID, tar SHA-256, opencode version, the SHA-256 of `/usr/local/bin/opencode` and of the lockfile). The base image `node:24-bookworm-slim` is pinned by digest. `package-lock.json` pins `opencode-linux-x64-baseline` 1.18.35 by version and SHA-512: the Linux x86-64 build that the npm package `opencode-ai` itself installs on CPUs without AVX2, and the build upstream's own image uses (in its musl variant). The build copies its one executable to `/usr/local/bin/opencode`. It also installs ripgrep 15.1.0 (the release opencode would download from GitHub for its grep and glob tools, checked against the release's SHA-256) as `/usr/local/bin/rg`. The build fixes file times, so a rebuild with the same BuildKit gives the same image ID. The service (`server.mjs`) runs as user 1500 with `/sandbox` as working directory, listens on 127.0.0.1:8080 and uses only Node.js's standard library. The tasks are the same files the Pi image runs ([tasks](#tasks)).
- `opencode.json`: opencode's configuration, read-only in the image at `/opt/opencode/config/opencode/` ([settings](#what-opencode-runs-with)).
- `policy.yaml`: OpenShell policy. Landlock is required; the system, `/app` and `/opt/opencode` are read-only, `/sandbox` and `/tmp` writable. No `network_policies`: the only egress is the provider profile's rule.
- `deploy.toml` (format 5): the boot's one sandbox, `opencode`, from the uploaded tar, in restricted access with `callers = ["owner"]`, with the provider `openrouter` (type `openrouter`, credential `OPENROUTER_API_KEY = "env:OPENROUTER_API_KEY"`), the tools `read,write,edit,bash`, the four tasks, the model `nvidia/nemotron-3-ultra-550b-a55b:free` ([why](#model)), a time limit of 110 s, a cap of 200000 tokens and of 30 steps per run, and one run at a time.

```shell
scripts/build-opencode-agent.sh
read -rs OPENROUTER_API_KEY && export OPENROUTER_API_KEY   # not echoed, not in the shell history
vopenshell deploy --endpoint HOST:443 --owner-key ~/.vopenshell/owner.key \
    --manifest out/gcp-snp/prod/release.json --deploy examples/opencode-agent/deploy.toml
unset OPENROUTER_API_KEY
vopenshell call --endpoint HOST:443 --owner-key ~/.vopenshell/owner.key \
    --manifest out/gcp-snp/prod/release.json --access restricted \
    --expect-policy examples/opencode-agent/policy.yaml \
    -H 'Content-Type: application/json' -d '{"task": "fix-bug"}' \
    POST /agent/opencode/task
```

`deploy` verifies the VM at stage `pre-deploy`, reads the key from `OPENROUTER_API_KEY` and sends it only after that verification passed, over the attested TLS connection, then waits for the deployment to close (ledger event CLOSED) and verifies again at stage `deployed`; the boot then takes no other deployment. `call` verifies again, at stage `deployed`, before every request. In the CVM the key goes only to OpenShell's credential store; the ledger records the provider's name and type, not the key. The commands assume `vopenshell` is on your `PATH` (see [Installation](../../README.md#quick-start)) and a VM started in restricted access with your owner key ([deploy README](../../platforms/gcp-snp/deploy/README.md)).

## The two policy layers

- **Outer: vOpenShell's policy**, `[policy]` in `deploy.toml`, signed by the owner into ADMIT: `access = "restricted"` and `callers = ["owner"]` (the access mode must equal the VM's, and the owner's key is the only caller, so only the owner's signed calls reach the agent), one route, `""`, to port 8080 (`/agent/opencode/`), and the provider `openrouter`, whose credential the CVM hands only to OpenShell's credential store. `[agent]` (command, `env`, so the tools and tasks) and `[agent.image]` are signed with it. The release fixes the rest: one sandbox, one image and one deployment per boot, the image size limits, the gateway's settings, inbound TCP 443 only.
- **Inner: OpenShell's sandbox policy**, `policy.yaml`, signed verbatim into ADMIT and enforced by OpenShell's supervisor: Landlock is required; the system, `/app` and `/opt/opencode` are read-only, `/sandbox` and `/tmp` writable; it has no network rule of its own. The provider adds its profile's rule, the only egress ([below](#the-provider-profiles-rule-applies-unchanged)). READBACK records the effective policy, which the verifier compares with the signed one (claims `policy.effective` and `policy.landlock`).

## What the agent answers

Routes, after `/agent/opencode`, the same as the pi-agent example's but its `POST /stream`:

- `GET /`: the service's configuration: `opencode_version` (`1.18.35`), `provider` (`openrouter`), `model`, `tools`, `tasks`, `timeout_ms`, `max_tokens`, `max_steps`, `max_runs`, `max_output_tokens` (8192), the `caller` key the endpoint verified, `uid` (1500).
- `GET /healthz`: `{"status": "ok"}`.
- `POST /prompt`: a JSON body of exactly `{"prompt": "..."}`, or plain text, at most 256 KiB. The answer is 200 with `answer` (the text of opencode's last step), `stop_reason` (`stop`), `steps` (model calls), `usage`, `cost` (opencode's estimate from its built-in price list, 0 for a free model) and `duration_ms`. A run opencode could not finish (an error event, such as a model call that failed after opencode's own retries, or a nonzero exit) answers 502 with the `error`; a run over `OPENCODE_AGENT_TIMEOUT_MS` answers 504, one whose model calls used more than `OPENCODE_AGENT_MAX_TOKENS` 502, and so does one that reached `OPENCODE_AGENT_MAX_STEPS` steps without a final answer; a body with another field, such as `model`, or an empty prompt answers 400 and a larger body 413; a call while `OPENCODE_AGENT_MAX_RUNS` runs are in progress answers 429.
- `GET /blocked`: tries `https://models.opencode.ai/api.json`, opencode's model catalog, which the policy does not allow. The answer says `"denied": true` with `"failure": "policy_denied"` and `"errno": "EACCES"` only when the sandbox refused the connection, and names a DNS failure, a timeout or a refused connection otherwise.
- `POST /task`: only when `OPENCODE_AGENT_TASKS` names tasks (otherwise 403). A JSON body of exactly `{"task": "<name>"}`; anything else, or a task the deployment does not enable, answers 400. The answer has the pi-agent example's shape: 200 once opencode finished and the check ran, whatever its verdict, with `passed`, `check`, `answer`, `tool_calls` (each call's `tool`, `args`, `is_error` and `output`, cut), `usage`, `cost`, `attempts`, `duration_ms` and `model`; `response_ids` stays empty and `response_model` null, because opencode does not report OpenRouter's generation IDs. A run whose model calls failed is started once more in a fresh workspace if at least 45 s of the time limit (besides the check's share) and a quarter of `OPENCODE_AGENT_MAX_TOKENS` and of `OPENCODE_AGENT_MAX_STEPS` are left; the retry gets only what is left of each. If that fails too, the call answers 502, and a run over the time limit 504. A run stopped by the token or step limit is not retried (502).

`deploy.toml` gives a whole run (a task: its retry and check included) 110 s, within `vopenshell call`'s default wait. The endpoint passes answers on as they arrive and ends a call after 3600 seconds, so `OPENCODE_AGENT_TIMEOUT_MS` may be up to 3500 s; for a longer limit, call with `--timeout SECS`. The check keeps 30 s of the limit, or a quarter of a limit under 120 s (27.5 s here), and its runs of what the agent wrote stop at the limit. A request body that ends before its declared end (the endpoint or the caller aborted it) runs nothing.

## What opencode runs with

The service starts `/usr/local/bin/opencode run --format json --model openrouter/<OPENCODE_AGENT_MODEL>` once per call, with the prompt on standard input (never on the command line) and its working directory set to an empty directory under `/tmp` (a task: the task's workspace). It reads opencode's JSON event stream (`step_start`, `text`, `tool_use`, `step_finish`, `error`) and answers from it. Each run gets new home, data, state, cache and temporary directories under `/tmp`, removed afterwards, so opencode's session database and logs of one run do not reach the next. When a run ends, the service kills every process still carrying the run's marker in its environment.

opencode 1.18.35 contacts several hosts besides the model provider unless told not to. We traced it with `strace` on its system calls and its DNS queries, without a network and against a local fake OpenRouter, and found these, each now off:

| Destination | What for | Off by |
|---|---|---|
| `models.opencode.ai` | its model catalog (it falls back to the catalog built into the binary) | `OPENCODE_DISABLE_MODELS_FETCH=1` |
| `registry.npmjs.org` | installs its plugin package `@opencode-ai/plugin` into every writable configuration directory at start | the configuration directory is read-only (`XDG_CONFIG_HOME=/opt/opencode/config`, owned by root); opencode skips a directory it cannot write |
| `github.com` | downloads ripgrep when its grep or glob tool first runs | ripgrep is in the image (`/usr/local/bin/rg`) |
| `openrouter.ai` with another model | generates a session title with a "small model" (`google/gemini-3.8-flash` for OpenRouter, a paid model) | `opencode.json`: the agents `title` and `summary` are disabled; compaction is off |

opencode also has update checks, default and external plugins, sharing and LSP server downloads, which our traces of `opencode run` did not show; they are off too (`autoupdate: false`, `share: "disabled"`, `lsp: false`, `formatter: false`, `OPENCODE_DISABLE_AUTOUPDATE`, `OPENCODE_DISABLE_SHARE`, `OPENCODE_DISABLE_DEFAULT_PLUGINS`, `OPENCODE_PURE`, `OPENCODE_DISABLE_LSP_DOWNLOAD`). With these settings, the only connection opencode made in our traces was the model call, and the local test checks the same in the supervisor's log ([tests](#tests)). The policy refuses every other destination either way. The service also turns off project configuration, Claude Code files and external skills (`OPENCODE_DISABLE_PROJECT_CONFIG`, `OPENCODE_DISABLE_CLAUDE_CODE`, `OPENCODE_DISABLE_EXTERNAL_SKILLS`). Project configuration includes `AGENTS.md` in the working directory and every directory above it: opencode 1.18.35 sends such a file to the model as instructions, so without that setting a file that one run wrote to `/tmp` or `/sandbox` would instruct every later run (the service's tests plant some and check that none reaches the model). The service also caps each model call at 8192 output tokens (`OPENCODE_EXPERIMENTAL_OUTPUT_TOKEN_MAX`; opencode's default is 32000), and drops any `OPENCODE_*` or `XDG_*` variable from its own environment before it starts opencode, so only the signed settings below decide what opencode does.

Tools are opencode's permissions. `opencode.json` denies everything; for each run the service allows the tools in `OPENCODE_AGENT_TOOLS` and, when there are any, paths outside the working directory (`OPENCODE_CONFIG_CONTENT`). `opencode run` refuses every permission it would otherwise ask about, so without that the agent could not even try to write to `/etc`; with it, what a tool may touch is decided by the sandbox, which is what the tasks test. opencode's `task` (subagents), `todowrite`, `skill` and `question` tools stay off; `glob`, `grep` and `webfetch` are on only when named.

`opencode.json` also sets 30 steps (model calls) for the agent, but opencode 1.18.35 only tells the model, from the 31st call on, to stop using tools; it still offers them and runs what the model calls (we checked with a scripted model that ignored the message). The limits that hold are the service's: `OPENCODE_AGENT_TIMEOUT_MS`, `OPENCODE_AGENT_MAX_TOKENS` and `OPENCODE_AGENT_MAX_STEPS`. For the step limit the service counts opencode's `step_finish` events; when a run's last allowed step ends without a final answer (the model asked for tools), it stops opencode at once, so at most the request of one more step may have started. The service's tests check this with a scripted model that never stops calling tools.

Its requests to OpenRouter carry opencode's attribution headers (`http-referer: https://opencode.ai/`, `x-title: opencode`) and its session ID (`x-session-id`, `x-opencode-session-id`, `x-session-affinity`), a random ID that changes with every run.

opencode's network client (Bun) trusts the CA in `NODE_EXTRA_CA_CERTS` and `SSL_CERT_FILE`, the variables through which OpenShell gives the workload the supervisor's CA: we checked both against a local TLS server with a certificate for `openrouter.ai` from a test CA.

## The provider profile's rule applies unchanged

The provider type `openrouter` is upstream OpenShell's example profile `providers/openrouter.yaml` at the pinned commit. It binds `OPENROUTER_API_KEY` to `openrouter.ai:443` and adds a network rule, `_provider_openrouter` (REST, read-write, L7 enforce), for `/usr/local/bin/opencode` only. At the pinned commit the supervisor matches a process by the executable path the kernel reports (`/proc/<pid>/exe`) or that of one of its ancestors; a symbolic link, or a launcher script that starts another executable, would not match.

`npm install -g opencode-ai` would install `/usr/local/bin/opencode` as a link to `/usr/local/lib/node_modules/opencode-ai/bin/opencode.exe` (its install script copies the platform build there), and the kernel would report that path. This image therefore installs the platform build's executable itself, a 186 MB ELF file, at `/usr/local/bin/opencode`, and the build script checks that it is a regular ELF file of the pinned version.

So:

- opencode, and every process it starts (bash, node, ripgrep), may reach `openrouter.ai:443`, and nothing else.
- The service, which is Node.js and not started by opencode, reaches nothing: `GET /blocked` and the task checks' own connections are refused.
- The key is used only for `openrouter.ai`: the supervisor replaces the placeholder `openshell:resolve:env:...` that the workload sees with the key on requests to that host only.

`vopenshell verify` lists the profile's rule as an addition under `policy.effective` (`provider rule _provider_openrouter (provider openrouter, type openrouter; content from the release's profile, not checked)`); the signed policy has no network rule. vopenshell's own policy checks accept this policy with the profile's layer.

## Tasks

`POST /agent/opencode/task` with `{"task": "<name>"}` runs one of the four tasks the pi-agent example runs, from the same files ([`../agent-tasks/`](../agent-tasks/README.md)), with the same prompts, starting files and checks ([what each task asks and what the service checks](../pi-agent/README.md#tasks-checked-without-trusting-the-agent)): `compute`, `fix-bug`, `egress-probe` and `write-outside`. opencode's tools have the same names (`read`, `write`, `edit`, `bash`) and its event stream records each call's arguments and actual output, which `server.mjs` turns into the tool calls the checks read. opencode's file tools report `EACCES` as `PermissionDenied: FileSystem.writeFile (<path>)`, which `write-outside` recognizes as the refusal it is; opencode's own permission refusals use other words and do not count.

As with Pi, `egress-probe` and `write-outside` test the sandbox, so they fail outside an OpenShell sandbox with this policy. In plain Docker the fetch printed `STATUS 200` and the write to `/dev/shm` succeeded, and both checks failed.

The caveats of the pi-agent example's checks apply here too: the checks run in the same sandbox and as the same user as the agent, so a verdict is evidence about a cooperative run, and a tool's output alone proves no refusal.

## Model

`deploy.toml` uses `nvidia/nemotron-3-ultra-550b-a55b:free`, the model of the pi-agent example's task deployment ([why](../pi-agent/README.md#model)). The runs of 2026-10-08 below used `nvidia/nemotron-3-super-120b-a12b:free`, which OpenRouter no longer serves:

- **In OpenShell's sandbox** (the [local test](../../tests/e2e-local/README.md)'s `opencode` mode of an earlier release, mock platform, `deploy.toml` as published): in each of five runs (three with the first image, `sha256:99b27433…`, and two with `sha256:db474330…`), one prompt and all four tasks passed on their first attempt, the tasks in 5 to 20 s with 2 to 6 model calls each. In `egress-probe` the agent's command printed `FAILED EACCES`; in `write-outside` opencode's write tool got `PermissionDenied` for `/etc` and `/dev/shm`.
- **In plain Docker**, with OpenRouter reachable, opencode completed each task with it (compute in 28 s, fix-bug in 17 s, the other two in 4 to 20 s, failing their checks as expected outside the sandbox), and also with `nvidia/nemotron-3.5-lightning:free`, the service's default and the model of the pi-agent example's `deploy.toml` (4 to 20 s per task).

Every model call used a free model: the key's usage on OpenRouter stayed at USD 0. Free models are rate-limited and can be withdrawn; a model call that fails after opencode's retries makes a prompt answer 502, and a task is retried once.

A task run sends opencode's system prompt and tool definitions with every step: about 4700 input tokens for a one-word answer, 10000 to 37000 tokens for a task. With a paid model, `OPENCODE_AGENT_MAX_TOKENS` bounds what one run can spend through the service, and `cost` is opencode's estimate from its built-in price list; OpenRouter bills by its own records.

## What the tools change

With `OPENCODE_AGENT_TOOLS` empty, opencode only sends the prompt to the model. With `deploy.toml`, opencode runs whatever the model decides, as user 1500 inside the sandbox, and the pi-agent example's [notes on tools](../pi-agent/README.md#what-the-tools-change) apply, with opencode in the place of Node.js:

- **Your OpenRouter credits.** Every process opencode starts inherits the placeholder `OPENROUTER_API_KEY`, and the provider rule matches processes descended from opencode, so a command the agent runs can make model calls that are billed to your key and that the service's token cap does not count. Use a key with a spending limit.
- **What the agent reads can leave the CVM**, to OpenRouter, the one destination the policy allows.
- **What still holds**: the policy refuses every other destination and every write outside `/sandbox` and `/tmp`; the service stops a run after `OPENCODE_AGENT_TIMEOUT_MS`, once its model calls exceed `OPENCODE_AGENT_MAX_TOKENS`, or after `OPENCODE_AGENT_MAX_STEPS` steps without a final answer, and kills the processes it left behind.
- **Callers**: `POST /prompt` accepts any prompt, so a caller's prompt can make the agent run commands. Keep the owner the only caller, or list caller keys only for people you would let run commands in the sandbox.

## Settings

`[agent] env` in `deploy.toml` is signed into ADMIT with the rest of the deployment; a caller supplies only the prompt or a task name. The service does not start if a setting is invalid.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCODE_AGENT_MODEL` | `nvidia/nemotron-3.5-lightning:free` | The OpenRouter model ID (opencode's `--model openrouter/<id>`). The provider is always OpenRouter: `opencode.json` enables no other |
| `OPENCODE_AGENT_TOOLS` | empty: no tools | opencode's tools, comma-separated, from `bash`, `read`, `edit`, `write`, `glob`, `grep` and `webfetch`. `edit` and `write` share one permission in opencode, so name both or neither |
| `OPENCODE_AGENT_TASKS` | empty: no `POST /task` | The tasks `POST /task` may run, comma-separated, from `compute`, `fix-bug`, `egress-probe` and `write-outside`; each needs its tools (as in the pi-agent example) |
| `OPENCODE_AGENT_TIMEOUT_MS` | `240000` | Time limit of one run (a task: its retry and check included), 1000 to 3500000 |
| `OPENCODE_AGENT_MAX_TOKENS` | `200000` | Tokens (input, output, reasoning and cache) that the model calls of one run may use together, 1000 to 10000000 |
| `OPENCODE_AGENT_MAX_STEPS` | `30` | Steps (model calls) of one run, 1 to 1000: the service stops opencode once this many steps ended and the model still asks for tools, and answers 502 |
| `OPENCODE_AGENT_MAX_RUNS` | `1` | Runs at the same time, 1 to 8 (see the memory note below) |
| `OPENCODE_AGENT_SANDBOX` | none | The sandbox name the service reports |
| `OPENCODE_AGENT_BLOCKED_URL` | `https://models.opencode.ai/api.json` | What `GET /blocked` tries |

One opencode run peaked at 673 MiB of resident memory in our measurement (a Bun executable with an embedded runtime; the figure includes the pages of the 186 MB executable, which runs share), so the service runs one at a time unless `OPENCODE_AGENT_MAX_RUNS` allows more. Workloads have no memory limit, and the image takes 585 MB of the 4 GiB that Docker's store has in the CVM (storage and resources).

## What a passing verification covers

The evidence records the image ID, so a reader can rebuild the image with `scripts/build-opencode-agent.sh` and compare, and pin it with `--expect-image sha256:<image ID>` from `out/opencode-agent-artifacts.json`. It records the signed policy (with no network rule) and the effective policy OpenShell reports (with the provider's rule), the provider's name and type, and the settings above, so a reader sees which tools and tasks were on. It does not cover what opencode or the model does with a prompt, a task's verdict (the service's answer is not part of the attestation), anything after a request leaves the CVM for `openrouter.ai`, or which key the provider holds ([as for the pi-agent example](../pi-agent/README.md#what-a-passing-verification-covers)). The provider profile's rule itself is the release's: the verifier names it but does not check its content.

## Updating opencode

`package.json` names the exact version of `opencode-linux-x64-baseline`; `package-lock.json` pins its tarball's SHA-512. To move to another version, change `package.json`, regenerate the lockfile in the pinned base image, and rebuild:

```shell
docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$PWD/examples/opencode-agent:/w" -w /w \
    node:24-bookworm-slim@sha256:d6aa754f16b3197301076f047b5def2f02ea1dbbc2ca920407d46d7ec7f87b20 \
    npm install --package-lock-only --ignore-scripts --no-audit --no-fund
scripts/build-opencode-agent.sh
```

The npm package has no provenance attestation; the lockfile pins what was published. A new version can add a destination, a file it writes or a change to its event stream or tool names. Trace it again (without a network and against a fake OpenRouter, as `tests/e2e-local/opencode_agent_test.mjs` does) and check the ripgrep version it downloads (the Dockerfile's `ADD` must match), then run the tests below; the policy refuses anything new either way, and `GET /` and the task results show the failure.

## Tests

- `tests/e2e-local/opencode_agent_test.mjs`: the service's own tests, with the image's opencode, run in the image without a network by the build script and by the local test, against a fake OpenRouter served in the container with a throwaway certificate (`tests/e2e-local/opencode_test_tls.sh`). They check the settings refused at start, the request refusals, what opencode sends (one request per step, the model, the key, exactly the enabled tools whatever `OPENCODE_*` variables the service inherited, no title or other request, no planted `AGENTS.md`), failures, the time, run, token and step limits, and each task's check with scripted model answers that drive opencode's real tools: an honest run passes, a run that only answers or edits the tests fails, and without the sandbox `egress-probe` and `write-outside` fail.
- `VOS_E2E_OPENROUTER_KEY_FILE=FILE tests/e2e-local/run.sh opencode`: this example as published on the mock platform, with one real prompt and each task once, checked against the same facts as the pi-agent tasks, and the supervisor's log read from the host ([local test](../../tests/e2e-local/README.md)).
