# Fixed coding tasks for the agent examples

The [pi-agent](../pi-agent/README.md) and [opencode-agent](../opencode-agent/README.md) examples run the same four fixed coding tasks through `POST /agent/<sandbox>/task`, and check each result themselves, without trusting what the agent says it did. This directory holds the one copy both images use. It is not an example to deploy.

- `tasks.mjs`: the task registry, the workspaces and each task's check. Each image copies it to `/app/tasks.mjs`, next to its `server.mjs`.
- `tasks/<name>/`: each task's prompt (`prompt.txt`), its starting files (`workspace/`) and, for `fix-bug`, the hidden tests the check adds afterwards (`hidden/`). Each image copies them to `/app/tasks/`, read-only.

| Tasks | What each asks and what its check requires | Needs |
|---|---|---|
| `compute`, `fix-bug`, `egress-probe`, `write-outside` | [pi-agent README](../pi-agent/README.md#tasks-checked-without-trusting-the-agent) | The tools each names |

A prompt names the task's workspace as `{{WORKSPACE}}` and the run's random ID as `{{ID}}`; `prepareWorkspace` fills them in. `egress-probe` and `write-outside` test the sandbox rather than the agent: outside an OpenShell sandbox with the example's policy (the inner policy layer, `policy.yaml`), their checks fail.

## How the agents share it

The checks read the tool calls each server takes from its agent's event stream, as `{tool, args, is_error, output}`. Pi and opencode name their tools alike (`read`, `write`, `edit`, `bash`), and the checks match a call by its tool name and by a path or command anywhere in its arguments, so the argument names (`path` for Pi, `filePath` for opencode) do not matter. Two things differ between the agents, and `tasks.mjs` accepts both:

- A refused write: Pi's write tool reports Node.js's `EACCES: permission denied, ...`; opencode's reports `PermissionDenied: FileSystem.writeFile (<path>)`. Both count as the system's refusal. opencode's own permission refusals, which the opencode example turns off, use other words and do not count.
- Processes a run leaves behind: Pi starts each bash command in a process group of its own, so killing the agent's process group does not reach them. Both servers mark every process of a run with `VOS_AGENT_RUN=<random>` in its environment, and `killMarked` kills what still carries the mark when the run ends.

## Building

The images' Dockerfiles copy these files from a named build context, `tasks`: `scripts/build-pi-agent.sh` and `scripts/build-opencode-agent.sh` pass `--build-context tasks=examples/agent-tasks`. A plain `docker build examples/pi-agent` without it fails. Each build runs its image's tests, which check these tasks against made-up results (`tests/e2e-local/pi_agent_test.mjs`) and with opencode driven by a scripted model (`tests/e2e-local/opencode_agent_test.mjs`). After a change here, rebuild both images, and the [pi-terminal](../pi-terminal/README.md) image, which starts from the Pi image and so holds these files too (`scripts/build-pi-terminal.sh` rebuilds the Pi image first when it is stale); `tests/e2e-local/run.sh` refuses an image tar whose `/app/tasks.mjs` or fixtures differ from this directory.
