# Deploy File Reference

`deploy.toml` describes the boot's one deployment: the agent, its image, and the security policy it runs under. The client reads it, checks it, and turns it into the deploy request that the owner signs. Callers later read that signed request in the evidence and compare the running sandbox with it.

The file is TOML, and it must start with `format = 5`. It has two tables. `[agent]` says what runs: the sandbox's name, command, environment and image. `[policy]` says who may call, which routes the endpoint forwards and which providers hold credentials. Together they are vOpenShell's own policy, the **outer layer**. Nested in `[policy]`, `[policy.openshell]` names the OpenShell sandbox policy, the **inner layer**, which OpenShell enforces inside the sandbox. Security Policy explains both layers.

Secrets never go in `deploy.toml`. Provider credentials come from environment variables or from a separate [secrets.toml](#secretstoml).

## A Small Example

This file deploys the demo agent in restricted access, with the owner as its only caller. It assumes `agent.tar` holds the image and `policy.yaml` permits what the agent does:

```toml
format = 5

[agent]
name = "research"
command = ["/usr/local/bin/python3", "/app/server.py", "--host", "127.0.0.1", "--port", "8080"]

[agent.image]
tar = "agent.tar"

[policy]
access = "restricted"
callers = ["owner"]

[[policy.routes]]
name = ""
port = 8080

[policy.openshell]
file = "policy.yaml"
```

The agent listens on port 8080 inside its sandbox. The route `""` makes the endpoint forward `/agent/research/` to that port. A route opens no extra port on the VM: callers still reach everything through the endpoint on TCP 443.

Deploy it, with `HOST` and `MANIFEST` set as in Run Your First Agent:

```shell
vopenshell deploy --endpoint "$HOST:443" --manifest "$MANIFEST" \
    --owner-key ~/.vopenshell/owner.key --deploy deploy.toml
```

`examples/private-agent/deploy.toml` is a runnable version of this file, with its image build and policy.

## `format`

| Field | Required or default | Meaning |
|---|---|---|
| `format` | Required | The integer `5`. |

A file without `format = 5`, format 4 included, is refused with a message that describes format 5. To move a format 4 file: set `format = 5`; replace `access = "private"` with `access = "restricted"` and `callers = ["owner"]`; replace `access = "allowlist"` with `access = "restricted"` and add `"owner"` to `callers` if the owner should call.

## `[agent]`

The boot's one sandbox.

| Field | Required or default | Meaning |
|---|---|---|
| `name` | Required | The sandbox's name: 1–19 of `a-z`, `0-9` and `-`, without a leading, trailing or doubled `-`. Callers reach it at `/agent/<name>/`. |
| `command` | Required | The program and its arguments, as an array of strings. It replaces the image's entrypoint and command. At least one argument, the first not empty; at most 64 arguments, each at most 8 KiB and all together at most 256 KiB; no NUL bytes. |
| `env` | `{}` | Environment values for the program, as a table of strings. At most 64 entries. Names match `[A-Za-z_][A-Za-z0-9_]*`, are at most 256 bytes and do not start with `OPENSHELL_`, which OpenShell reserves. Each name and value together at most 8 KiB, all together at most 256 KiB; no newline, carriage return or NUL in a value. |
| `cpu` | No limit | A CPU limit for the workload container: cores (`"2"`, `"0.5"`, at most three decimals) or millicores (`"500m"`). The owner signs it as whole millicores, 10 to 1,024,000. A limit above the CPUs of the machine is refused before ADMIT, because Docker would refuse it after. |
| `memory` | No limit | A memory limit for the workload container: bytes, or a whole number with `Ki`, `Mi`, `Gi`, `Ti` (binary) or `K`, `M`, `G`, `T` (decimal), for example `"512Mi"`. The owner signs it as whole bytes, 6 MiB to 1 TiB. |

**`command` and `env` are public.** They are signed into the request, which anyone who can reach the VM reads in the evidence. Never put a secret in them; use a [provider](#policyproviders).

## `[agent.image]`

Image Upload explains how to prepare the image and the checks it must pass.

| Field | Required or default | Meaning |
|---|---|---|
| `tar` | Required | Path to a `docker save` tar of one `linux/amd64` image, at most 1 GiB. The client uploads it. |

```toml
[agent.image]
tar = "agent.tar"
```

## `[policy]`

The rest of the outer layer: who may call, the routes and the providers.

| Field | Required or default | Meaning |
|---|---|---|
| `access` | Required | `restricted` or `public`. It must equal the access mode the VM was started with; the deploy file cannot change it. |
| `callers` | `[]` | Restricted mode: everyone who may call, 1 to 32 keys, no duplicates; public mode takes none. Each entry is `"owner"`, which stands for the key that signs the deployment (the signed request holds that key), the base64 of a 32-byte Ed25519 key, or the path of a file holding one, such as the `.pub` file that `vopenshell keygen` writes. The owner key may call only if it is listed. The callers become effective when the deployment closes and stay until the VM reboots. |
| `interactive` | `false` | The owner's declaration that callers get a terminal in the sandbox: what they type runs there directly, not only through a model. The verifier shows it; nothing enforces it, because the image decides what it serves. Set it whenever the image offers a shell or terminal on any route, and only then. `vopenshell term` connects only to a sandbox that declares it. |
| `routes` | At least one | The routes the endpoint forwards, as `[[policy.routes]]` tables. |
| `providers` | `[]` | Credential providers, as `[[policy.providers]]` tables. |
| `openshell` | Required | The OpenShell policy, as the `[policy.openshell]` table. |

Access Modes explains the two modes and the callers list.

## `[[policy.routes]]`

A **route** is a path through the endpoint to one port of the sandbox. The endpoint forwards nothing else. Declare 1 to 8 routes, each in its own table:

```toml
[[policy.routes]]
name = ""
port = 7681

[[policy.routes]]
name = "term"
port = 7681
websocket = true
max_sessions = 1
```

| Field | Required or default | Meaning |
|---|---|---|
| `name` | Required | `""` for the default route, `/agent/<sandbox>/`. Any other name follows the sandbox-name rule and is reached at `/agent/<sandbox>--<name>/`. Names must differ. |
| `port` | Required | The port in the sandbox, 1–65535. Several routes may share a port. |
| `websocket` | `false` | Accept WebSocket sessions on this route. |
| `max_request_bytes` | `4194304` (4 MiB) | The largest request body, 1 byte to 1 GiB. A larger body is refused with HTTP 413 before it is read. |
| `max_sessions` | `4` with `websocket`, else `0` | WebSocket sessions open at once on this route, 0–12. Must be 0 without `websocket`. |

The client sorts the routes by name before it signs. Callers see every route, with its port and limits, in the verifier's `routes.exposed` check. Declare only the routes callers need: each is a way into the sandbox. Streaming and Sessions explains streamed answers, large bodies and sessions.

## `[[policy.providers]]`

A **provider** holds a credential, such as an API key, for an external service. The VM gives the credential only to OpenShell's credential store; the agent sees a placeholder, which OpenShell replaces on permitted requests. Every provider is attached to the sandbox.

```toml
[[policy.providers]]
name = "openrouter"
type = "openrouter"
credentials = { OPENROUTER_API_KEY = "env:OPENROUTER_API_KEY" }
```

| Field | Required or default | Meaning |
|---|---|---|
| `name` | Required | Your name for the provider: a DNS label, 1–63 of `a-z`, `0-9` and `-`, starting and ending with a letter or digit. Names must differ. |
| `type` | Required | The provider type, which must have a profile in the release (for example `openrouter` or `github`): 1–64 of `A-Z`, `a-z`, `0-9`, `.`, `_` and `-`. |
| `credentials` | `{}` | Credential name to `"env:VARIABLE"`. Only environment references are allowed here; literal values belong in the secrets file. |

At most one provider. Each referenced variable must be set and not empty when you deploy, unless the secrets file supplies that credential. A provider's profile adds network rules to the effective policy, so review the profile as part of the policy. Providers and Credentials covers credential names, sizes and what the profile adds.

## `[policy.openshell]`

The OpenShell sandbox policy, the inner layer.

| Field | Required or default | Meaning |
|---|---|---|
| `file` | Required | Path to the policy YAML, in the schema of the pinned OpenShell. At most 256 KiB, UTF-8, not blank, without control characters other than newline and tab. |

The owner signs the file's exact bytes. Callers require the same file with `--expect-policy`. The client checks the policy before it signs, and refuses one the VM would refuse. OpenShell Policy explains how to write it.

## secrets.toml

Pass credentials in a separate file with `--secrets FILE`:

```toml
[providers.openrouter]
OPENROUTER_API_KEY = "env:OPENROUTER_API_KEY"
```

| Table | Meaning |
|---|---|
| `[providers.<name>]` | Credentials of the provider `<name>`, which `deploy.toml` must declare. Each value is the credential itself or `env:VARIABLE`. A value here wins over the same credential's `env:` reference in `deploy.toml`, and that variable is then not read. |

Keep the file at mode `0600`; the client warns when group or others can read it (`<path> has mode 644; secrets files should be 0600`). The client sends the credentials only after the verification at stage `pre-deploy` passed, and only over the attested TLS connection. Their values never enter the ledger.

## Paths and Sizes

Relative paths in `deploy.toml` are resolved against the directory of `deploy.toml`: `[agent.image] tar`, `[policy.openshell] file` and caller key files in `callers`. Keep a deployment's files together and they move as one. The `--deploy` and `--secrets` arguments themselves are relative to the shell's current directory.

Each TOML file may be at most 1 MiB. The signed request may be at most 768 KiB, and its credentials at most 256 KiB.

Leave out what the client fills in: the request version, the boot ID (taken from the verified evidence), an upload's SHA-256 and size (computed from the tar), and the signature.

## Error Messages

The client refuses most mistakes before it uploads anything, and the file's own mistakes before it contacts the VM. The VM's own limits on the environment and command (no name that starts with `OPENSHELL_`, names of at most 256 bytes, no newline in values, 256 KiB of each in all) and on credentials (reserved names, at most 32 per provider, 8192 bytes per value) are checked first by the endpoint. It refuses such a request with HTTP 403 before it reads the image, records nothing and leaves deploy open. Unknown fields are refused in every table, so a misspelled key fails instead of being ignored. A TOML error names the line and column but never quotes the file's content, so a secret typed into the wrong place does not appear in the message.

| Message | Fix |
|---|---|
| `the agent has no route: add [[policy.routes]] (name = "" for /agent/<name>/)` | Declare at least one route. |
| `route "<name>" is declared twice` | Give each route its own name. |
| `format 4 is not supported: this client reads format 5; ...` | Move the file to format 5, as [`format`](#format) describes. |
| `access "private" is from format 4: use "restricted" and list everyone who may call in callers (the owner's key too, if the owner calls)` (or `"allowlist"`) | Use `restricted`, and list the callers, `"owner"` included if you will call. |
| `access must be restricted or public (got "...")` | Use one of the two modes, in lowercase. |
| `invalid deployment: invalid callers: access mode public takes no callers` | Remove `callers`, or use a VM in restricted mode. |
| `invalid deployment: invalid callers: restricted mode needs at least one caller (list the owner key for an owner-only deployment)` | List everyone who may call; `callers = ["owner"]` for an agent only you call. |
| `caller "..." is neither base64 of a 32-byte key nor a key file` | Give a base64 public key or the path of a `.pub` file. |
| `provider P credential K: deploy.toml may only reference environment variables (env:VAR); put literal secrets in secrets.toml` | Move the value to the secrets file. |
| `provider P K: environment variable VAR is not set` (or `is empty`) | Set the variable, or supply the credential in the secrets file. |
| `secrets file has credentials for provider P, which deploy.toml does not declare` | Declare the provider, or remove its table from the secrets file. |
| `sandbox <name>: ...; not deploying` | The OpenShell policy breaks a rule; see OpenShell Policy. |

Other request rules fail as `invalid deployment: invalid <part>: <reason>`, for example `invalid deployment: invalid sandbox name: "My_Agent": use 1-19 of [a-z0-9-], no leading, trailing or doubled '-'`. Some rules need the VM: the environment, command and credential limits above, a provider type without a profile, and the image checks. The VM refuses those before ADMIT, records nothing and stays open for a corrected file; see Deployment Lifecycle.

## A Complete Example

This file uses every table: an interactive sandbox from an uploaded image, in restricted mode with the owner and two other callers, with two routes and a provider. It follows `examples/pi-terminal/deploy.toml`:

```toml
format = 5

# Outer layer: the boot's one sandbox, signed into ADMIT.
[agent]
name = "pi-term"
command = ["/usr/local/bin/node", "/app/terminal.mjs", "--host", "127.0.0.1", "--port", "7681"]
env = { PI_TERMINAL_SANDBOX = "pi-term", PI_TERMINAL_PROVIDER = "openrouter", PI_TERMINAL_MODEL = "nvidia/nemotron-3.5-lightning:free" }

[agent.image]
tar = "pi-terminal.tar"

# The rest of the outer layer: callers, routes and providers, signed into ADMIT.
[policy]
access = "restricted"
callers = ["owner", "alice.pub", "bob.pub"]
interactive = true

[[policy.routes]]
name = ""
port = 7681

[[policy.routes]]
name = "term"
port = 7681
websocket = true
max_sessions = 1

[[policy.providers]]
name = "openrouter"
type = "openrouter"
credentials = { OPENROUTER_API_KEY = "env:OPENROUTER_API_KEY" }

# Inner layer: the OpenShell sandbox policy, signed verbatim and enforced by OpenShell.
[policy.openshell]
file = "policy.yaml"
```

Deploy with `--deploy deploy.toml`, with `OPENROUTER_API_KEY` set. The tar, the key files `alice.pub` and `bob.pub` and `policy.yaml` sit next to `deploy.toml`.

Source: the [deploy file parser](../crates/cli/src/config.rs) and the [request rules](../crates/protocol/src/deploy.rs).

## Next steps

- Image Upload: prepare the image.
- Security Policy: what each setting allows, and every limit.
- Deployment Lifecycle: what happens after you run `vopenshell deploy`.
