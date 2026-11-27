# Example: restricted to the owner, a verifiable private agent in a remote environment

A small HTTP agent deployed in a remote confidential VM. Its owner verifies the environment before uploading the agent and credentials, then verifies the deployment before use.

The VM runs in `restricted` access mode (instance metadata `vopenshell-access`, recorded in the OWNER_KEY ledger event; see [the deploy README](../../platforms/gcp-snp/deploy/README.md)), and the deployment lists one caller, the owner (`callers = ["owner"]`). The deployment request requires the owner's signature, and so does each external call to `/agent/demo-private/...`, because the owner is the only listed caller; `vopenshell call` adds it automatically. In restricted mode the owner key may call only because it is listed: a deployment that leaves it out of `callers` cannot be called by the owner. The endpoint passes the verified key to the agent in the `x-vos-caller` header. This requirement does not apply to the agent's own model or tool calls.

Files:

- `../demo-agent/`: the agent image (Python standard library HTTP server on 127.0.0.1:8080, user 1500, workdir `/sandbox`). `scripts/build-demo-agent.sh` builds it as `vopenshell/demo-agent:vos1` and saves `out/images/demo-agent-vos1.tar`.
- `deploy.toml` (format 5): the boot's one sandbox, `demo-private`, from that tar, and vOpenShell's policy for it (below). A GitHub provider is shown commented out.
- `policy.yaml`: the OpenShell sandbox policy (below).

## The two policy layers

- **Outer: vOpenShell's policy**, `[policy]` in `deploy.toml`, signed by the owner into the ADMIT event: `access = "restricted"` (it must equal the VM's access mode), `callers = ["owner"]` (the key that signs the deployment is the only one that may call), and one route, `""`, which the endpoint forwards as `/agent/demo-private/` to port 8080 of the sandbox and nothing else. The release fixes the rest: one sandbox, one image and one deployment per boot, the image size limits, the gateway's settings, inbound TCP 443 only.
- **Inner: OpenShell's sandbox policy**, `policy.yaml` (`[policy.openshell] file`), signed verbatim into ADMIT and enforced by OpenShell's supervisor. Landlock is required, the system is read-only, `/sandbox` and `/tmp` are writable, and the only egress is read-only HTTPS REST to `api.github.com` from `/usr/local/bin/python3.13`, with L7 enforcement. READBACK records the policy OpenShell actually runs; the verifier compares it with the signed one (claims `policy.effective` and `policy.landlock`).

Provider types come from the profiles the appliance imports at boot: upstream OpenShell's example profiles at the pinned commit, unchanged (see [the appliance README](../../platforms/gcp-snp/appliance/README.md)). The `github` profile's own network rule admits only `gh` and `git` in `/usr/bin` or `/usr/local/bin`, which the demo image does not have. That rule does not limit who can use the token: at the pinned commit the supervisor puts it into any request to the profile's endpoints that the sandbox policy allows, whichever rule allowed it, so under this policy a request from `/usr/local/bin/python3.13` to `api.github.com` that carries the `GITHUB_TOKEN` placeholder gets the real token (providers and credentials). The demo's `/zen` sends no token, so with this demo the provider shows only that the credential reaches OpenShell; attach it to an agent that runs code only with a token you would give that code.

## Deploy and call

```shell
scripts/build-demo-agent.sh
vopenshell keygen        # ~/.vopenshell/owner.key; the .pub goes into the instance metadata
vopenshell deploy --endpoint HOST:443 --owner-key ~/.vopenshell/owner.key \
    --manifest out/gcp-snp/prod/release.json --deploy examples/private-agent/deploy.toml
vopenshell call --endpoint HOST:443 --owner-key ~/.vopenshell/owner.key --access restricted \
    --manifest out/gcp-snp/prod/release.json \
    --expect-policy examples/private-agent/policy.yaml \
    GET /agent/demo-private/
```

`deploy` verifies the VM at stage `pre-deploy` (nothing deployed yet), signs the request for that boot, uploads the image tar over the attested TLS connection, waits for the deployment to close (ledger event CLOSED) and verifies again at stage `deployed`. It prints the request's digest (`Request: sha256 ...`), which `--expect-deploy` pins in later checks.

`call` verifies the machine again before every request, at stage `deployed`. `--expect-policy FILE` makes each of those checks require this policy for the sandbox, not just your signature; `--expect-image sha256:<image ID>` (the ID in `out/demo-agent-artifacts.json`, if you want to pin the image too) and `--expect-deploy` work the same way. The path names the sandbox (`/agent/<sandbox>/<path>`); the endpoint forwards `<path>` to the agent, and the signature covers the whole path. The commands assume `vopenshell` is on your `PATH` (see [Installation](../../README.md#quick-start)).

## One deployment per boot

A boot takes exactly one deployment. A deploy refused before ADMIT (a policy the checks refuse, an image the CVM's checks refuse, an upload that breaks off) records nothing, and the boot takes a corrected deploy. Once ADMIT is recorded, the deployment either closes or ends in FAULT, which powers the VM off. The closing step destroys OpenShell's admin identity (after CLOSED no admin credential exists; claim `deploy.closed`, with the assumptions the claim tree lists), and every further deploy is refused: another deployment needs a reboot. The boot accepts its deployment only within 24 hours of the boot (the provisioning certificate's lifetime, by the guest clock).

Sandbox names are limited to 19 characters (upstream OpenShell's routable-name limit). `tests/e2e-local/run.sh` runs this example end to end on the mock platform.

Agent routes (after `/agent/demo-private`): `/` (description, including the `caller` key the endpoint verified), `/healthz`, `/zen` (allowed egress to `api.github.com`), `/blocked` (egress to `example.com`, which the policy denies; the answer says `"denied": true` with `"failure": "policy_denied"` only when the sandbox refused the connection, and names a DNS failure, a timeout or a refused connection otherwise), `POST /echo` (length and SHA-256 of the body). `POST /relay` answers 404 here: it is enabled only by `DEMO_RELAY_URL`, which this deploy file does not set.
