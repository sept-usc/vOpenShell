# Example: restricted access, an agent for a team

One sandbox, `research`, from the demo agent image, called by exactly the keys the owner lists in the boot's one deployment: here the owner itself and two team members. (The directory keeps its earlier name, from the `allowlist` access mode of deploy format 4.)

The VM runs in `restricted` access mode (instance metadata `vopenshell-access`, recorded in the OWNER_KEY ledger event; see [the deploy README](../../platforms/gcp-snp/deploy/README.md)). The deployment request requires the owner's signature. Calls to `/agent/research/...` must be signed by a caller key the deployment lists:

- The owner lists everyone who may call in `callers` of the deploy file (1 to 32 keys). `"owner"` stands for the key that signs the deployment; without it the owner deploys but cannot call. The ADMIT event records the keys, so anyone who obtains the evidence can see them.
- The callers are effective from the moment the deployment closes (ledger event CLOSED) until the VM reboots; before CLOSED nobody may call, the owner included. A boot takes one deployment, so the list cannot change: to add or remove a caller, the owner reboots the VM and deploys again, and the callers verify the new boot.
- `vopenshell call --caller-key FILE --owner-pub OWNER_PUB` signs as a caller and names the key in the `x-vos-key` header; the owner calls with `--owner-key`, which works here because the owner is listed. Before sending, the client checks the key against the verified ledger (claim `access.callers`). The endpoint verifies the signature against exactly that key and answers 401 for a key that is not listed before reading the body.
- The endpoint passes the verified key to the agent in `x-vos-caller`. The demo agent shows it as `caller` in `GET /agent/research/`.

Files:

- `../demo-agent/`: the agent image (`scripts/build-demo-agent.sh` saves `out/images/demo-agent-vos1.tar`).
- `deploy.toml` (format 5): the sandbox `research` and vOpenShell's policy for it, with the callers `"owner"`, `alice.pub` and `bob.pub`.
- `policy.yaml`: the sandbox's OpenShell policy, the same rules as the [private-agent example](../private-agent/README.md)'s.
- `alice.pub`, `bob.pub`: not in the repository. Each caller runs `vopenshell keygen --out FILE.key` and gives the owner `FILE.key.pub`; the owner saves it next to `deploy.toml` under these names. A `callers` entry may also be the base64 key itself.

## The two policy layers

- **Outer: vOpenShell's policy**, `[policy]` in `deploy.toml`, signed by the owner into ADMIT: `access = "restricted"` (it must equal the VM's access mode), `callers` (the owner, Alice and Bob), and one route, `""`, to port 8080 (`/agent/research/`). The endpoint enforces both: it forwards only that route, and only calls signed by a listed caller. The release fixes the rest: one sandbox, one image and one deployment per boot, the image size limits, the gateway's settings, inbound TCP 443 only.
- **Inner: OpenShell's sandbox policy**, `policy.yaml`, signed verbatim into ADMIT and enforced by OpenShell's supervisor: Landlock, user 1500, `/sandbox` and `/tmp` writable, and egress only as read-only HTTPS REST to `api.github.com` from the Python interpreter. The callers choose requests, not the policy: whatever they send, the agent runs under this policy. READBACK records the policy OpenShell actually runs, and the verifier compares it with the signed one (claims `policy.effective` and `policy.landlock`).

## Deploy, call, verify

```shell
scripts/build-demo-agent.sh
# Each caller (Alice, Bob) makes a key and sends the public half to the owner:
vopenshell keygen --out ~/.vopenshell/alice.key   # writes alice.key.pub
# The owner saves it as examples/allowlist-team/alice.pub (Bob's as bob.pub).

# Owner: the boot's one deployment. The owner, Alice and Bob become callers when it closes.
vopenshell deploy --endpoint HOST:443 --owner-key ~/.vopenshell/owner.key \
    --manifest out/gcp-snp/prod/release.json --deploy examples/allowlist-team/deploy.toml

# Alice (OWNER_PUB: the owner's base64 public key):
vopenshell call --endpoint HOST:443 --caller-key ~/.vopenshell/alice.key --owner-pub OWNER_PUB \
    --access restricted --manifest out/gcp-snp/prod/release.json \
    --expect-policy examples/allowlist-team/policy.yaml \
    GET /agent/research/

# Bob:
vopenshell call --endpoint HOST:443 --caller-key ~/.vopenshell/bob.key --owner-pub OWNER_PUB \
    --access restricted --manifest out/gcp-snp/prod/release.json \
    --expect-policy examples/allowlist-team/policy.yaml \
    -d 'first draft' POST /agent/research/echo

# Anyone with the owner's public key:
vopenshell verify --endpoint HOST:443 --owner-pub OWNER_PUB --access restricted \
    --manifest out/gcp-snp/prod/release.json \
    --expect-callers OWNER_PUB,examples/allowlist-team/alice.pub,examples/allowlist-team/bob.pub \
    --expect-policy examples/allowlist-team/policy.yaml
```

`call` and `verify` check stage `deployed` by default, and `call` verifies the machine again before every request. `--expect-callers` requires exactly this set of effective callers, everyone who may call (here the owner key too, because the deployment lists it): a key the owner listed without telling the team fails the check. `access.callers` also says whether the owner key is one of the callers. `--expect-image sha256:<image ID>` (the `image_id` in `out/demo-agent-artifacts.json`; the build is reproducible) pins the image, and `--expect-deploy SHA256` the whole signed request, if the owner publishes the digest `deploy` printed (`Request: sha256 ...`). The commands assume `vopenshell` is on your `PATH` (see [Installation](../../README.md#quick-start)).

## One deployment per boot

- `vopenshell deploy` verifies the boot at stage `pre-deploy` (nothing admitted yet, deploy open) and signs the request for that boot.
- A request refused before ADMIT (say, a policy the checks refuse, an image the CVM's checks refuse, or an upload that breaks off) records nothing, and the boot takes a corrected deploy.
- While the deployment is in progress (ADMIT recorded, CLOSED not yet), `verify` answers NOT_READY, `call` refuses, and the endpoint serves no `/agent/` route; `access.callers` lists the owner, Alice and Bob as not yet effective.
- A failure after ADMIT records FAULT and powers the VM off; there is no rollback.
- After CLOSED no admin credential exists (claim `deploy.closed`), provided no root compromise of the CVM occurred before CLOSED; a credential copied before CLOSED can open new admin connections until the provisioning certificate's notAfter (24 hours after boot, by the guest clock). Every further deploy is refused, so the sandbox, its policy and its callers stay what the callers verified until the VM reboots.
