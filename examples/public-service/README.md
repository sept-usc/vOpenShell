# Example: public access, a verifiable agent service

An agent service that end users verify before connecting. The VM runs in `public` access mode (instance metadata `vopenshell-access`, recorded in the OWNER_KEY ledger event): calls need no signature, and the endpoint reads no signature headers, the owner's included: every request counts for its client IP, and the owner has no reserve of call slots, sessions or body memory (`--owner-key` signs nothing in this mode). The deployment request still requires the owner's signature, and the owner's public key is still a verifier input.

Files:

- `../demo-agent/`: the same agent image as the [private-agent example](../private-agent/README.md) (`scripts/build-demo-agent.sh`).
- `deploy.toml` (format 5): the boot's one sandbox, `demo-public`, from the demo agent's tar, and vOpenShell's policy for it.
- `policy.yaml`: the OpenShell sandbox policy, the same rules as the private-agent example's. End users pass it to `--expect-policy`.

## The two policy layers

- **Outer: vOpenShell's policy**, `[policy]` in `deploy.toml`, signed by the owner into ADMIT: `access = "public"` (it must equal the VM's access mode) and one route, `""`, to port 8080 (`/agent/demo-public/`), the only path the endpoint forwards. The release fixes the rest: one sandbox, one image and one deployment per boot, the image size limits, the gateway's settings, inbound TCP 443 only.
- **Inner: OpenShell's sandbox policy**, `policy.yaml`, signed verbatim into ADMIT and enforced by OpenShell's supervisor: Landlock, user 1500, `/sandbox` and `/tmp` writable, egress only to `api.github.com` (read-only REST). `--expect-policy` compares it byte for byte with the policy the owner signed, and the verifier compares that with the effective policy OpenShell reports (claim `policy.effective`, which also lists what upstream added, such as the supervisor's baseline paths).

The ledger records the whole deployment in the clear: the signed request with both layers, the image's ID, and what OpenShell reports running. End users check it against the owner's public key, the release manifest and this example's `policy.yaml`, and can pin more ([below](#deploy-verify-call)).

## Deploy, verify, call

```shell
scripts/build-demo-agent.sh
# Owner:
vopenshell deploy --endpoint HOST:443 --owner-key ~/.vopenshell/owner.key \
    --manifest out/gcp-snp/prod/release.json --deploy examples/public-service/deploy.toml
# End users (OWNER_PUB: the owner's base64 public key, published out of band):
vopenshell verify --endpoint HOST:443 --owner-pub OWNER_PUB --access public \
    --manifest out/gcp-snp/prod/release.json \
    --expect-policy examples/public-service/policy.yaml
vopenshell call --endpoint HOST:443 --owner-pub OWNER_PUB --access public \
    --manifest out/gcp-snp/prod/release.json \
    --expect-policy examples/public-service/policy.yaml \
    GET /agent/demo-public/
```

`verify` and `call` check stage `deployed` by default: the ledger must end with CLOSED, the closing step that destroyed OpenShell's admin identity (claim `deploy.closed`). After CLOSED no admin credential exists, provided no root compromise of the CVM occurred before CLOSED; a credential copied before CLOSED can open new admin connections until the provisioning certificate's notAfter, which relies on the guest clock, and an admin connection opened before notAfter can keep working after it. A boot takes one deployment: after CLOSED every further deploy is refused, so what the owner deployed stays what end users call until the VM reboots.

Give the expectations to `call` as well as to `verify`. `call` verifies the machine again before every request and keeps no expectation from an earlier `verify`. Without `--expect-policy` it accepts any policy the owner key signed, for example one the owner deployed after a reboot, and prints a note saying so. To pin more than the policy:

- `--expect-image sha256:<image ID>`: the image the sandbox runs (claim `deploy.image`). The ledger records the uploaded image's ID; rebuild it with `scripts/build-demo-agent.sh` (reproducible) and take `image_id` from `out/demo-agent-artifacts.json`.
- `--expect-deploy SHA256`: the whole signed request, if the owner publishes the digest `deploy` printed (`Request: sha256 ...`).

The commands assume `vopenshell` is on your `PATH` (see [Installation](../../README.md#quick-start)).

In public mode the endpoint passes no caller identity to the agent (`caller` is `null` in `GET /agent/demo-public/`).
