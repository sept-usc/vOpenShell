# vOpenShell

NVIDIA OpenShell runs AI agents in sandboxes whose security policies restrict their access to the surrounding system. vOpenShell adds remote verification through trusted execution environments (TEEs) and hardware-backed attestation. A caller can check evidence of a remote deployment against its own requirements before sending sensitive data or API keys.

## Why vOpenShell Exists

Before you or your agent shares data with another agent, you need to know whether its runtime enforces a security policy that meets your requirements. For example, you may want an agent to analyze a private document with network access limited to an approved model API.

The receiving agent may say that it runs with those restrictions, but its description alone cannot establish how your document will be handled. You need evidence connecting the runtime receiving your request to the security policy it is configured to enforce.

To protect the software responsible for enforcing that policy, vOpenShell runs OpenShell and the agent inside a **TEE** with CPU-enforced memory isolation. **Remote attestation** and a deployment record provide verifiable evidence of the runtime and the policy recorded from OpenShell. Your client checks this evidence against your requirements and confirms that it belongs to your connection before sending data. Policy enforcement depends on OpenShell and the Linux kernel working correctly. See the [trust model](docs/trust-model.md) for the software and platform assumptions verification relies on.

## What You Can Check

These checks describe the deployment at the time you connect. Choose a system release and owner identity you trust before using the evidence to decide whether to proceed. The result also depends on the system software working correctly.

| Your question | What vOpenShell checks |
|---|---|
| Is this the system I agreed to use? | The verified measurements match your expected runtime. |
| Was this deployment authorized by the owner I trust? | The deployment signature verifies against the owner public key you chose to trust. |
| Which code runs? | The agent runs the image recorded for the signed deployment. You can require that image's ID. |
| Which permissions apply? | The configuration reported by OpenShell matches the signed deployment and any policy you explicitly require. |
| How can I reach the agent? | The routes OpenShell reports match the routes the owner signed. The VM's endpoint applies each route's signed body and session limits. |
| Is my connection going to that environment? | The connection's encryption key matches the key recorded in the evidence. |
| Can the deployment still change? | The deployment is recorded as **CLOSED**: the VM took its one deployment for this boot and destroyed the administrative credential that could change it. A different agent, policy or set of callers needs a reboot. |

A matching policy shows that the configuration OpenShell reports equals the signed one. Enforcement inside the agent process still depends on the system software. Software bugs or unsafe agent behavior remain possible. The closing step also assumes that nobody gained root access to the VM before the deployment closed.

## Try the Live Deployment

A public deployment of [DealPulse](examples/dealpulse/README.md), a deals API for shopping agents, runs in a Google Cloud TDX confidential VM at `34.121.160.253:443`. Anyone can verify it and call it through the verifying proxy: see [examples/dealpulse/caller](examples/dealpulse/caller/README.md). The inputs there, including the address, are updated with each new deployment.

## How It Works

vOpenShell works on both sides of an agent connection: **deploy an agent others can verify**, or **verify a remote agent before sending it a request**. The same party can do both, or the two roles can belong to different parties.

**Deploy.** Start a vOpenShell VM inside a TEE with your owner public key and an access mode, and verify it before uploading anything. Sign one deployment: one agent, its image and its security policy; your client uploads the image. The VM runs the agent, records the configuration OpenShell reports, and closes the deployment. Nothing more can be deployed until the VM reboots.

**Verify and call.** Choose a trusted deployment owner and the runtime you expect, and the policy (and, if you need it, the image) the deployment must have. `vopenshell call` checks the deployment evidence and its binding to your connection, and sends your request over that connection only if verification passes. Include your requirements on every call; without `--expect-policy`, the client accepts any supported policy signed by the owner key you trust.

**Two policy layers.** A deployment carries two nested policies, both signed by the owner. The outer **vOpenShell policy**, the `[agent]` and `[policy]` tables of `deploy.toml` ([reference](docs/deploy-file.md)), decides which image the agent runs, with which command and environment, who may call it, which routes reach it and which providers it may use; vOpenShell's services in the VM enforce it. The inner **OpenShell policy**, a YAML file the outer layer names, restricts the agent's files, processes and network destinations inside its sandbox; OpenShell and the Linux kernel enforce it. The verifier compares what OpenShell reports with the signed policy.

**Platforms.** The repository implements two platforms on Google Cloud, `gcp-snp` (N2D with AMD SEV-SNP) and `gcp-tdx` (C3 with Intel TDX), and a `mock` platform for local tests that proves nothing about hardware. [docs/reference/platforms.md](docs/reference/platforms.md) lists what each platform provides and which claim rests on which root of trust.

## Quick Start

The build scripts run on x86-64 Linux (Debian 13 or Ubuntu 24.04) and need Docker Engine 29 or newer with the containerd image store and the buildx plugin, plus `git`, `jq`, `curl`, `openssl`, `python3` and `python3-venv`. Rust is installed by `rustup` from `rust-toolchain.toml`.

### 1. Build the CLI, OpenShell and a demo agent

```shell
scripts/build-vopenshell.sh        # the vopenshell CLI and the two VM programs
scripts/build-openshell.sh         # the pinned, unmodified OpenShell and its runtime images
scripts/build-demo-agent.sh        # a small HTTP agent: out/images/demo-agent-vos1.tar
export PATH="$PWD/out/vopenshell:$PATH"
```

[scripts/README.md](scripts/README.md) lists every build script and its outputs.

### 2. Try it locally (no cloud account)

```shell
tests/e2e-local/run.sh private
```

This runs a whole deployment on your machine with simulated evidence: boot, owner-signed deploy, close, verify and call. See [tests/e2e-local/README.md](tests/e2e-local/README.md) for the other modes.

### 3. Deploy on Google Cloud

Build the VM image (it needs LIEF for the boot measurements) and upload it to your project:

```shell
python3 -m venv ~/.cache/vos-build/python && . ~/.cache/vos-build/python/bin/activate
python3 -m pip install --only-binary=:all: -r scripts/requirements.txt
scripts/build-image.sh --variant prod                     # add --platform gcp-tdx for Intel TDX
export VOS_GCP_PROJECT=my-project                         # your project; gcloud auth login first
platforms/gcp-snp/deploy/create-network.sh --allowed-source-cidr "$(curl -4 -s https://ifconfig.me)/32" --yes
platforms/gcp-snp/deploy/upload-image.sh --variant prod --yes
MANIFEST=out/gcp-snp/prod/release.json
```

Create an owner key and a VM, and record the boot measurements on its first boot (this chooses that boot as your trusted reference):

```shell
vopenshell keygen --out ~/.vopenshell/owner.key
platforms/gcp-snp/deploy/create-vm.sh --owner-pub ~/.vopenshell/owner.key.pub --access restricted --yes
# run the "VM=... HOST=..." line the script prints, wait until https://$HOST/v1/status reports gateway_ready
platforms/gcp-snp/deploy/record-golden.sh --owner-pub ~/.vopenshell/owner.key.pub --access restricted --instance "$VM"
```

Verify the VM, deploy the demo agent, and call it with explicit expectations:

```shell
vopenshell verify --endpoint "$HOST:443" --owner-pub ~/.vopenshell/owner.key.pub \
    --manifest "$MANIFEST" --access restricted --stage pre-deploy
vopenshell deploy --endpoint "$HOST:443" --owner-key ~/.vopenshell/owner.key \
    --manifest "$MANIFEST" --deploy examples/private-agent/deploy.toml --access restricted
vopenshell call --endpoint "$HOST:443" --owner-key ~/.vopenshell/owner.key --manifest "$MANIFEST" \
    --access restricted --expect-policy examples/private-agent/policy.yaml \
    --expect-image "$(jq -r .image_id out/demo-agent-artifacts.json)" \
    GET /agent/demo-private/
```

`call` sends the request only if verification passes. Delete the VM when you are done (`gcloud compute instances delete "$VM" --zone us-central1-a --project "$VOS_GCP_PROJECT"`; `platforms/gcp-snp/deploy/cleanup.sh` removes every `vos-*` resource). Cloud resources incur charges while they exist. [platforms/gcp-snp/deploy/README.md](platforms/gcp-snp/deploy/README.md) and [platforms/gcp-tdx/README.md](platforms/gcp-tdx/README.md) describe the cloud scripts in detail; `vopenshell <command> --help` describes every command.

## Examples

| Example | What it shows |
|---|---|
| [private-agent](examples/private-agent/README.md) | Restricted access, the owner the only caller (the quick start above) |
| [allowlist-team](examples/allowlist-team/README.md) | Restricted access for a list of named callers |
| [public-service](examples/public-service/README.md) | Public access: anyone can verify and call |
| [pi-agent](examples/pi-agent/README.md), [opencode-agent](examples/opencode-agent/README.md) | Coding agents with a model provider, the API key sent only after verification |
| [pi-terminal](examples/pi-terminal/README.md) | An interactive sandbox over a WebSocket terminal |
| [live-qa](examples/live-qa/README.md) | A browser demo: verify once, then ask questions |
| [dealpulse](examples/dealpulse/README.md) | A real public API (DealPulse) and a verifying proxy for its callers |

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md): the components, one boot from start to CLOSED, how evidence is bound, and where the code is.
- [docs/design.md](docs/design.md): the normative design: formats, claims, roots of trust and the rules the verifier applies.
- [docs/trust-model.md](docs/trust-model.md): what a passing check means and what it assumes.
- [docs/deploy-file.md](docs/deploy-file.md): every field of `deploy.toml`.
- [docs/reference/](docs/reference/): per-platform facts and the OpenShell capabilities v0 relies on.
- [tests/README.md](tests/README.md): the test suites, local and on real hardware.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development and contribution guidelines. Report vulnerabilities privately as described there.

## License

Apache License 2.0. See [LICENSE](LICENSE).
