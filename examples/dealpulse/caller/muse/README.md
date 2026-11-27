# Using verified DealPulse from Muse

[`SKILL.md`](SKILL.md) is an agent skill for Muse (or any agent with a shell
sandbox). It makes the agent start the vOpenShell proxy in its sandbox, check
that DealPulse's confidential VM passes verification, and then send every
DealPulse request through that proxy. It replaces the manual steps of the
[caller README](../README.md).

## Install

Review `SKILL.md`. Install it from a fixed commit, never from a branch, and
check its SHA-256 first: whoever can push to the branch could otherwise change
what Muse installs next time. Ask Muse, for example:

> Download https://raw.githubusercontent.com/sept-usc/vOpenShell/COMMIT/examples/dealpulse/caller/muse/SKILL.md and check that its SHA-256 is SKILL_SHA256. Only if it matches, install it as the skill `dealpulse-verified`, follow its Setup, then create the DealPulse connector exactly as it says.

`COMMIT` and `SKILL_SHA256` are given with each published version (see "When
the deployment changes").

The skill pins everything it relies on: the SHA-256 of the client binary and of
every published input, and the git tree ids of the client's source. Muse does
not read any of these values from the release page or from the proxy. So the
copy of `SKILL.md` you install is what you trust; install a copy you have
reviewed (or compare it with this repository).

## Sandbox network settings

The proxy needs, from the sandbox:

| Destination | Why |
| --- | --- |
| direct TCP to `34.121.160.253:443` | the DealPulse VM. A TLS-intercepting egress proxy makes verification fail, by design. |
| HTTPS `api.trustedservices.intel.com`, `certificates.trustedservices.intel.com`; HTTP `privateca-content-*.storage.googleapis.com` | Intel's and Google's certificates and revocation lists, on first use |
| HTTPS `github.com`, `raw.githubusercontent.com`, `release-assets.githubusercontent.com` | setup only: the skill, the repository and the client binary (GitHub redirects release downloads to `release-assets.githubusercontent.com`) |

Recommended: deny `dealpulse-shop.web.app`, `*.run.app` and `api.dealpulse.info`
over the normal (intercepted) HTTPS path, so the agent cannot fall back to the
unverified DealPulse on Cloud Run.

What these settings do not do: the rule that lets the proxy reach
`34.121.160.253:443` also lets any other program in the sandbox reach it,
including the model running `curl -k` against it. That request would reach the
real VM but without verification. The skill tells the model not to do this; it
is an instruction to the model, not something the sandbox enforces. Enforcing
it would need egress that only the proxy process may use.

## What it establishes, and what it does not

With a passing verification, every DealPulse request goes out on a TLS
connection bound to evidence that the VM runs the published DealPulse image
under the published policy, and that the deployment is closed. The policy lets
DealPulse only read deal data from one public bucket, so the content of queries is not sent
to DealPulse's operators, the owner, or third parties. The policy allows reads
of any object name under the bucket's snapshot path, so keeping queries
out of those reads rests on the published DealPulse code, not on the policy
([details and assumptions](../README.md#what-a-passing-verification-establishes)).
Metadata such as timing and sizes stays visible to the network.

The skill also tells the agent not to send queries anywhere else, including
store searches that DealPulse's presentation skill suggests when nothing
matches, unless the user agrees after being told. That too is an instruction
to the model.

It does not establish anything about the agent's side. The hop from the agent
to the proxy (`http://127.0.0.1:8480`) is plain HTTP inside the sandbox, so
whoever can see inside the sandbox can see the queries. Whether Muse's sandbox
runs inside Muse's own confidential VM is Muse's statement; this skill does
not verify it.

## When the deployment changes

A redeployment changes `inputs/` (at least `request-digest`). Publish a new
version of `SKILL.md` with the new checksums; the old version then stops at its
checksum step instead of trusting new values. A new client build needs a new
release asset and a new binary checksum.

The client binary was built from source tree `crates` `4e410b94…` with
`cargo zigbuild --locked --release --target x86_64-unknown-linux-musl` in the
repository's builder container (`scripts/lib/common.sh`, `run_in_builder`).
