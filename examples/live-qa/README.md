# Demo: live Q&A with an agent you can verify

Ask questions in a browser (or a terminal) and watch the answers arrive as the model writes them, from the [Pi agent](../pi-agent/README.md) running in an AMD SEV-SNP confidential VM under a signed policy. The agent has no tools. Its only network access is HTTPS to `openrouter.ai`, the model provider.

What the demo shows:

- **Verify first.** The page opens with a fresh verification: new evidence for a new nonce, and the claims a PASS rests on, such as the platform, the image, the policy and the access mode.
- **Verify once, then call many times.** Each question is one `vopenshell call --reuse-verification 3600`. The client does not fetch new evidence for each question. It appraises the verification it saved, at most one hour old, again with today's inputs, and connects with the endpoint key pinned. Only the attested boot holds that key, so no other machine can answer. The page marks each answer `verification reused`.
- **Only the owner may call.** The deployment is restricted and lists only the owner, so every question is signed with the owner key. An unsigned request is refused.

## Run it

You need the built CLI, the appliance image and its `release.json`, `out/images/pi-agent-vos1.tar` (`scripts/build-pi-agent.sh`), the Google Cloud environment of [`platforms/gcp-snp/deploy`](../../platforms/gcp-snp/deploy/README.md), and an OpenRouter API key in a file.

```shell
examples/live-qa/start.sh --openrouter-key-file ~/openrouter.key --yes   # about 3 minutes
python3 examples/live-qa/web.py        # then open http://127.0.0.1:8765/
examples/live-qa/ask.sh                # or ask in the terminal instead
examples/live-qa/stop.sh               # deletes the VM
```

`start.sh` creates one VM in restricted access, waits until it verifies at stage `pre-deploy`, deploys `examples/pi-agent/deploy.toml`, verifies at stage `deployed` against `examples/pi-agent/policy.yaml`, and saves that verification for reuse. The key goes only into the deploy command's environment. The client sends it only after the pre-deploy verification passed, and in the VM it reaches only OpenShell's credential store. Demo state, including the owner key, goes in `~/.vopenshell-live-qa` (`--dir` changes it).

`web.py` listens on 127.0.0.1 only. To use it from another machine, forward the port, for example `ssh -L 8765:127.0.0.1:8765 HOST`.

What it saves, measured on 2026-11-11 against one SEV-SNP VM from a VM in the same zone (20 calls each, `GET /agent/pi/healthz`): verifying on every call, p50 230 ms, and one call took 8.3 s because of the occasional slow SNP report; reusing the verification, p50 27 ms (25 to 31 ms).

## What reuse does not see

Reuse is sound because the evidence binds the TLS key generated in this boot's memory, and after `CLOSED` the boot's deployment and policy cannot change. After a reboot the key changes, the pinned connection fails, and the client verifies afresh.

A reused verification does not see a `FAULT` recorded after it was saved. The endpoint then answers 503 to every call, and the client forgets the saved verification, so the next question is verified afresh and refused. It also does not see changes outside the machine, such as a raised TCB minimum or a withdrawn release, until the saved verification is older than the limit. "Verify now" always fetches fresh evidence.

The model provider sees the questions: that is the destination the policy allows. The demo protects what the agent may do with your data and who may call it, not what OpenRouter does with the prompts.
