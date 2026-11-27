# Calling the DealPulse API with verification

This package is for programs that send user queries to the DealPulse API, such as a shopping agent. The API runs in a confidential VM under vOpenShell. Before a request leaves your machine, the vOpenShell client checks, on the connection that will carry it, that the VM runs the published DealPulse image under the published network policy, and that the deployment can no longer change. If any check fails, the request is not sent.

You do not need to change how you call DealPulse beyond its base URL: run the included proxy on your machine and send the same HTTP requests to it.

## Try it in five minutes

From the vOpenShell repository (Rust 1.95; Linux or macOS). This uses the repository's copy of the published values; before relying on it, see [Where the inputs came from](#assumptions). `inputs/endpoint` holds the VM's address, `34.121.160.253:443`.

```shell
git clone https://github.com/sept-usc/vOpenShell.git vopenshell && cd vopenshell
cargo build --release --locked -p vopenshell-cli --bin vopenshell
cd examples/dealpulse/caller
VOPENSHELL=../../../target/release/vopenshell ./run-proxy.sh     # verifies, then listens on 127.0.0.1:8480

curl 'http://127.0.0.1:8480/v1/deals?category=tv'               # in another terminal
```

To integrate, point DealPulse's base URL at `http://127.0.0.1:8480`. If the proxy answers with `x-vopenshell-proxy: not-sent` or `maybe-sent`, treat DealPulse as unavailable and **do not fall back to an unverified DealPulse URL**. Then read [`inputs/policy.yaml`](inputs/policy.yaml) (what the sandbox may reach) and [Assumptions](#assumptions).

For an agent with a shell sandbox (such as Muse), [`muse/SKILL.md`](muse/SKILL.md) does these steps for it: see [`muse/README.md`](muse/README.md).

`inputs/policy.yaml` is the deployed file byte for byte (the example's `policy.yaml` with the bucket name filled in). `inputs/` holds the published values of the current deployment (gcp-tdx, boot `4ede7b724229d4d24dc47555d91d4ebe`, DealPulse b399b0d, deployed 2026-11-27 02:11 UTC); a new deployment changes them. With a package from the owner instead of the repository, run `./run-proxy.sh` in the unpacked directory (it uses `bin/vopenshell`). The rest of this page explains each step.

## What is in the package

| Path | What it is |
| --- | --- |
| `run-proxy.sh` | Starts the verifying proxy with the inputs below. |
| `bin/vopenshell` | The vOpenShell client, if included: normally a static build for x86-64 Linux (any distribution). On other platforms, or to use your own, build it ([Building the client](#building-the-client)). |
| `inputs/endpoint` | The VM's address (`HOST:443`): `34.121.160.253:443` for the current deployment. |
| `inputs/owner.pub` | The deployment owner's public key. |
| `inputs/release.json` | The release manifest: reference measurements of the VM image (firmware, kernel, system), its platform and minimum TCB. |
| `inputs/policy.yaml` | The sandbox's network and filesystem policy, byte for byte as deployed. Read it: it is what keeps your queries in the VM. |
| `inputs/image-id` | The DealPulse container image the VM must run. |
| `inputs/request-digest` | The digest of the signed deployment request: image, policy, command and environment. |
| `DEALPULSE.md` | How the deployment is built, its full trust model and test results. |
| `extra/` | Review material, if included (image build record, release build info). |
| `SOURCE`, `SHA256SUMS` | The vOpenShell commit the package was made from, and file checksums. |

## Quick start

```shell
./run-proxy.sh
# proxy: listening on http://127.0.0.1:8480 -> HOST:443/agent/dealpulse/ (every request verified)

curl 'http://127.0.0.1:8480/v1/deals?category=tv'
curl 'http://127.0.0.1:8480/v1/search?q=oled%20tv'
curl 'http://127.0.0.1:8480/health'
```

At start the proxy verifies once and prints every check; it exits if the deployment does not pass. Then each request is forwarded only on a verified connection. The proxy adds the prefix `/agent/dealpulse`, so DealPulse receives `/v1/deals?category=tv` exactly as you sent it.

To check the hardware evidence the client needs Intel's and Google's certificates and revocation lists ("collateral"). It downloads them on first use into `~/.vopenshell` (or `$VOPENSHELL_HOME`) and reuses them until they expire. If the first start reports `NOT_READY` (some checks could not be made, which is not a failure), usually the download did not get through: allow HTTPS to `api.trustedservices.intel.com` and `certificates.trustedservices.intel.com` and plain HTTP to `privateca-content-*.storage.googleapis.com` (as your network requires), then fill the cache and start again:

```shell
VOPENSHELL=${VOPENSHELL:-./bin/vopenshell}
$VOPENSHELL collect --endpoint "$(<inputs/endpoint)" --manifest inputs/release.json   # lists each file it downloaded
./run-proxy.sh
```

## Integrating

1. Run the proxy next to your program (same host or same pod), on a loopback address. It refuses other addresses unless you pass `--allow-non-loopback`, because the hop from your program to the proxy is plain HTTP.
2. Set DealPulse's base URL in your program to `http://127.0.0.1:8480`. The proxy answers 400 to a request whose `Host` header names anything other than its own address (`127.0.0.1`, `localhost` or `[::1]` with its port), so that a web page in a local browser cannot use it through DNS rebinding. If your program reaches the proxy by another name (a sidecar service name, say), add it with `--allow-host NAME`.
3. Handle the answers DealPulse did not give. They carry a JSON body and the header `x-vopenshell-proxy`, which says whether the request can have reached DealPulse:
   - `not-sent`, the request was not sent:
     - `502 {"error":"vopenshell_verification_failed","verdict":"FAIL","claims":[...]}`: the deployment did not pass; `claims` names the checks that failed.
     - `502 {"error":"vopenshell_proxy_error","detail":"..."}`: no verified connection could be had (the VM could not be reached, for example).
     - `400 {"error":"vopenshell_proxy_bad_request","detail":"..."}`: the proxy refused the request itself (a `Host` it does not accept, a WebSocket upgrade, a header it may not forward).
     - `403 {"error":"vopenshell_proxy_cross_site","detail":"..."}`: the request carries `Origin` or a cross-site `Sec-Fetch-Site`, as browsers add for web pages; the proxy refuses them so that a page open in a local browser cannot send requests through it. Your program should not send these headers. A browser that sends neither header (older than about 2023, such as Safari before 16.4) is not caught for a plain GET such as an image or a link: the page cannot read the answer, but the request is sent (and signed with your key in restricted mode).
   - `maybe-sent`, `502 {"error":"vopenshell_proxy_no_answer","detail":"..."}`: the call failed after it started to be sent (the connection broke, the answer was cut or timed out), so DealPulse may have received it. Do not treat it as not sent, for example before repeating a request.

   **Do not fall back to an unverified DealPulse endpoint** (such as a Cloud Run URL) after any of these, or the guarantee below no longer holds for that query. Treat it as "DealPulse unavailable".
4. A forwarded answer carries `x-vopenshell-proxy: verified` and `x-vopenshell-appraised-at` (the Unix time of the verification the connection passed). `verified` means the request went out on a verified connection; the status is DealPulse's, except for the endpoint's own refusals before DealPulse (for example 503 after a fault or when the VM is busy), which arrive the same way.

### How often it verifies

By default every request gets its own connection and a fresh verification, with a random nonce bound to that TLS connection. That costs one evidence round trip and an appraisal per request: measured from a host in the VM's own cloud zone, about 0.31 s per request end to end, against about 3 ms on a reused connection (add your network round trips to both).

`./run-proxy.sh --reverify-after 300` (at most 3600) keeps a connection that passed and sends further requests on it for up to 300 seconds from the start of its verification. This is sound for one reason: the evidence binds the VM's TLS key, which is generated in the VM's memory at boot, and the connection is pinned to that key. After the deployment is closed it cannot change until a reboot, and a reboot changes the key, so the pinned connection fails and the proxy verifies afresh. During those seconds the proxy keeps the result of that one verification; it does not check anything again. So it does not see, until the interval ends: a fault in the VM (the VM then answers 503 to every request, and on a 503 the proxy drops all its kept connections), changes outside the VM such as Intel raising its minimum TCB, or a certificate or Intel TCB data that expires. Choose the interval with that in mind. With it, "verified before each request" no longer holds; "verified at most N seconds before each request" does.

`--connections N` (default 4) is how many requests may be in flight at once, each on its own connection.

### On gcp-tdx: Google's vTPM

`./run-proxy.sh --tdx-anchor td` accepts the deployment record on Intel's TD quote alone instead of also requiring Google's vTPM. It still relies on Google's TD firmware and host inputs ([Assumptions](#assumptions)).

### Without the proxy

The proxy is a convenience. The same check, for one request, from a shell or a subprocess:

```shell
bin/vopenshell call --endpoint "$(<inputs/endpoint)" --owner-pub "$(<inputs/owner.pub)" \
    --manifest inputs/release.json --access public \
    --expect-policy inputs/policy.yaml --expect-image "$(<inputs/image-id)" \
    --expect-deploy "$(<inputs/request-digest)" \
    GET '/agent/dealpulse/v1/deals?category=tv'
```

`bin/vopenshell verify` with the same options prints every check without sending a request, and `--save-evidence FILE` keeps the evidence for your records. A saved report shows what was true at that moment on that connection; it does not replace verifying before each request.

## What a passing verification establishes

- The VM is a genuine Intel TDX (or AMD SEV-SNP) confidential VM with debug off and an accepted TCB, running the vOpenShell release in `inputs/release.json`.
- It runs the DealPulse image `inputs/image-id`, under the policy `inputs/policy.yaml`, with the command and environment of `inputs/request-digest` (among them: uvicorn's access log off).
- The deployment is closed: no one, including the owner, can change it until the VM reboots.
- Your request travels on the TLS connection the evidence is bound to, so it reaches that sandbox.
- The policy lets the sandbox send only read requests to one public Google Cloud Storage bucket: the metadata and the content of `serving/latest.json` and of the snapshot versions under `serving/versions/` (exceptions in [Assumptions](#assumptions)). A search with no match is kept only inside the VM: the upload of misses to DealPulse's inbox is not allowed. Every other host, method and path is refused. The published DealPulse code puts nothing from your queries in those requests. Your queries therefore are not sent to the owner, to DealPulse's operators or to any third party, under that policy and provided the image is the published code ([Assumptions](#assumptions)). A modified image could still carry data out in the allowed requests (query parameters, headers, timing), to Google's storage frontend for that one bucket, where the bucket's owner could read it in access logs, and in the name lookups (DNS) its connection attempts cause. The endpoint passes no caller identity to DealPulse.

## Assumptions

Decide whether these are acceptable for your use. Details are in `DEALPULSE.md`, section "Trust model".

- **The owner's image.** The image is not reproducibly built yet: you cannot rebuild `inputs/image-id` from DealPulse's source. You trust that the owner's image is the published DealPulse commit, or review the image tar and the source (ask the owner for both).
- **The policy is right for you.** Verification proves the policy is the published one, not that it is strict enough. Measured exceptions you should know: an allowed GET may carry extra query parameters and request headers (bounded, and only to Google's storage frontend for that bucket), HEAD passes the GET rules, and `X-HTTP-Method-Override` passes the method check (writes still fail because every request is anonymous).
- **The platform and software.** Intel (or AMD) hardware and attestation keys; Google's firmware and host, and on gcp-tdx without `--tdx-anchor td` also Google's vTPM; OpenShell, the Linux kernel and vOpenShell, without exploitable bugs.
- **Where the inputs came from.** Verification proves the VM matches `inputs/`, not that `inputs/` names the right deployment. Whoever can change them (push to this branch, or hand you the package) can replace `owner.pub`, `image-id`, `policy.yaml` and `request-digest` with their own deployment, and it verifies just the same. The repository copy is a convenience for trying it out; for real use, get at least `owner.pub` (better, all of `inputs/`) from the owner over a channel you trust, and compare.
- **The client you run.** The `bin/vopenshell` you received, or one you built from the vOpenShell source at `SOURCE`.

## What it does not establish

- **Which data answered, or that it is genuine.** Whoever can write the snapshot buckets can change the deals; the API reports a snapshot revision, but nothing binds an answer to a particular snapshot's content.
- **DealPulse's own correctness**, and the accuracy of the sites it crawls.
- **Network metadata**: your IP address, request timing and response sizes are visible to the network and the cloud provider.

## When the inputs change

The inputs describe one deployment. A new deployment (a reboot, a new DealPulse version, a policy or command change) has a new request digest, and possibly a new image ID, policy or release. With the old package, verification then fails and the proxy sends nothing; ask the owner for the new package. That is intended: a deployment you have not been told about is not accepted.

Suggested wording if you describe this to your users: "[Your product] checks, before sending queries, that DealPulse runs the owner's published image and network policy in a confidential VM, closed to changes; under that policy and the published code, your queries are not sent out of the VM. See the assumptions." Link to the assumptions above. Do not say "before each request" if you run the proxy with `--reverify-after`, do not call the code reproducible or reviewed from source (the image is not reproducibly built yet), and avoid absolute claims such as "completely secure" or "cannot leave".

## Building the client

The client is the `vopenshell-cli` crate of vOpenShell (Rust 1.95; ask the owner for access to the source):

```shell
git checkout "$(cat SOURCE)"
cargo build --release --locked -p vopenshell-cli --bin vopenshell
VOPENSHELL=target/release/vopenshell ./run-proxy.sh
```
