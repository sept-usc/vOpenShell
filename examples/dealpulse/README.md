# Example: the DealPulse API as a verifiable public service

[DealPulse](https://github.com/sept-usc/dealpulse) answers shopping agents (Muse and others) with ranked US deals and coupon codes. Since its two-service rearchitecture (DealPulse main `9d7d2d4`, `docs/architecture.md` there) it has two applications:

- a **collector** (the worker, with its database) that crawls public feeds and retailer catalogs and publishes each complete catalog as an immutable, checksummed serving snapshot under `serving/` in a private bucket (`serving/latest.json` names the current `serving/versions/<revision>-<sha256>.json.gz`);
- a **serving** application (`dealpulse.serve`): a synchronization process (`dealpulse.sync`) that polls `serving/latest.json` every 5 seconds, validates the snapshot it names (size, SHA-256, revision) and writes it to a local file, and an HTTP server (Starlette on uvicorn) that reads only that local file and serves `/v1/deals`, `/v1/search`, `/v1/categories`, `/v1/coupons`, `/v1/meta` and `/health` without remote I/O.

This example runs the **serving application** in a vOpenShell confidential VM (`gcp-tdx` or `gcp-snp`) in `public` access mode, so that a caller can check, before sending a query:

- that the VM runs the DealPulse image the owner published (`--expect-image`);
- that the sandbox may send only GET requests for the serving snapshot objects of one public bucket (`serving/latest.json` and `serving/versions/*.json.gz`, metadata and content), so that, with the published DealPulse code, the caller's queries are not sent out of the VM (`--expect-policy`; what an allowed GET could still carry is in the [trust model](#trust-model)).

The collector stays outside the VM: it never sees a user query. DealPulse's code is used unchanged; the example adapts it only through the image build, the start command and environment variables.

**Searches with no match stay in the VM.** In this mode DealPulse records a search that found nothing in a local inbox, and sync tries to upload it (`inbox/<instance>/<key>.json` under the transport bucket) so that the collector can look for the product. The policy allows no write, so every such upload is refused inside the VM and never reaches GCS; the API answers `"hydration": {"status": "recorded", "durable": false}`. The collector therefore does not learn about misses from this deployment. Allowing the upload is possible but changes what callers can be told (the search text would leave the VM), needs a write path without credentials in the VM, and is a decision for the owner, not a default.

Files:

- `../../scripts/build-dealpulse.sh`: builds the image from one DealPulse commit with DealPulse's own Dockerfile plus one layer, `Dockerfile.vos`, checks it, saves `out/images/dealpulse-vos1.tar` and prints the image ID.
- `Dockerfile.vos`: the one layer over DealPulse's image. OpenShell requires a working directory the sandbox user can write, and DealPulse's, `/app`, belongs to root; the layer adds `/sandbox`, owned by `app`, as the working directory. `/app` stays read-only, and the command finds the code there (`PYTHONPATH=/app`).
- `deploy.toml` (format 5): the boot's one sandbox, `dealpulse`, its command (`python3.13 -m dealpulse.serve`), environment and memory limit, `access = "public"` and the route `/agent/dealpulse/` to port 8080.
- `policy.yaml`: the OpenShell sandbox policy. Its header explains every rule. Callers pass it to `--expect-policy`.
- `caller/`: the package for callers (README for a shopping agent's integrators, `run-proxy.sh`); `../../scripts/pack-dealpulse-caller.sh` packs it with the published values of one deployment ([Callers that are programs](#callers-that-are-programs)).

`deploy.toml` and `policy.yaml` contain the placeholder `REPLACE_ME_BUCKET`; the deployed files carry the real bucket name and are the ones to publish.

## How sync reads the snapshot without credentials

The sandbox cannot reach the GCE metadata server: vOpenShell refuses link-local hosts in a policy (OpenShell Policy), OpenShell refuses connections that resolve to loopback or link-local addresses at run time, and the VM has no service account at all (`platforms/gcp-snp/deploy/create-vm.sh`, `--no-service-account --no-scopes`). The usual Application Default Credentials therefore get no token, and vOpenShell does not support OpenShell's `google-cloud` provider (it refuses authored `credential_binding` and configures no token refresh).

Instead, the serving snapshots are published in a **separate, publicly readable bucket**, and sync reads them anonymously: with `STORAGE_EMULATOR_HOST=https://storage.googleapis.com`, google-cloud-storage uses anonymous credentials and that address and never asks for a token (google-cloud-storage 3.17.1, `client.py` lines 203-204 and 250-265). `DISABLE_GCS_PYTHON_CLIENT_OTEL_BUCKET_METADATA=true` turns off the client's background bucket lookup. Measured with DealPulse's `Sync` and `BlobStore` and its pinned requirements, sync then sends exactly these requests, without an `Authorization` header and to no other host (the object name is one path segment, its slashes encoded as `%2F`):

```text
GET /storage/v1/b/<bucket>/o/serving%2Flatest.json?projection=noAcl&prettyPrint=false
GET /download/storage/v1/b/<bucket>/o/serving%2Flatest.json?generation=<n>&alt=media&ifGenerationMatch=<n>
GET /storage/v1/b/<bucket>/o/serving%2Fversions%2F<revision>-<sha256>.json.gz?projection=noAcl&prettyPrint=false
GET /download/storage/v1/b/<bucket>/o/serving%2Fversions%2F<revision>-<sha256>.json.gz?generation=<n>&alt=media&ifGenerationMatch=<n>
POST /upload/storage/v1/b/<bucket>/o?uploadType=multipart&ifGenerationMatch=0   (a miss; refused by the policy)
```

An unchanged manifest costs one metadata GET per 5 seconds. OpenShell refuses `%2F` in a path by default; the policy sets `allow_encoded_slash: true`, under which OpenShell keeps `%2F` in the canonical path and matches the rules against it.

The serving snapshot is meant to be distributable: DealPulse's publisher builds it from an allow-list (`dealpulse/database.py`, `publish`): the catalog, the public part of the scheduler state (run times, source status) and the number of pending discovery jobs, never queued searches, credentials, fetch validators or per-deal demand. The private transport bucket itself stays private: it also holds the inbox of other serving instances (`inbox/`) and dead letters, so a copy job publishes only `serving/`.

## Prepare GCS (owner, once)

In the project of the collector (DealPulse's `deploy/staging/storage.sh` creates its private transport bucket):

1. Create the public bucket `<project>-dealpulse-serving-public` with uniform bucket-level access, and grant `allUsers` `roles/storage.legacyObjectReader` on it: read an object by name, but not list the bucket. An organization policy that enforces public access prevention must allow it.
2. Create a copy job (for example a Cloud Run job with the Cloud SDK image, run every minute or every few minutes by Cloud Scheduler) whose service account may read only `serving/` of the private transport bucket (an IAM condition on the object name prefix) and write the public bucket. It copies new `serving/versions/*` objects first (they are immutable; `--no-clobber`), then `serving/latest.json` with `--cache-control=no-cache`, so the manifest never names a missing object.
3. Do not point DealPulse's other serving deployments (its Cloud Run API) at this public bucket: they would try to upload their misses into it.

These steps create billable resources and change IAM; review the exact commands before running them. The test deployment instead ran DealPulse's worker on the build VM and copied its `serving/` to the test bucket every minute (see [Test status](#test-status)).

## Deploy

```shell
# 1. Build from one DealPulse commit (not the working tree). Prints the image ID.
scripts/build-dealpulse.sh ~/Documents/dealpulse <commit>
#   <tar sha256>  images/dealpulse-vos1.tar
#   sha256:<id>  vopenshell/dealpulse:<commit12>  (--expect-image sha256:<id>)

# 2. Put the public bucket into both files. Keep the result: it is what you publish.
sed -i "s/REPLACE_ME_BUCKET/<project>-dealpulse-serving-public/g" examples/dealpulse/deploy.toml examples/dealpulse/policy.yaml

# 3. Deploy to a fresh VM started in public access mode.
vopenshell deploy --endpoint HOST:443 --owner-key ~/.vopenshell/owner.key \
    --manifest out/gcp-tdx/prod/release.json --deploy examples/dealpulse/deploy.toml
```

`deploy` verifies the VM at stage `pre-deploy`, uploads the tar on the attested connection, and verifies again at stage `deployed`. Its output shows the request digest (`Request: sha256 ...`) and, in `deploy.image`, the image ID the VM's Docker reports. That is the value to publish: it is the manifest or index digest under the containerd image store, which `scripts/build-dealpulse.sh` reads the same way (it requires that store). A config digest from a Docker with the classic store never matches. The image is not reproducible (DealPulse's Dockerfile names `python:3.13-slim` by tag and pins only direct dependencies), so publish the ID of the tar you deployed, not of a rebuild.

**Publish**, through a channel callers trust (none of these is secret):

| Value | Why callers need it |
|---|---|
| `release.json` of the VM image (or its source commit, to rebuild it) | Hardware and boot measurements to accept (`--manifest`) |
| The owner's public key (`~/.vopenshell/owner.key.pub`) | Who may authorize the deployment (`--owner-pub`) |
| The deployed `policy.yaml`, bucket filled in | The exact egress rules (`--expect-policy`) |
| The image ID `sha256:...` and the DealPulse commit it was built from | The code that runs (`--expect-image`) |
| `HOST`, the VM's address | Where to connect |
| The request digest `deploy` printed (`Request: sha256 ...`), new for every deployment | Pins the whole signed request: command, environment, routes and memory limit (`--expect-deploy`) |

## Verify and call (every caller, every call)

Set the values the owner published:

```shell
HOST=203.0.113.10
OWNER_PUB='<owner public key, base64>'
IMAGE='sha256:<published image ID>'
REQUEST='<published request digest>'
MANIFEST=release.json          # the published release manifest
POLICY=dealpulse-policy.yaml   # the published policy, byte for byte
```

Then call. `call` verifies the VM again on the same connection before it sends the request, and keeps nothing from an earlier `verify`:

```shell
vopenshell call --endpoint "$HOST:443" --manifest "$MANIFEST" \
    --owner-pub "$OWNER_PUB" --access public \
    --expect-policy "$POLICY" --expect-image "$IMAGE" --expect-deploy "$REQUEST" \
    GET '/agent/dealpulse/v1/deals?category=tv'
```

On `gcp-tdx`, add `--tdx-anchor td` to accept the deployment record on Intel's TD quote alone instead of also requiring Google's vTPM ([Trust model](#trust-model)). `vopenshell verify` takes the same options and prints every check; use it to review the deployment, then pass the same options to `call`.

**Pass `--expect-policy`, `--expect-image` and `--expect-deploy` on every call.** Without `--expect-policy` the client accepts any policy the owner key signed, so the egress limits are not checked at all; without `--expect-image` it accepts any image the owner uploaded; without `--expect-deploy` it accepts any command and environment, for example one without `--no-access-log` or with `DP_HYDRATE=1` (the egress rules would still refuse their uploads, but not the logging). There are no `--require-final` or `--expect-sandboxes` options: stage `deployed`, the default, already requires the closed deployment (ledger ends with CLOSED), and a boot runs exactly one sandbox, whose name is in the call path.

What the caller trusts, and where it comes from: the release manifest and owner key (published by the owner, obtained out of band); the policy file, image ID and request digest (published by the owner, obtained out of band; the caller may review the policy and, with the DealPulse commit, the source); the vOpenShell client and verifier the caller runs; and the platform roots built into the client (AMD, Intel, Google's vTPM certificates).

The API sees the path without the prefix: `/agent/dealpulse/v1/deals?category=tv` reaches DealPulse as `/v1/deals?category=tv`. Other examples: `GET '/agent/dealpulse/v1/search?q=65%20inch%20oled%20tv'`, `GET /agent/dealpulse/health`.

## Callers that are programs

A shopping agent that sends many queries can run `vopenshell proxy` next to it instead of running `call` per request: the program sends plain HTTP to the proxy on loopback, and the proxy forwards each request, under the route `/agent/dealpulse`, only on a connection that passed verification with the same expectations (every request by default; `--reverify-after SECS` reuses a passed connection). The owner sends the caller one tar made by `scripts/pack-dealpulse-caller.sh` from the published values (endpoint, owner key, manifest, deployed policy, image ID, request digest) and optionally a client binary; `caller/README.md`, inside it, explains the integration, the answers DealPulse did not give (`x-vopenshell-proxy: not-sent` or `maybe-sent`) and what a caller may claim. A new deployment needs a new package.

## Trust model

### What a passing call establishes

- **The code is the image the owner published**: the workload runs the image whose ID equals `--expect-image` (claim `deploy.image`), from the tar the owner signed.
- **The runtime policy is the published one**: ADMIT holds exactly the `--expect-policy` bytes and OpenShell reports the matching effective policy (`policy.effective`).
- **The deployment cannot change**: the ledger ends with CLOSED, the administrative credential is destroyed, and the boot takes no other deployment until it reboots.
- **The connection reaches this sandbox**: the evidence is bound to the caller's nonce and to the TLS key of the connection that carries the request.
- **Queries can leave the VM only as reads of the public serving snapshot objects**: the sandbox may send only GET for the metadata and content of `serving/latest.json` and `serving/versions/*.json.gz` in one bucket, on `storage.googleapis.com`, from `python3.13`; every other host, method, path and the metadata server are refused, so sync's uploads of searches with no match are refused too. What such a read could still carry is bounded but not zero: query parameters (they cannot be allow-listed), request headers (User-Agent, `x-goog-*`), the object name under `serving/versions/` (the rule matches any name ending in `.json.gz` there), and the number and timing of requests. All of it goes only to Google's GCS frontend for our bucket: Google sees it, and our bucket's access logs (if enabled) record it. The unmodified DealPulse code sends only the requests listed above. Writes are refused twice: by the policy, and by GCS, since every request is anonymous. The second matters: an allowed GET that carries `X-HTTP-Method-Override: DELETE` passes OpenShell's method check and GCS honors the override (measured on `gcp-tdx`: GCS answered 401 for the anonymous caller), and HEAD passes the GET rules. Giving the sandbox credentials would therefore need more than this policy.
- **The HTTP server and sync are one executable**: both run `/usr/local/bin/python3.13`, so the policy cannot tell them apart; it bounds what the sandbox as a whole may send. That the HTTP server itself does no remote I/O is DealPulse's code, not the policy.
- **No access log**: with `--expect-deploy`, the command is the published one, so `dealpulse.serve` starts uvicorn with `--no-access-log`; the production image keeps all logs in memory and never sends them to the console.
- **No caller identity**: in public mode the endpoint reads no signature and passes no caller key to DealPulse.

### What it does not establish

- **Data integrity**: whoever can write the private or public bucket, the collector, its database or the copy job can change the data. Sync checks each snapshot's SHA-256 against the manifest and refuses older revisions, which catches corruption and rollback within what the manifest says, but the manifest is not signed. `/health` reports `snapshot_revision`, but nothing binds an answer to it. The snapshots are public, so anyone can download them.
- **Correctness of DealPulse's code**, and of the source sites' content.
- **Network metadata**: the caller's IP address, timing and response sizes are visible to the network and the cloud.
- **Misses do not reach the collector**: searches with no match stay in the sandbox's local inbox (lost at reboot), so the collector's miss recovery does not see them. In this mode DealPulse keeps impression counts local and uploads none.
- **Freshness**: visibility delay adds the collector's publication, the copy job's interval, sync's 5-second check and the API's reload; a five-second check is not a five-second price-freshness guarantee.

### Whom it trusts

- **AMD or Intel**: the CPU, its firmware, and the attestation keys and TCB data they publish.
- **Google**: on `gcp-snp`, the image and the deployment record rest on Google's vTPM. On `gcp-tdx` with `--tdx-anchor td`, verification does not rely on the vTPM: it accepts Intel's signed TD quote, but still relies on Google's TD firmware and host inputs (accepted as measured) and on Google for availability; and since the deployment record is bound into the quote only when evidence is requested, it also assumes no root compromise of the guest before that. (The current attestd still opens the vTPM on TDX; `td` only stops the verifier from trusting it.) Google also runs GCE, the network and GCS.
- **OpenShell, the Linux kernel and vOpenShell's measured services**, which enforce the policy and record the deployment.
- **The Python runtime and DealPulse's dependencies** in the image.
- **The image owner**, who publishes the image ID, the policy and the manifest (first version: no reproducible build).

### Future work

- A reproducible image build, so callers can rebuild the image ID from the DealPulse commit.
- Snapshot signing and rollback protection, and reporting the snapshot version in responses.
- Moving the collector into a confidential VM too.
- If the owner wants misses to reach the collector: a write-only inbox (for example a separate bucket where anyone may create but not read, list or overwrite objects) and an opt-in per request; this needs a DealPulse change (sync and the worker share one transport URI today) and changes what callers can be told.
- An app-store mode: the shopping agent's platform (Muse) runs vOpenShell for its users and installs agents such as DealPulse from packages like this one (image build, `policy.yaml`, `deploy.toml`); the platform is then the owner and each user verifies their own VM or sandbox. Today a boot runs one sandbox (`docs/design.md`); several different agents per VM need a multi-sandbox deployment, and per-caller isolation already gives each caller key its own sandbox of one agent.

## Test status

Current deployment (two-service serving, DealPulse b399b0d, image `sha256:edfce5096ad0…`, release `vos-tdx-prod-36feeefb0e6a`, production owner key, 2026-11-27; the 2026-11-26 deployment of 9d7d2d4 gave the same results): data came from a DealPulse worker on a separate VM (SQLite, no paid search) whose `serving/` prefix was copied to the public test bucket every minute. Measured on the VM: pre-deploy and deployed `verify` pass with `td+vtpm` and `td`; the first snapshot was loaded within 35 s of ADMIT, so OpenShell matched the rules with encoded slashes; `call` serves `/health`, `/v1/deals?category=tv` (20 deals) and `/v1/search?q=oled tv` (one LG OLED) in both anchors; a search with no match answers `hydration: recorded, durable: false` and no `inbox/` object appeared in the bucket; an altered policy, another image ID and another request digest each fail verification and `call` sends nothing; a new worker revision reached the API within 31 s (1047 to 1050); after 120 s `workload.live` and `live.matches_readback` pass. Not repeated for this image: the egress probe deployment below (the policy differs only in the paths allowed).

Earlier run, single-process API (DealPulse 306175d):

Run on `gcp-tdx` (c3-standard-4, release `vos-tdx-prod-36feeefb0e6a`, image `sha256:53824268bf44…`, DealPulse 306175d) with a real snapshot (1,351 deals) in a public test bucket; callers ran on one host allowed by the firewall. Measured:

- Reference values: `record-golden.sh` passed in both anchors; PCRs 2, 7, 12, 13, RTMR1 and RTMR2 equal the build's, RTMR0 matched the listed `c3-standard-4` host; only PCRs 0, 4, 11 and the minimum Intel data number were recorded from the first boot. They held across two VM resets.
- Published deployment: `verify` with `--expect-policy`, `--expect-image` and `--expect-deploy` passes with `td+vtpm` and with `--tdx-anchor td`; `call` serves `/health`, `/v1/deals?category=tv` (18 deals) and `/v1/search?q=65 inch oled tv` (no exact match in this snapshot, five alternatives; `oled tv` finds the one OLED TV) in both. A new snapshot was served 28 s after its upload. After 150 s the containers were unchanged (`workload.live`, `live.matches_readback`) and no object appeared under `demand/`.
- Callers' negative checks: an altered policy (`policy.effective`), another image ID (`deploy.image`) and another request digest (`deploy.admit`) each fail verification, and `call` sends nothing.
- Egress, in a separate test deployment (same image and policy, a probe script as the command; not published): writes (POST upload, DELETE), another object of the bucket and the metadata server's guest attributes get OpenShell's 403 or a refused connection; another bucket's object is cut off; httpbin.org and 169.254.169.254 refuse the connection; `metadata.google.internal` does not resolve. An extra query parameter, HEAD, and a GET with `X-HTTP-Method-Override` pass (see the trust model).

- Caller package and proxy (same deployment, from the firewall-allowed host, client built from this branch): the packed `run-proxy.sh` verified at start and served `/health`, `/v1/deals` and `/v1/search`; every request verified afresh took about 0.31 s end to end, a reused verified connection (`--reverify-after 300 --tdx-anchor td`) about 3 ms; 8 parallel requests with `--connections 4` all answered 200. Refused with 400 `not-sent`: a `Host` of another name (DNS rebinding) and an absolute-form request naming another authority, a WebSocket upgrade; a forged `x-vos-key` header was dropped. With the VM's answers dropped after verification (a forwarder in between), the call timed out as 502 `maybe-sent`; with the VM unreachable, the next request got 502 `not-sent`. The proxy refused to start with a wrong image ID (`deploy.image` FAIL), without `--expect-policy`/`--expect-deploy`, and on `0.0.0.0`.

Not tested: the copy job and its IAM condition (the test uploaded the snapshot directly), `gcp-snp`, the proxy's answer to a deployment that fails verification while it runs (only at start), and the API's log line for the refused impression upload (the production image shows no logs; the API kept serving).
