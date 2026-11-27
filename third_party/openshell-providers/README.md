# openshell-providers (vendored)

Unmodified copies of upstream OpenShell's example provider profiles, `providers/*.yaml`, at the pinned commit. They are the files the appliance image carries in `/usr/share/vopenshell/provider-profiles` and the controller imports at boot ([scripts/README.md](../../scripts/README.md)); the image build reads them from upstream's git objects, not from here. The copies here are test input only: the controller's unit tests run its provider-profile model (`crates/guest/src/controller/profiles.rs`), its provider-environment checks (`provider_env.rs`) and its composition with the sandbox policy (`provider_policy.rs`, with `crates/policy-check/src/upstream/compose.rs`) on every pinned profile, in every `cargo test --workspace --locked`.

| | |
|---|---|
| Upstream | [NVIDIA/OpenShell](https://github.com/NVIDIA/OpenShell) |
| Commit | `8719fc9f37a93dd96435cf6753ae53c8ee8809e6` (the commit the appliance runs) |
| Files | `providers/*.yaml` → `*.yaml` (every regular `.yaml` file of that directory, as `scripts/build-image.sh` selects them; upstream's `providers/README.md` is not copied) |
| SHA-256 | per file in `SHA256SUMS` (`LC_ALL=C sha256sum *.yaml`); the set, the SHA-256 of `SHA256SUMS`, is `b02a3c21bbd00457c63db92103fb2f2a66d8ad6e5167bba3ae8a9e56c6d62912`, the `openshell-provider-profiles` artifact of the images built from this commit (for example in [tests/fixtures/reports/gcp-snp-20261008-private-final.md](../../tests/fixtures/reports/gcp-snp-20261008-private-final.md)) |
| License | Apache-2.0, copyright NVIDIA CORPORATION & AFFILIATES (SPDX header kept in each file) |

The unit test `pinned_profiles_are_upstreams` (`crates/guest/src/controller/profiles.rs`) fails unless the files here, but this README, are exactly those `SHA256SUMS` lists with those hashes, and the set is the digest above. `scripts/build-image.sh` refuses to build an image when the profiles it reads from upstream's git objects at `OPENSHELL_COMMIT` are another set than `SHA256SUMS` here. Check the copies against upstream by hand:

```shell
cd third_party/openshell-providers
for f in *.yaml; do
    printf '%s  %s\n' "$(git -C "$OPENSHELL_SOURCE" show 8719fc9f37a93dd96435cf6753ae53c8ee8809e6:providers/"$f" | sha256sum | cut -d' ' -f1)" "$f"
done | diff - SHA256SUMS
git -C "$OPENSHELL_SOURCE" ls-tree --name-only 8719fc9f37a93dd96435cf6753ae53c8ee8809e6 providers/ | grep '\.yaml$' | wc -l   # 17
```

Bump it together with `OPENSHELL_COMMIT` in `scripts/lib/common.sh`: replace the files with the new commit's `providers/*.yaml`, regenerate `SHA256SUMS`, and update the set digest here and in the test.
