# openshell-policy-schema (vendored)

An unmodified copy of upstream OpenShell's authored policy schema crate. `crates/policy-check` (used by the verifier, the client and the guest) uses it to parse the owner-signed policy YAML in ADMIT exactly as OpenShell does, so the policy can be checked before ADMIT and compared with the effective policy OpenShell reports in READBACK (claim `policy.effective`).

| | |
|---|---|
| Upstream | [NVIDIA/OpenShell](https://github.com/NVIDIA/OpenShell) |
| Commit | `8719fc9f37a93dd96435cf6753ae53c8ee8809e6` (the commit the appliance runs) |
| File | `crates/openshell-policy-schema/src/lib.rs` → `src/lib.rs` |
| SHA-256 | `ec80479b1546a12b39dda7ccce280793c57e8bce7b324e086151fc3f0f40efea` |
| License | Apache-2.0, copyright NVIDIA CORPORATION & AFFILIATES (SPDX header kept in the file) |

`Cargo.toml` is vopenshell's own: it pins the dependency versions upstream's workspace uses (`noyalib` 0.0.28 under the name `serde_yml`, `miette` 7) without upstream's workspace inheritance or miette's `fancy` renderer.

Check that the copy is unchanged:

```shell
sha256sum third_party/openshell-policy-schema/src/lib.rs
git -C "$OPENSHELL_SOURCE" show 8719fc9f37a93dd96435cf6753ae53c8ee8809e6:crates/openshell-policy-schema/src/lib.rs | sha256sum
```

Bump it together with `OPENSHELL_COMMIT` in `scripts/lib/common.sh`: copy the file from the new commit, update the hash here, then regenerate the policy vectors (`scripts/gen-policy-vectors.sh`).
