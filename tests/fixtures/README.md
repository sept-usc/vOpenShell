# Fixtures

Synthetic and captured test inputs. Never put private keys, credentials or other secrets here; captured evidence is public by design.

- `protocol_vectors_oracle.py`: `python3 tests/fixtures/protocol_vectors_oracle.py` recomputes and prints the vectors that `crates/protocol/src/vectors.rs` asserts, and exits 1 unless every printed digest is a hex string of that file, every hex string of 64 or more digits there is printed, and every printed canonical encoding is a string literal there (or consecutive ones joined), except three that the file checks only through their digests.
- `policy-vectors.json`: upstream OpenShell's own handling of authored policies (the example policies, `policy/*.yaml` and upstream's example policies) at the pinned commit: the JSON `openshell sandbox get` prints, the protobuf size the gateway limits, and whether the conversion, `sandbox create` or the supervisor's policy load refuses the policy. Regenerate with `scripts/gen-policy-vectors.sh`; `crates/policy-check` checks its conversion model and its pre-ADMIT acceptance checks against it.
- `policy/`: the synthetic policies for those vectors.
- `reports/`: attestation reports from real gcp-snp and gcp-tdx runs ([README](reports/README.md)): in `v2/`, those of the 2026-10-27 runs, kept as a record of those runs and read by no test; at the top level, reports of format v1 from the runs of 2026-10-08 to 2026-10-10, kept only as platform-measurement evidence, whose ledgers no test replays.
