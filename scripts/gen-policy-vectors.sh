#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Regenerates tests/fixtures/policy-vectors.json: upstream OpenShell's own
# conversion of authored policies and its verdict on them, at the pinned
# commit, as test vectors for the policy model shared by the verifier, client
# and guest (crates/policy-check).
#
# For each input policy, scripts/policy-vectors/main.rs runs what a
# deployment runs: the CLI's parse, the gateway's canonicalization and
# create-time checks, the JSON rendering `openshell sandbox get` prints, and
# the supervisor's policy load, with the gateway aliases the loaded policy
# admits. It is compiled against the pinned build clone
# (~/.cache/vos-build/openshell-src) in the builder container. Inputs:
#   - examples/*/*.yaml (the policies the examples deploy);
#   - tests/fixtures/policy/*.yaml (synthetic cases for each conversion rule);
#   - upstream's own example and test policies listed below.
#
# Usage: scripts/gen-policy-vectors.sh

set -euo pipefail

# shellcheck source=scripts/lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"

case "${1:-}" in
	"") ;;
	-h | --help)
		sed -n '2,/^set -euo/p' "${BASH_SOURCE[0]}" | sed -e '$d' -e 's/^# \{0,1\}//'
		exit 0
		;;
	*) die "unknown argument: $1" ;;
esac

require_cmd docker git jq
check_not_tmp "$VOS_BUILD_DIR"

# Upstream policies (paths at the pinned commit). Templates with placeholders
# are left out. The content-guard example attaches a network middleware,
# which vOpenShell refuses: crates/policy-check tests that refusal and its
# gateway-alias rule on it.
UPSTREAM_POLICIES=(
	examples/sandbox-policy-quickstart/policy.yaml
	examples/local-inference/sandbox-policy.yaml
	examples/transparent-tcp-redis/policy.yaml
	examples/jupyter-sandbox/policy.yaml
	examples/policy-advisor/sandbox-policy.yaml
	examples/governance-interceptor/policy.yaml
	examples/supervisor-middleware-content-guard/policy.yaml
	scripts/agents/gator/policy.yaml
	crates/openshell-supervisor-network/testdata/sandbox-policy.yaml
	crates/openshell-prover/testdata/policy.yaml
	crates/openshell-policy/testdata/mcp-version-profiles.yaml
	crates/openshell-driver-mxc/examples/demo.yaml
)

src="${VOS_BUILD_DIR}/openshell-src"
ensure_openshell_build_clone "$src"

# The generator lives under the clone's .cache/ (untracked, allowed by the
# clean-clone check), so it can depend on upstream crates by relative path.
gen="${src}/.cache/vos-policy-vectors"
rm -rf "$gen"
mkdir -p "$gen/src" "$gen/inputs"
cp "${VOS_REPO_ROOT}/scripts/policy-vectors/main.rs" "$gen/src/main.rs"
cat >"$gen/Cargo.toml" <<'EOF'
[package]
name = "vos-policy-vectors"
version = "0.0.0"
edition = "2024"
publish = false

[dependencies]
openshell-core = { path = "../../crates/openshell-core" }
openshell-policy = { path = "../../crates/openshell-policy" }
openshell-supervisor-network = { path = "../../crates/openshell-supervisor-network" }
prost = "0.14"
serde_json = "1"

[workspace]
EOF
# Start from upstream's lock file so dependencies resolve to its versions.
cp "${src}/Cargo.lock" "$gen/Cargo.lock"

args=()
add_local() {
	local rel="$1" name
	name="$(tr '/' '_' <<<"$rel")"
	cp "${VOS_REPO_ROOT}/${rel}" "$gen/inputs/${name}"
	args+=("vopenshell:${rel}=inputs/${name}")
}
for f in "${VOS_REPO_ROOT}"/examples/*/*.yaml "${VOS_REPO_ROOT}"/tests/fixtures/policy/*.yaml; do
	add_local "${f#"${VOS_REPO_ROOT}/"}"
done
for rel in "${UPSTREAM_POLICIES[@]}"; do
	[[ -f "${src}/${rel}" ]] || die "upstream policy ${rel} not found at ${OPENSHELL_COMMIT}"
	args+=("openshell:${rel}=../../${rel}")
done

log "computing ${#args[@]} vectors with OpenShell ${OPENSHELL_COMMIT:0:12} in the builder container"
out="$(mktemp -p "$VOS_BUILD_DIR" policy-vectors.XXXXXX)"
trap 'rm -f "$out"' EXIT
run_in_builder "$src" "${VOS_BUILD_DIR}/policy-vectors-target" \
	bash -c 'cd .cache/vos-policy-vectors && cargo run --quiet --release -- "$@"' _ "${args[@]}" >"$out"

dest="${VOS_REPO_ROOT}/tests/fixtures/policy-vectors.json"
jq --arg c "$OPENSHELL_COMMIT" \
	'{openshell_commit: $c, generator: "scripts/gen-policy-vectors.sh", vectors: .}' "$out" >"$dest"
log "wrote ${dest#"${VOS_REPO_ROOT}/"}: $(jq '[.vectors[] | select(.upstream_json)] | length' "$dest") converted, $(jq '[.vectors[] | select(.upstream_error)] | length' "$dest") rejected by the conversion, $(jq '[.vectors[] | select(.upstream_create_error)] | length' "$dest") at create, $(jq '[.vectors[] | select(.upstream_runtime_error)] | length' "$dest") by the supervisor"
