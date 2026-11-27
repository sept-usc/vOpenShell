#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Runs inside the builder container (scripts/builder/Containerfile) with the
# pinned OpenShell clone at /src and the cargo target root at /target.
# Called by scripts/build-openshell.sh; not meant to be run directly.
#
# Mirrors upstream tasks/scripts/stage-prebuilt-binaries.sh (zig + cargo-
# zigbuild, glibc 2.28 floor for the supervisor, static musl for the sandbox,
# the same verification scripts), with two deliberate differences:
# - telemetry is compiled out of the gateway and the supervisor
#   (`--no-default-features --features defaults-without-telemetry`); the
#   upstream script cannot pass --no-default-features;
# - the gateway is built natively against trixie's glibc and system libz3
#   (the appliance ships libz3-4) instead of `vendored-z3`.
#
# Each flavour gets its own target directory so the zig CC overrides for the
# host triple never invalidate the native build.

set -euo pipefail

cd /src

native=/target/gnu-native
zig_gnu=/target/zig-gnu
zig_musl=/target/zig-musl

echo "==> gateway (native gnu, trixie glibc, no telemetry)"
cargo build --release --locked --target-dir "$native" \
	-p openshell-gateway --bin openshell-gateway \
	--no-default-features --features defaults-without-telemetry

echo "==> CLI (native gnu)"
cargo build --release --locked --target-dir "$native" \
	-p openshell-cli --bin openshell

echo "==> supervisor (zigbuild x86_64-unknown-linux-gnu.2.28, no telemetry)"
(
	eval "$(tasks/scripts/setup-zig-cc-wrapper.sh \
		x86_64-unknown-linux-gnu.2.28 x86_64-unknown-linux-gnu.2.28 "$zig_gnu/zig-gnu-wrapper/amd64")"
	cargo zigbuild --release --locked --target-dir "$zig_gnu" \
		--target x86_64-unknown-linux-gnu.2.28 \
		-p openshell-supervisor --bin openshell-supervisor \
		--no-default-features --features defaults-without-telemetry
)
tasks/scripts/verify-glibc-symbols.sh 2.28 "$zig_gnu/x86_64-unknown-linux-gnu/release/openshell-supervisor"

echo "==> sandbox (zigbuild x86_64-unknown-linux-musl, static)"
cargo zigbuild --release --locked --target-dir "$zig_musl" \
	--target x86_64-unknown-linux-musl \
	-p openshell-sandbox --bin openshell-sandbox
tasks/scripts/verify-static-binary.sh "$zig_musl/x86_64-unknown-linux-musl/release/openshell-sandbox"

echo "==> versions"
"$native/release/openshell-gateway" --version
"$native/release/openshell" --version
