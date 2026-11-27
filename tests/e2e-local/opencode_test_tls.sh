#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Makes the throwaway TLS material of tests/e2e-local/opencode_agent_test.mjs
# in DIR: a test CA (ca.crt) and a certificate for openrouter.ai signed by it
# (openrouter.ai.crt, openrouter.ai.key), valid for two days. The test serves
# a fake OpenRouter with it inside the image, without a network; the CA's key
# is deleted. DIR and the files are made readable for the image's user, so
# keep DIR private to the test and remove it afterwards.
#
# Usage: tests/e2e-local/opencode_test_tls.sh DIR

set -euo pipefail
dir="${1:?usage: $0 DIR}"
command -v openssl >/dev/null 2>&1 || {
	echo "error: openssl is required" >&2
	exit 1
}
mkdir -p "$dir"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
	-subj "/CN=vopenshell opencode test CA" \
	-addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" \
	-keyout "$dir/ca.key" -out "$dir/ca.crt" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=openrouter.ai" \
	-keyout "$dir/openrouter.ai.key" -out "$dir/openrouter.ai.csr" 2>/dev/null
openssl x509 -req -in "$dir/openrouter.ai.csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" -CAcreateserial \
	-days 2 -out "$dir/openrouter.ai.crt" \
	-extfile <(printf 'subjectAltName=DNS:openrouter.ai\nextendedKeyUsage=serverAuth\n') 2>/dev/null
rm -f "$dir/ca.key" "$dir/ca.srl" "$dir/openrouter.ai.csr"
chmod 0755 "$dir"
chmod 0644 "$dir/ca.crt" "$dir/openrouter.ai.crt" "$dir/openrouter.ai.key"
