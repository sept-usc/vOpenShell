#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# fault.sh <failed unit>
#
# Run by vopenshell-fault@.service (as root) when a critical unit fails:
# appends a FAULT event to the ledger through attestd's socket, then powers
# the VM off. The event is written with the controller's token, the root
# writer (attestd accepts the endpoint's token only from the endpoint's own
# unprivileged uid); the reason names the failed unit. FAULT is terminal, so
# a second FAULT is refused, which is fine. The reason holds only the unit
# name, never secrets.

set -u

SOCKET=/run/vopenshell/attestd.sock
TOKEN_DIR=/run/vopenshell
POWEROFF_DELAY=0
# The debug variant sets a delay so the serial log can be read first.
# shellcheck source=/dev/null
[ -r /etc/vopenshell/fault.conf ] && . /etc/vopenshell/fault.conf

unit="$(printf '%s' "${1:-unknown}" | tr -cd 'A-Za-z0-9@._:-' | cut -c1-200)"
writer=controller

if [ -S "$SOCKET" ] && [ -r "$TOKEN_DIR/$writer.token" ]; then
	token="$(tr -cd '0-9a-f' <"$TOKEN_DIR/$writer.token")"
	line="$(printf '{"op":"append","kind":"FAULT","body":{"reason":"unit failed: %s","writer":"%s"},"token":"%s"}' \
		"$unit" "$writer" "$token")"
	reply="$(printf '%s\n' "$line" | timeout 30 nc -N -U "$SOCKET" 2>&1 | head -c 512)"
	echo "FAULT for $unit: ${reply:-no reply}" >&2
else
	echo "FAULT for $unit: attestd unavailable, not recorded" >&2
fi

case "$POWEROFF_DELAY" in '' | *[!0-9]*) POWEROFF_DELAY=0 ;; esac
if [ "$POWEROFF_DELAY" -gt 0 ]; then
	echo "FAULT for $unit: waiting ${POWEROFF_DELAY}s before power-off (debug image)" >&2
	sleep "$POWEROFF_DELAY"
fi
exec systemctl --no-block poweroff
