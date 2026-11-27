#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# `debug` variant only (vopenshell-debug-units.service). Waits until the
# four TCB units run (at most 180 s; the gateway starts after its
# configuration is written), then prints for each:
#   vos-debug-unit <unit> MainPID=<pid> OOMScoreAdjust=<systemd> oom_score_adj=<kernel> uid=<uid>
# and then the kernel's socket buffer caps, which the endpoint's buffer
# requests need (sysctl.d/10-vopenshell.conf):
#   vos-debug-sysctl net.core.wmem_max=<bytes> net.core.rmem_max=<bytes>
# tests/gcp/run.sh --variant debug reads these lines from the serial
# console and requires -900 in both places and the caps of 10-vopenshell.conf.
units="vopenshell-attestd.service vopenshell-guest-endpoint.service vopenshell-guest-controller.service openshell-gateway.service"
i=0
while [ "$i" -lt 180 ]; do
	all=1
	for u in $units; do
		pid="$(systemctl show -p MainPID --value "$u")"
		[ -n "$pid" ] && [ "$pid" != 0 ] || all=0
	done
	[ "$all" = 1 ] && break
	sleep 1
	i=$((i + 1))
done
for u in $units; do
	pid="$(systemctl show -p MainPID --value "$u")"
	adj="$(systemctl show -p OOMScoreAdjust --value "$u")"
	proc="$(cat "/proc/$pid/oom_score_adj" 2>/dev/null || echo none)"
	uid="$(sed -n 's/^Uid:[[:space:]]*\([0-9]*\).*/\1/p' "/proc/$pid/status" 2>/dev/null)"
	echo "vos-debug-unit $u MainPID=$pid OOMScoreAdjust=$adj oom_score_adj=$proc uid=${uid:-none}"
done
wmem="$(cat /proc/sys/net/core/wmem_max 2>/dev/null || echo none)"
rmem="$(cat /proc/sys/net/core/rmem_max 2>/dev/null || echo none)"
echo "vos-debug-sysctl net.core.wmem_max=$wmem net.core.rmem_max=$rmem"
