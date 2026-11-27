#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Checks the appliance host firewall (platforms/gcp-snp/appliance/rootfs/
# etc/nftables.conf) in throwaway containers on the host's Docker daemon,
# each in its own network namespace (the host's ruleset is not touched):
#
#   host    loads the ruleset; listens on TCP 443 and 2222, on UDP 68 (the
#           DHCP client port) and 5355 (systemd-resolved's LLMNR port), and
#           on UDP 127.0.0.53:53 (systemd-resolved's DNS stub); forwards
#           IPv4 (net.ipv4.ip_forward=1, so that only the ruleset can stop
#           it) between Docker's default bridge and an internal network;
#           loose reverse-path filtering, as systemd sets it on the
#           appliance
#   client  an outside peer on the default bridge, a stand-in for an
#           upstream server and for the DNS server of the DHCP lease: it listens
#           on TCP 8443 and answers UDP on 53; it routes the peer's address
#           through the host
#   peer    on the internal network, which only the host also joins; logs
#           the UDP datagrams that reach its port 33434
#
# Accepted: loopback TCP (443, and 2222 as for the gateway on
# 127.0.0.1:17670) and loopback UDP to the DNS stub; outside clients to
# 443; outside UDP from port 67 to 68 (DHCP replies); the replies to the
# host's own TCP connection and UDP exchange with the outside (what the
# supervisor's egress and a DNS query need); the port unreachable the outside sends
# about the host's own datagram (an ICMP error conntrack relates to it).
# Refused: outside clients to another TCP port and to UDP 5355; UDP to 68
# from another source port; an ICMP error that relates to no connection
# (conntrack marks it invalid); a datagram routed through the host (no
# forwarding). Control runs load the ruleset with one rule removed or
# weakened and show which rule decides each case.
#
# A probe counts as accepted only if its listener received it: TCP
# connects get an answer, the UDP listeners log each datagram, and a raw
# ICMP socket on the host, which sees a packet only after the input hook
# accepted it, logs each ICMP error with the probe's tag.
#
# The containers use the demo agent's base image (python, pinned by digest)
# and install nftables and iproute2 from the Debian trixie archive, so the
# test needs network access; the appliance pins its own nftables through
# the Debian snapshot in mkosi.conf. Everything it creates is removed on
# exit.
#
# Usage: scripts/test-nftables.sh

# Commands in single quotes run inside the containers; their expansions
# are meant for the shell there.
# shellcheck disable=SC2016
set -euo pipefail

# shellcheck source=scripts/lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"

case "${1:-}" in
	-h | --help)
		sed -n '2,/^$/p' "${BASH_SOURCE[0]}" | sed -e '$d' -e 's/^# \{0,1\}//'
		exit 0
		;;
	?*) die "unknown argument: $1" ;;
esac
require_cmd docker

conf="${VOS_APPLIANCE_DIR}/rootfs/etc/nftables.conf"
[[ -f "$conf" ]] || die "missing $conf"
image="python:3.13-slim-trixie@sha256:bf44cdfcb76cd3b41e879bc058fc37ec5872002ccfde7fcb765e218cde0cd79c"
run="vos-nfttest-$$"
host="${run}-host" client="${run}-client" peer="${run}-peer" net="${run}-net"
# The internal network (a documentation range, RFC 5737).
host_in_ip=192.0.2.2
peer_ip=192.0.2.3

cleanup() {
	docker rm -f "$host" "$client" "$peer" >/dev/null 2>&1 || true
	docker network rm "$net" >/dev/null 2>&1 || true
}
trap cleanup EXIT

log "starting containers (${run})"
docker network create --internal --subnet 192.0.2.0/29 --gateway 192.0.2.1 "$net" >/dev/null
docker run -d --name "$host" --cap-add NET_ADMIN \
	--sysctl net.ipv4.conf.all.rp_filter=2 --sysctl net.ipv4.ip_forward=1 \
	-v "${conf}:/nft.conf:ro" "$image" sleep 900 >/dev/null
for c in "$client" "$peer"; do
	docker run -d --name "$c" --cap-add NET_ADMIN "$image" sleep 900 >/dev/null
done
docker exec "$host" sh -c 'apt-get update -qq >/dev/null &&
	apt-get install -y -qq --no-install-recommends nftables iproute2 >/dev/null 2>&1' ||
	die "installing nftables and iproute2 in $host failed"
for c in "$client" "$peer"; do
	docker exec "$c" sh -c 'apt-get update -qq >/dev/null &&
		apt-get install -y -qq --no-install-recommends iproute2 >/dev/null 2>&1' ||
		die "installing iproute2 in $c failed"
done
docker network connect --ip "$host_in_ip" "$net" "$host"
docker network connect --ip "$peer_ip" "$net" "$peer"
docker network disconnect bridge "$peer"
host_ip="$(docker inspect -f '{{.NetworkSettings.Networks.bridge.IPAddress}}' "$host")"
client_ip="$(docker inspect -f '{{.NetworkSettings.Networks.bridge.IPAddress}}' "$client")"

docker exec "$host" sh -ec '
	[ "$(cat /proc/sys/net/ipv4/conf/all/rp_filter)" = 2 ]
	[ "$(cat /proc/sys/net/ipv4/ip_forward)" = 1 ]
	nft -c -f /nft.conf
	nft -f /nft.conf' || die "setting up the host container failed"
# The client reaches the peer only through the host, and the peer answers
# the client the same way (a route back, so that its reverse-path filter
# keeps the datagram).
docker exec "$client" ip route add "${peer_ip}/32" via "$host_ip"
docker exec "$peer" ip route add "${client_ip}/32" via "$host_in_ip"

listen='import socket, sys
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", int(sys.argv[1])))
s.listen(64)
while True:
    c, _ = s.accept()
    c.sendall(b"hi")
    c.close()'
# Logs the source and text of every datagram that reaches ADDR:PORT to FILE.
udp_log='import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((sys.argv[1], int(sys.argv[2])))
while True:
    data, (src, _) = s.recvfrom(2048)
    with open(sys.argv[3], "a") as f:
        f.write("%s %s\n" % (src, data.decode("ascii", "replace")))'
# The host logs source, type, code and the inner UDP source port (the
# probe's tag) of every ICMP packet its input hook accepted.
icmp_listen='import socket, struct
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
while True:
    pkt, (src, _) = s.recvfrom(65535)
    ihl = (pkt[0] & 15) * 4
    inner = pkt[ihl + 8:]
    tag = "-"
    if len(inner) >= 28:
        iihl = (inner[0] & 15) * 4
        tag = str(struct.unpack("!H", inner[iihl:iihl + 2])[0])
    with open("/tmp/icmp.log", "a") as f:
        f.write("%s %d %d %s\n" % (src, pkt[ihl], pkt[ihl + 1], tag))'
# Answers every datagram on UDP PORT with "re-" and the data.
udp_echo='import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", int(sys.argv[1])))
while True:
    data, peer = s.recvfrom(2048)
    s.sendto(b"re-" + data, peer)'
docker exec -d "$host" python3 -c "$listen" 443
docker exec -d "$host" python3 -c "$listen" 2222
docker exec -d "$host" python3 -c "$udp_log" 0.0.0.0 68 /tmp/udp68.log
docker exec -d "$host" python3 -c "$udp_log" 0.0.0.0 5355 /tmp/llmnr.log
docker exec -d "$host" python3 -c "$udp_log" 127.0.0.53 53 /tmp/stub.log
docker exec -d "$host" python3 -c "$icmp_listen"
docker exec -d "$client" python3 -c "$listen" 8443
docker exec -d "$client" python3 -c "$udp_echo" 53
docker exec -d "$peer" python3 -c "$udp_log" 0.0.0.0 33434 /tmp/peer.log
connect='import socket, sys
try:
    s = socket.socket()
    s.settimeout(3)
    s.connect((sys.argv[1], int(sys.argv[2])))
    print("accepted" if s.recv(2) == b"hi" else "bad-answer")
except OSError:
    print("refused")'
# A datagram from source port SPORT to DST:DPORT carrying TEXT.
udp_send='import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", int(sys.argv[1])))
s.sendto(sys.argv[4].encode(), (sys.argv[2], int(sys.argv[3])))'
# An ICMP destination-unreachable (port unreachable) to DST about a UDP
# datagram INNER_SRC:TAG -> INNER_DST:33434, as a router or the destination
# would send it about that datagram.
icmp_send='import socket, struct, sys
def csum(b):
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF
dst, inner_src, inner_dst, tag = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28, 0, 0, 64, 17, 0,
                 socket.inet_aton(inner_src), socket.inet_aton(inner_dst))
ip = ip[:10] + struct.pack("!H", csum(ip)) + ip[12:]
msg = struct.pack("!BBHI", 3, 3, 0, 0) + ip + struct.pack("!HHHH", tag, 33434, 8, 0)
msg = msg[:2] + struct.pack("!H", csum(msg)) + msg[4:]
socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP).sendto(msg, (dst, 0))'
# The host's side of a UDP exchange: from port TAG it sends one datagram
# to DST:PORT (conntrack now expects replies from DST:PORT), marks that in
# /tmp/session-TAG.sent, and for 6 s logs the source and text of every
# datagram that reaches port TAG.
udp_session='import socket, sys, time
dst, port, tag = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", tag))
s.sendto(b"out-%d" % tag, (dst, port))
open("/tmp/session-%d.sent" % tag, "w").close()
s.settimeout(0.5)
end = time.time() + 6
while time.time() < end:
    try:
        data, (src, _) = s.recvfrom(2048)
    except socket.timeout:
        continue
    with open("/tmp/session.log", "a") as f:
        f.write("%s %s\n" % (src, data.decode("ascii", "replace")))'
sleep 1

fails=0
# report <wanted> <description> <got>
report() {
	if [[ "$3" == "$1" ]]; then
		echo "ok   ${2}: ${3}"
	else
		echo "FAIL ${2}: ${3}, expected ${1}"
		fails=$((fails + 1))
	fi
}
# expect <accepted|refused> <description> <container> <dst> <port>: a TCP
# connect.
expect() {
	local want="$1" what="$2" ctr="$3"
	shift 3
	report "$want" "$what" "$(docker exec "$ctr" python3 -c "$connect" "$@")"
}
# logged <container> <file> <line pattern>: "accepted" if the container's
# listener logged a matching line within 2 s, else "refused".
logged() {
	local _
	for _ in 1 2 3 4; do
		if docker exec "$1" grep -qx -e "$3" "$2" 2>/dev/null; then
			echo accepted
			return
		fi
		sleep 0.5
	done
	echo refused
}
tag=40000
# expect_udp <accepted|refused> <description> <container> <source port|->
# <dst> <port> <log file>: a datagram from <container> (from <source port>,
# or for - from the probe's tag) to <dst>:<port>, where a listener of the
# host logs to <log file>.
expect_udp() {
	local sport="$4"
	tag=$((tag + 1))
	[[ "$sport" != - ]] || sport="$tag"
	docker exec "$3" python3 -c "$udp_send" "$sport" "$5" "$6" "probe-${tag}"
	report "$1" "$2" "$(logged "$host" "$7" "[0-9.]* probe-${tag}")"
}
# expect_forward <accepted|refused> <description>: the client sends a
# datagram to the peer, which its route sends through the host.
expect_forward() {
	tag=$((tag + 1))
	docker exec "$client" python3 -c "$udp_send" "$tag" "$peer_ip" 33434 "probe-${tag}"
	report "$1" "$2" "$(logged "$peer" /tmp/peer.log "${client_ip//./\\.} probe-${tag}")"
}
# expect_icmp <accepted|refused> <description>: the client sends the host
# an ICMP port unreachable about a datagram that was never sent (no
# connection relates to it).
expect_icmp() {
	tag=$((tag + 1))
	docker exec "$client" python3 -c "$icmp_send" "$host_ip" "$host_ip" "$client_ip" "$tag"
	report "$1" "$2" "$(logged "$host" /tmp/icmp.log "${client_ip//./\\.} 3 3 ${tag}")"
}
# expect_icmp_reply <accepted|refused> <description>: the host sends a
# datagram to a closed port of the client, whose kernel answers with a
# port unreachable related to it.
expect_icmp_reply() {
	tag=$((tag + 1))
	docker exec "$host" python3 -c "$udp_send" "$tag" "$client_ip" 33435 x
	report "$1" "$2" "$(logged "$host" /tmp/icmp.log "${client_ip//./\\.} 3 3 ${tag}")"
}
# expect_udp_reply <accepted|refused> <description>: the client's answer
# to the host's datagram to its UDP port 53 (a DNS query and its reply).
expect_udp_reply() {
	local _
	tag=$((tag + 1))
	docker exec -d "$host" python3 -c "$udp_session" "$client_ip" 53 "$tag"
	for _ in $(seq 20); do
		docker exec "$host" test -e "/tmp/session-${tag}.sent" && break
		sleep 0.25
	done
	docker exec "$host" test -e "/tmp/session-${tag}.sent" || die "the host's UDP session ${tag} did not start"
	report "$1" "$2" "$(logged "$host" /tmp/session.log "${client_ip//./\\.} re-out-${tag}")"
}
# load_without <pattern>...: loads the ruleset minus the lines matching any
# pattern (a control run); fails unless each pattern removed a line.
load_without() {
	docker exec "$host" sh -ec '
		cp /nft.conf /tmp/control.conf
		for p in "$@"; do
			grep -q -e "$p" /tmp/control.conf
			grep -v -e "$p" /tmp/control.conf >/tmp/control.next
			mv /tmp/control.next /tmp/control.conf
		done
		nft -f /tmp/control.conf' sh "$@" || die "control ruleset without '$*' failed to load"
}
# load_edited <sed expression>: loads the ruleset edited by the expression
# (a control run); fails unless the expression changed it.
load_edited() {
	docker exec "$host" sh -ec '
		sed -e "$1" /nft.conf >/tmp/control.conf
		! cmp -s /nft.conf /tmp/control.conf
		nft -f /tmp/control.conf' sh "$1" || die "control ruleset edited by '$1' failed to load"
}

expect accepted "loopback to 443" "$host" 127.0.0.1 443
expect accepted "loopback to 2222 (as the gateway on 127.0.0.1:17670)" "$host" 127.0.0.1 2222
expect_udp accepted "loopback, UDP to the DNS stub 127.0.0.53:53" "$host" - 127.0.0.53 53 /tmp/stub.log
expect accepted "outside client to 443" "$client" "$host_ip" 443
expect refused "outside client to 2222" "$client" "$host_ip" 2222
expect_udp refused "outside client, UDP to 5355 (LLMNR)" "$client" - "$host_ip" 5355 /tmp/llmnr.log
expect_udp accepted "outside client, UDP from 67 to 68 (DHCP replies)" "$client" 67 "$host_ip" 68 /tmp/udp68.log
expect_udp refused "outside client, UDP from 1067 to 68" "$client" 1067 "$host_ip" 68 /tmp/udp68.log
expect accepted "the host's TCP connection to the outside and its reply" "$host" "$client_ip" 8443
expect_udp_reply accepted "the reply to the host's UDP query (established)"
expect_icmp_reply accepted "the port unreachable about the host's own datagram (related)"
expect_icmp refused "an ICMP port unreachable that relates to no connection (invalid)"
expect_forward refused "a datagram routed through the host (no forwarding)"

log "control runs (one rule removed or weakened)"
load_without '^[[:space:]]*ct state established,related accept'
expect refused "control, no conntrack accept: the reply to the host's TCP connection" "$host" "$client_ip" 8443
expect_udp_reply refused "control, no conntrack accept: the reply to the host's UDP query"
expect_icmp_reply accepted "control, no conntrack accept: the related port unreachable (the ICMP accept)"
expect accepted "control, no conntrack accept: loopback to 2222 (the loopback accept)" "$host" 127.0.0.1 2222
load_without '^[[:space:]]*iif "lo" accept'
expect refused "control, no loopback accept: loopback to 2222" "$host" 127.0.0.1 2222
expect_udp refused "control, no loopback accept: loopback UDP to the DNS stub" "$host" - 127.0.0.53 53 /tmp/stub.log
expect accepted "control, no loopback accept: loopback to 443 (the 443 accept)" "$host" 127.0.0.1 443
load_without '^[[:space:]]*tcp dport 443 accept'
expect refused "control, no 443 accept: outside client to 443" "$client" "$host_ip" 443
load_without '^[[:space:]]*udp sport 67 udp dport 68 accept'
expect_udp refused "control, no DHCP accept: outside UDP from 67 to 68" "$client" 67 "$host_ip" 68 /tmp/udp68.log
load_without '^[[:space:]]*ct state invalid drop'
expect_icmp accepted "control, no invalid drop: the unrelated ICMP error (the ICMP accept)"
load_without '^[[:space:]]*ct state invalid drop' '^[[:space:]]*icmp type'
expect_icmp refused "control, neither the invalid drop nor the ICMP accept: the unrelated ICMP error (policy drop)"
load_edited 's/\(hook forward priority filter; policy\) drop;/\1 accept;/'
expect_forward accepted "control, forward policy accept: the routed datagram reaches the peer"
docker exec "$host" nft -f /nft.conf
expect accepted "ruleset reloaded: outside client to 443" "$client" "$host_ip" 443
expect refused "ruleset reloaded: outside client to 2222" "$client" "$host_ip" 2222
expect accepted "ruleset reloaded: the host's TCP connection to the outside" "$host" "$client_ip" 8443
expect_udp refused "ruleset reloaded: outside UDP from 1067 to 68" "$client" 1067 "$host_ip" 68 /tmp/udp68.log
expect_icmp refused "ruleset reloaded: the unrelated ICMP error"
expect_forward refused "ruleset reloaded: a datagram routed through the host"

[[ "$fails" == 0 ]] || die "${fails} firewall check(s) failed"
log "firewall checks passed"
