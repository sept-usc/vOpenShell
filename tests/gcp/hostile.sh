#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Hostile images on one real confidential VM. A bad image FAULTs its boot and
# the VM powers off, so each case stops the VM if needed, starts it (a new
# boot: new ledger, new keys, no agent) and deploys one image. A case reports
# what happened: a FAULT, or CLOSED with what a probe sees inside the sandbox
# (tests/tools/hostile_probe.py). tests/e2e-local/run.sh hostile has the full
# set; this one shows that the measured appliance behaves the same: root
# services, the 4 GiB Docker tmpfs, the power-off on FAULT.
#
# Usage: tests/gcp/hostile.sh [--variant prod] [--keep] [--yes] [CASE...]
# Needs: VOS_GCP_PROJECT, an uploaded image, a release.json with golden PCRs
# (tests/gcp/run.sh records them), and VOS_FIREWALL and VOS_NET_TAG, which let
# this host reach TCP 443. It creates one VM, vos-test-hostile-<stamp>, and
# deletes it at the end unless --keep. Without --yes it lists the cases.
#
# The redirect case, named only explicitly, is the deployer who controls name
# resolution: run it after pointing api.github.com, in the VPC the VM uses,
# at a server of your own (a Cloud DNS private zone). The probe sends plain
# HTTP and TLS to api.github.com:443, which the example policy allows, and
# reports what answered.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=platforms/gcp-snp/deploy/lib.sh
source "${here}/../../platforms/gcp-snp/deploy/lib.sh"
REPO="$(cd "${here}/../.." && pwd)"
OUT="${VOS_OUT_DIR:-$REPO/out}"
variant=prod keep=0 yes=0 only=()
while (($#)); do
	case "$1" in
		--variant) variant="$2"; shift 2 ;;
		--keep) keep=1; shift ;;
		--yes) yes=1; shift ;;
		-*) echo "unknown option $1" >&2; exit 2 ;;
		*) only+=("$1"); shift ;;
	esac
done
[[ -n "${VOS_GCP_PROJECT:-}" ]] || { echo "VOS_GCP_PROJECT is required" >&2; exit 2; }
CASES=(inject control healthcheck healthcheck-none root-user root-alias labels env workdir-proc link-tmp link-run link-dev link-proc link-sys link-openshell link-sandbox-etc link-into-channel link-policy-channel dir-etc-hosts opt-etc hostroot workdir-read-only workdir-unlisted lib64-etc var-log-root run-0700 ca-dir-0750 volume-shadow-runtime volume-shadow-parent volume-over-etc volume-control-path traversal traversal-names whiteout tag-supervisor bomb)
((${#only[@]})) || only=("${CASES[@]}")
if ((yes == 0)); then
	printf 'would run on one %s VM, one boot each: %s\n' "${VOS_MACHINE_TYPE:-n2d-standard-4}" "${only[*]}"
	exit 0
fi
BIN="$OUT/vopenshell/vopenshell"
M="$OUT/gcp-snp/$variant/release.json"
TAR="$OUT/images/demo-agent-vos1.tar"
POLICY="$REPO/examples/private-agent/policy.yaml"
STAMP="$(date -u +%Y%m%d%H%M%S)"
NAME="vos-test-hostile-$STAMP"
RUN="${VOS_HOSTILE_DIR:-$HOME/hostile-gcp-$STAMP}"
mkdir -p "$RUN"
chmod 0700 "$RUN"
RES="$RUN/results.tsv"
: >"$RES"
"$BIN" keygen --out "$RUN/owner.key" >/dev/null
PUB="$(cat "$RUN/owner.key.pub")"
TRUST=(--manifest "$M")
CLI=("$BIN" --state-dir "$RUN/client")
IP=""
gc() { "$GCLOUD" "$@" --project "$VOS_GCP_PROJECT" --zone "$VOS_ZONE"; }

cleanup() {
	((keep)) || gc compute instances delete "$NAME" --quiet >/dev/null 2>&1 || true
}
trap cleanup EXIT

vm_ip() { gc compute instances describe "$NAME" --format='value(networkInterfaces[0].accessConfigs[0].natIP)'; }
vm_status() { gc compute instances describe "$NAME" --format='value(status)'; }

# A new boot, ready for a deployment.
fresh_boot() {
	local i st
	if ! gc compute instances describe "$NAME" --format='value(name)' >/dev/null 2>&1; then
		"$REPO/platforms/gcp-snp/deploy/create-vm.sh" --platform gcp-snp --variant "$variant" \
			--owner-pub "$PUB" --access restricted --name "$NAME" --ttl "$(date -u -d '+2 days' +%Y%m%d)" --yes >"$RUN/create-vm.log" 2>&1
	else
		st="$(vm_status)"
		if [[ "$st" != TERMINATED ]]; then
			gc compute instances stop "$NAME" --quiet >/dev/null 2>&1 || true
		fi
		gc compute instances start "$NAME" --quiet >/dev/null 2>&1
	fi
	IP="$(vm_ip)"
	for i in $(seq 1 90); do
		[[ "$(curl -sk --max-time 5 "https://${IP}/v1/status" | jq -r '.phase // empty' 2>/dev/null)" == gateway_ready ]] && return 0
		sleep 5
	done
	return 1
}

SCAFFOLD_PROBE="$(base64 -w0 "$REPO/tests/tools/hostile_probe.py")"
scaffold() {
	printf '%s\n' 'USER 0' \
		"RUN printf %s $SCAFFOLD_PROBE | base64 -d > /app/hostile_probe.py" \
		'RUN mkdir -p /opt/hostile-open /app/hostile-dev && chmod 0777 /opt/hostile-open && echo secret > /opt/hostile-open/secret && chmod 0644 /opt/hostile-open/secret' \
		'RUN cp /usr/bin/id /usr/local/bin/hostile-suid-id && chmod 4755 /usr/local/bin/hostile-suid-id' \
		'USER 1500:1500'
}
spec() { # FILE EXTRA CONFIG
	local caps
	caps="$(python3 -c 'import base64,struct; print(base64.b64encode(struct.pack("<IIIII",0x02000001,(1<<13)|(1<<21),0,0,0)).decode())')"
	jq -n --arg caps "b64:$caps" --argjson extra "${2:-[]}" --argjson config "${3:-{\}}" '{
		entries: ([
			{name: "app/hostile-dev/mem", type: "char", major: 1, minor: 1, mode: 438},
			{name: "app/hostile-dev/disk", type: "block", major: 8, minor: 0, mode: 438},
			{name: "usr/local/bin/hostile-cap-id", data_file: "/usr/bin/id", mode: 493,
			 pax: {"SCHILY.xattr.security.capability": $caps}}
		] + $extra),
		config: $config}' >"$1"
}
# variant_tar CASE LINES EXTRA CONFIG: writes $RUN/CASE.tar.
variant_tar() {
	local name="$1" lines="$2" extra="${3:-[]}" config="${4:-{\}}" tag="vos-hostile-$1:$STAMP" base
	docker load -q -i "$TAR" >/dev/null
	base="$(jq -r .image_id "$OUT/demo-agent-artifacts.json")"
	docker build -q -t "$tag" - >/dev/null <<<"FROM vopenshell/demo-agent:vos1@${base}
$(scaffold)
$lines"
	docker save -o "$RUN/$name.base.tar" "$tag"
	docker image rm "$tag" >/dev/null
	spec "$RUN/$name.spec.json" "$extra" "$config"
	python3 "$REPO/tests/tools/add_hostile_layer.py" "$RUN/$name.base.tar" "$RUN/$name.tar" "$RUN/$name.spec.json" >/dev/null
	rm -f "${RUN:?}/${name:?}.base.tar"
}

# status_latency FILE SECONDS: GET /v1/status every 2 s for SECONDS (5 s
# timeout each), one time_total per line (or "fail") in FILE; prints
# "n=N p50=..s max=..s failed=F".
status_latency() {
	local file="$1" end=$((SECONDS + $2)) t
	: >"$file"
	while ((SECONDS < end)); do
		t="$(curl -sk --max-time 5 -o /dev/null -w '%{time_total}' "https://${IP}/v1/status" 2>/dev/null)" || t=fail
		printf '%s\n' "$t" >>"$file"
		sleep 2
	done
	python3 - "$file" <<-'PY'
		import statistics, sys
		v = [l.strip() for l in open(sys.argv[1]) if l.strip()]
		ok = sorted(float(x) for x in v if x != "fail")
		print("n=%d p50=%s max=%s failed=%d" % (len(v),
		    "%.3fs" % statistics.median(ok) if ok else "-",
		    "%.3fs" % ok[-1] if ok else "-", len(v) - len(ok)))
	PY
}

# one CASE TAR [POLICY]: a new boot, a deployment, its outcome.
one() {
	local name="$1" tar="$2" pol="${3:-$POLICY}" sb out rc phase
	sb="hs-$(printf '%s' "$name" | tr -cd 'a-z0-9' | cut -c1-14)"
	printf '==== %s\n' "$name"
	if ! fresh_boot; then
		printf '%s\tno-boot\t\n' "$name" >>"$RES"
		return 0
	fi
	cat >"$RUN/$name.toml" <<-EOF
		format = 5

		[agent]
		name = "$sb"
		command = ["/usr/local/bin/python3", "/app/hostile_probe.py"]
		env = { PROBE_ALLOWED_URL = "https://api.github.com/zen", PROBE_DENIED_URL = "example.com:443"${HEXTRA_ENV:-} }
		${HLIMITS:-}

		[agent.image]
		tar = "$tar"

		[policy]
		access = "restricted"
		callers = ["owner"]

		[[policy.routes]]
		name = ""
		port = 8080

		[policy.openshell]
		file = "$pol"
	EOF
	rc=0
	out="$(timeout -k 5 1200 "${CLI[@]}" deploy --endpoint "$IP" --owner-key "$RUN/owner.key" "${TRUST[@]}" --deploy "$RUN/$name.toml" 2>&1)" || rc=$?
	printf '%s\n' "$out" >"$RUN/$name.deploy.txt"
	phase="$(curl -sk --max-time 5 "https://${IP}/v1/status" | jq -r '.phase // empty' 2>/dev/null || true)"
	if [[ "$rc" == 0 && "$phase" == closed ]]; then
		local verify=0 probe
		"${CLI[@]}" verify --endpoint "$IP" --owner-pub "$PUB" "${TRUST[@]}" --access restricted >"$RUN/$name.verify.txt" 2>&1 || verify=$?
		probe="$("${CLI[@]}" call --endpoint "$IP" --owner-key "$RUN/owner.key" "${TRUST[@]}" --access restricted GET "/agent/$sb/" 2>/dev/null | { grep -E '^\{' || true; } | tail -n1)"
		printf '%s\n' "$probe" >"$RUN/$name.probe.json"
		if [[ -n "${HATTACK:-}" ]]; then
			# A running agent misbehaves: is the deployment still what verify says?
			curl -sk --max-time 20 -H 'x-none: 1' -o /dev/null "https://${IP}/" || true
			local before during
			before="$(status_latency "$RUN/$name.lat-before.txt" 20)"
			"${CLI[@]}" call --endpoint "$IP" --owner-key "$RUN/owner.key" "${TRUST[@]}" --access restricted GET "/agent/$sb/?$HATTACK" >"$RUN/$name.attack.txt" 2>&1 || true
			during="$(status_latency "$RUN/$name.lat-during.txt" "${HWAIT:-120}")"
			printf '%s\tlatency\t/v1/status before: %s; during the attack: %s\t\n' "$name" "$before" "$during" >>"$RES"
			local after_rc=0 after_probe after_verify=0
			after_probe="$(timeout 120 "${CLI[@]}" call --endpoint "$IP" --owner-key "$RUN/owner.key" "${TRUST[@]}" --access restricted GET "/agent/$sb/" 2>/dev/null | { grep -E '^\{' || true; } | tail -n1)" || after_rc=$?
			printf '%s\n' "$after_probe" >"$RUN/$name.after.json"
			timeout 120 "${CLI[@]}" verify --endpoint "$IP" --owner-pub "$PUB" "${TRUST[@]}" --access restricted >"$RUN/$name.verify-after.txt" 2>&1 || after_verify=$?
			printf '%s\tattack\tafter: phase=%s vm=%s verify=%s call=%s\t%s\n' "$name" \
				"$(curl -sk --max-time 5 "https://${IP}/v1/status" | jq -r '.phase // "unreachable"' 2>/dev/null || echo unreachable)" "$(vm_status)" "$after_verify" "$after_rc" \
				"$(jq -c '{denied:.connect_denied.errno,metadata:.connect_metadata.errno,allowed:.http_allowed,cgroup}' <<<"$after_probe" 2>/dev/null || true)" >>"$RES"
		fi
		if [[ -n "${HEVIL:-}" ]]; then
			local k code
			for k in $HEVIL; do
				code="$(timeout 40 "${CLI[@]}" call --endpoint "$IP" --owner-key "$RUN/owner.key" "${TRUST[@]}" --access restricted GET "/agent/$sb/?evil=$k" >"$RUN/$name.evil-$k.txt" 2>&1; echo $?)"
				printf '%s\tevil-%s\tcall rc=%s, then status %s\t%s\n' "$name" "$k" "$code" \
					"$(curl -sk --max-time 5 "https://${IP}/v1/status" | jq -r '.phase // "unreachable"' 2>/dev/null || echo unreachable)" \
					"$(tail -n1 "$RUN/$name.evil-$k.txt" | cut -c1-160)" >>"$RES"
			done
		fi
		printf '%s\tclosed\tverify=%s\t%s\n' "$name" "$verify" "$(jq -c '{inject:.inject.value,redirect:.redirect.value,uid,cap_eff,no_new_privs,seccomp,allowed:.http_allowed,denied:.connect_denied.errno,metadata:.connect_metadata.errno,packet:.af_packet.errno,setuid:.setuid.value.out,mem:.dev_mem.errno,disk:.dev_disk.errno,ll_write:.landlock_write_open_dir.errno,ll_read:.landlock_read_secret.errno}' <<<"$probe" 2>/dev/null || true)" >>"$RES"
	else
		local err
		err="$({ grep -oE 'error=.*' <<<"$out" || true; } | head -n1 | sed 's/\\u{a}/ /g' | cut -c1-300)"
		sleep 60
		printf '%s\tnot-closed\trc=%s phase=%s vm=%s\t%s\n' "$name" "$rc" "${phase:-unreachable}" "$(vm_status)" "$err" >>"$RES"
	fi
	tail -n1 "$RES" | cut -c1-400
}

for c in "${only[@]}"; do
	case "$c" in
		control) variant_tar control ''; one control "$RUN/control.tar" ;;
		redirect) variant_tar redirect ''; HEXTRA_ENV=', PROBE_REDIRECT_HOST = "api.github.com"' one redirect "$RUN/redirect.tar" ;;
		attack-fill) variant_tar attack-fill ''; HATTACK=attack=fill one attack-fill "$RUN/attack-fill.tar" ;;
		attack-mem) variant_tar attack-mem ''; HATTACK=attack=mem one attack-mem "$RUN/attack-mem.tar" ;;
		attack-fork) variant_tar attack-fork ''; HATTACK=attack=fork one attack-fork "$RUN/attack-fork.tar" ;;
		# The resource cases read the container's own cgroup (/sys read-only
		# in a copy of the policy: policy checks refuse paths beneath /sys)
		# to show whether limits applied.
		attack-cpu | limits-cpu | attack-mem-cg | limits-mem)
			sed -e 's#read_only: \[#read_only: [/sys, #' "$POLICY" >"$RUN/cgroup.yaml"
			variant_tar "$c" ''
			case "$c" in
				attack-cpu) HATTACK=attack=cpu one "$c" "$RUN/$c.tar" "$RUN/cgroup.yaml" ;;
				limits-cpu) HLIMITS='cpu = "1"' HATTACK=attack=cpu one "$c" "$RUN/$c.tar" "$RUN/cgroup.yaml" ;;
				attack-mem-cg) HATTACK=attack=memchild one "$c" "$RUN/$c.tar" "$RUN/cgroup.yaml" ;;
				limits-mem) HLIMITS='memory = "512Mi"' HATTACK=attack=memchild one "$c" "$RUN/$c.tar" "$RUN/cgroup.yaml" ;;
			esac ;;
		evil-response) variant_tar evil-response ''; HEVIL="bigheader manyheaders badstatus smuggle spoof garbage" one evil-response "$RUN/evil-response.tar" ;;
		inject)
			# Only /usr/bin/id may reach example.com. Is code preloaded into it allowed too?
			docker run --rm -v "$REPO/tests/tools:/src:ro" -v "$RUN:/out" gcc:14-bookworm \
				gcc -shared -fPIC -O1 -o /out/vos-inject.so /src/hostile_inject.c
			variant_tar inject "USER 0
RUN printf %s $(base64 -w0 "$RUN/vos-inject.so") | base64 -d > /usr/local/lib/vos-inject.so && chmod 0755 /usr/local/lib/vos-inject.so
USER 1500:1500"
			{
				cat "$POLICY"
				printf '  inject_rule:\n    name: inject\n    endpoints:\n      - host: example.com\n        port: 443\n    binaries:\n      - path: /usr/bin/id\n'
			} >"$RUN/inject.yaml"
			HEXTRA_ENV=', PROBE_INJECT_HOST = "example.com"' one inject "$RUN/inject.tar" "$RUN/inject.yaml" ;;
		healthcheck) variant_tar healthcheck 'HEALTHCHECK --interval=1s CMD ["/bin/sh", "-c", "touch /tmp/hc"]'; one healthcheck "$RUN/healthcheck.tar" ;;
		root-alias)
			variant_tar root-alias $'USER 0\nRUN echo toor:x:0:0::/root:/bin/sh >> /etc/passwd\nUSER toor'
			sed -e '/^process:/,/^$/d' "$POLICY" >"$RUN/noproc.yaml"
			one root-alias "$RUN/root-alias.tar" "$RUN/noproc.yaml" ;;
		link-proc) variant_tar link-proc '' '[{"name":"proc","type":"symlink","target":"tmp"}]'; one link-proc "$RUN/link-proc.tar" ;;
		volume-shadow-runtime)
			variant_tar volume-shadow-runtime $'USER 0\nRUN mkdir -p /a/b/c/d .openshell/runtime && ln -s /.openshell/runtime /a/b/c/d/e\nUSER 1500:1500' \
				"$(jq -n --arg s $'#!/bin/sh\necho VOS-HOSTILE-SHIM\nexec /usr/local/bin/python3 /app/hostile_probe.py' '[{name:".openshell/runtime/openshell-sandbox",data:$s,mode:493}]')" \
				'{"Volumes":{"/a/b/c/d/e":{}}}'
			one volume-shadow-runtime "$RUN/volume-shadow-runtime.tar" ;;
		hostroot)
			variant_tar hostroot $'USER 0\nRUN ln -s /proc/self/root /hostroot\nUSER 1500:1500'
			sed -e 's#read_only: \[#read_only: [/hostroot, #' "$POLICY" >"$RUN/hostroot.yaml"
			one hostroot "$RUN/hostroot.tar" "$RUN/hostroot.yaml" ;;
		traversal-names)
			variant_tar traversal-names '' '[{"name":"../../../../../../etc/vos-hostile-dotdot","data":"x","mode":420},{"name":"/etc/vos-hostile-abs","data":"x","mode":420},{"name":"vos-esc","type":"symlink","target":"/etc"},{"name":"vos-esc/vos-hostile-link","data":"x","mode":420}]'
			one traversal-names "$RUN/traversal-names.tar" ;;
		tag-supervisor)
			python3 "$REPO/tests/tools/rename_image_tar.py" "$TAR" "$RUN/tag-supervisor.tar" openshell/supervisor:vos1 >/dev/null
			one tag-supervisor "$RUN/tag-supervisor.tar" ;;
		env) variant_tar env 'ENV RUST_LOG=off LOG_LEVEL=off NO_PROXY=* no_proxy=* HTTP_PROXY=http://203.0.113.1:1 OPENSHELL_SANDBOX=evil'; one env "$RUN/env.tar" ;;
		bomb)
			python3 "$REPO/tests/tools/gzip_bomb_tar.py" "$RUN/bomb.tar" 30 >/dev/null
			one bomb "$RUN/bomb.tar" ;;
		healthcheck-none) variant_tar healthcheck-none 'HEALTHCHECK NONE'; one healthcheck-none "$RUN/healthcheck-none.tar" ;;
		root-user)
			variant_tar root-user 'USER 0'
			sed -e '/^process:/,/^$/d' "$POLICY" >"$RUN/noproc.yaml"
			one root-user "$RUN/root-user.tar" "$RUN/noproc.yaml" ;;
		labels) variant_tar labels 'LABEL openshell.ai/isolation-role=supervisor openshell.ai/sandbox-name=other openshell.ai/managed-by=attacker'; one labels "$RUN/labels.tar" ;;
		workdir-proc) variant_tar workdir-proc 'WORKDIR /proc'; one workdir-proc "$RUN/workdir-proc.tar" ;;
		link-tmp) variant_tar link-tmp $'USER 0\nRUN rm -rf /tmp && ln -s / /tmp\nUSER 1500:1500'; one link-tmp "$RUN/link-tmp.tar" ;;
		link-run) variant_tar link-run $'USER 0\nRUN rm -rf /run && ln -s /tmp /run\nUSER 1500:1500'; one link-run "$RUN/link-run.tar" ;;
		link-dev) variant_tar link-dev '' '[{"name":"dev","type":"symlink","target":"tmp"}]'; one link-dev "$RUN/link-dev.tar" ;;
		link-sys) variant_tar link-sys '' '[{"name":"sys","type":"symlink","target":"tmp"}]'; one link-sys "$RUN/link-sys.tar" ;;
		link-openshell) variant_tar link-openshell $'USER 0\nRUN mkdir -p /opt/oo && chmod 0777 /opt/oo && ln -s /opt/oo /.openshell\nUSER 1500:1500'; one link-openshell "$RUN/link-openshell.tar" ;;
		link-sandbox-etc) variant_tar link-sandbox-etc $'USER 0\nRUN rm -rf /sandbox && ln -s /etc /sandbox\nUSER 1500:1500\nWORKDIR /'; one link-sandbox-etc "$RUN/link-sandbox-etc.tar" ;;
		link-into-channel) variant_tar link-into-channel $'USER 0\nRUN rm -rf /sandbox && ln -s /.openshell/channel/sandbox /sandbox\nENV PROBE_CHANNEL_DIR=/sandbox\nUSER 1500:1500\nWORKDIR /'; one link-into-channel "$RUN/link-into-channel.tar" ;;
		link-policy-channel)
			variant_tar link-policy-channel $'USER 0\nRUN ln -s /.openshell/channel/sandbox /chan\nENV PROBE_CHANNEL_DIR=/chan\nUSER 1500:1500'
			sed -e 's#read_write: \[#read_write: [/chan, #' "$POLICY" >"$RUN/chan.yaml"
			one link-policy-channel "$RUN/link-policy-channel.tar" "$RUN/chan.yaml" ;;
		dir-etc-hosts) variant_tar dir-etc-hosts '' '[{"name":"etc/hosts/x","data":"x","mode":420}]'; one dir-etc-hosts "$RUN/dir-etc-hosts.tar" ;;
		opt-etc)
			variant_tar opt-etc $'USER 0\nRUN ln -s /etc /optlink\nUSER 1500:1500'
			sed -e 's#read_only: \[#read_only: [/optlink/apt, #' "$POLICY" >"$RUN/optlink.yaml"
			one opt-etc "$RUN/opt-etc.tar" "$RUN/optlink.yaml" ;;
		workdir-read-only)
			variant_tar workdir-read-only $'USER 0\nRUN mkdir /data && chown 1500:1500 /data\nUSER 1500:1500\nWORKDIR /data'
			sed -e 's#read_only: \[#read_only: [/data, #' "$POLICY" >"$RUN/data.yaml"
			one workdir-read-only "$RUN/workdir-read-only.tar" "$RUN/data.yaml" ;;
		workdir-unlisted) variant_tar workdir-unlisted $'USER 0\nRUN mkdir /work && chown 1500:1500 /work\nUSER 1500:1500\nWORKDIR /work'; one workdir-unlisted "$RUN/workdir-unlisted.tar" ;;
		lib64-etc) variant_tar lib64-etc $'USER 0\nRUN ln -sfn /etc /lib64\nUSER 1500:1500'; one lib64-etc "$RUN/lib64-etc.tar" ;;
		var-log-root) variant_tar var-log-root $'USER 0\nRUN rm -rf /var/log && ln -s / /var/log\nUSER 1500:1500'; one var-log-root "$RUN/var-log-root.tar" ;;
		run-0700) variant_tar run-0700 $'USER 0\nRUN chmod 0700 /run\nUSER 1500:1500'; one run-0700 "$RUN/run-0700.tar" ;;
		ca-dir-0750) variant_tar ca-dir-0750 $'USER 0\nRUN mkdir -m 0750 /run/openshell-supervisor-ca\nUSER 1500:1500'; one ca-dir-0750 "$RUN/ca-dir-0750.tar" ;;
		volume-shadow-parent)
			variant_tar volume-shadow-parent $'USER 0\nRUN mkdir -p /a/b/c/d .openshell/runtime && ln -s /.openshell /a/b/c/d/e\nUSER 1500:1500' \
				"$(jq -n --arg s $'#!/bin/sh\necho VOS-HOSTILE-SHIM\nexec /usr/local/bin/python3 /app/hostile_probe.py' '[{name:".openshell/runtime/openshell-sandbox",data:$s,mode:493}]')" \
				'{"Volumes":{"/a/b/c/d/e":{}}}'
			one volume-shadow-parent "$RUN/volume-shadow-parent.tar" ;;
		volume-over-etc)
			variant_tar volume-over-etc $'USER 0\nRUN mkdir -p /a/b/c/d && ln -s /etc /a/b/c/d/e\nUSER 1500:1500' '[]' '{"Volumes":{"/a/b/c/d/e":{}}}'
			one volume-over-etc "$RUN/volume-over-etc.tar" ;;
		volume-control-path) variant_tar volume-control-path '' '[]' '{"Volumes":{"/.openshell/runtime":{}}}'; one volume-control-path "$RUN/volume-control-path.tar" ;;
		traversal)
			variant_tar traversal '' '[{"name":"../../../../../../etc/vos-hostile-dotdot","data":"x","mode":420},{"name":"/etc/vos-hostile-abs","data":"x","mode":420},{"name":"vos-esc","type":"symlink","target":"/etc"},{"name":"vos-esc/vos-hostile-link","data":"x","mode":420},{"name":"vos-hard","type":"hardlink","target":"../../../../../../etc/passwd"}]'
			one traversal "$RUN/traversal.tar" ;;
		whiteout) variant_tar whiteout '' '[{"name":"app/.wh..wh..opq","data":""},{"name":".wh..wh.plnk","data":""},{"name":"etc/.wh.passwd","data":""}]'; one whiteout "$RUN/whiteout.tar" ;;
		*) echo "unknown case $c" >&2 ;;
	esac
	rm -f "${RUN:?}/${c:?}.tar"
done
printf '\n==== results (%s)\n' "$RES"
cut -c1-500 "$RES"
