#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Records the golden PCRs of an appliance image by trust on first use (design
# section 0, R-PUB): boot one fresh VM from the exact image, fetch evidence
# through the vopenshell CLI, and write PCRs 0, 2, 4, 7, 11, 12 and 13 into
# out/<platform>/<variant>/release.json, plus the platform's hardware
# reference:
#   gcp-snp  (default) a TCB floor equal to the SNP report's REPORTED_TCB
#            (unless --tcb-floor is given)
#   gcp-tdx  tdx.mrtd, the TD quote's MRTD (48 bytes at offset 184 of the
#            appraised quote; an all-zero MRTD, the build's placeholder, is
#            refused), and tdx.min_tcb_evaluation_data_number, the
#            smaller tcbEvaluationDataNumber of the Intel TCB info and QE
#            identity that the appraisal used (from its collateral cache),
#            unless --tdx-min-tcb-eval is given
#
# TOFU still checks everything except the reference values themselves: the
# CLI appraises the evidence against a copy of release.json whose golden
# PCRs (and on gcp-tdx the MRTD) are placeholders, and the recording
# proceeds only if the failing checks are boot.golden_pcrs and boot.firmware
# (PCRs 0 and 2 are part of the golden set), on gcp-tdx boot.tdx_mrtd, plus
# their parent claims S1 and P4. In particular the hardware report's chain
# (gcp-snp: the SNP report to AMD's root; gcp-tdx: the TD quote to Intel's
# root with UpToDate TCB collateral) and its report data, the AK
# certificate chain, the quote signature over the PCRs, the nonce, the
# ledger replay, the owner key, the access mode OWNER_KEY records
# (access.mode), the TLS binding and boot.release_id (GENESIS release ID
# equals this build's dm-verity root hash) must pass. The PCRs the build
# determines are not taken on trust either: PCR 7 (the Secure Boot state,
# PK, KEK, db, dbx and the db entry that admitted the UKI), on gcp-snp PCR 4
# and on gcp-tdx PCR 2 (the UKI, and on gcp-tdx the GPT), and PCRs 12 and 13
# (zero: nothing on the ESP for systemd-stub to measure) are computed from
# out/<platform>/<variant>/ (scripts/lib/secureboot.py predict) and must
# equal the quoted ones; so a VM booted with Secure Boot off, with other
# Secure Boot databases or with extra boot inputs is refused. Only PCRs 0 and
# 11 (and on gcp-snp PCR 2, on gcp-tdx PCR 4 and the MRTD) are recorded on
# first use alone. Then the final manifest is verified again and must PASS.
#
# A gcp-tdx release with RTMR references (tdx.firmware_sha384, rtmr1, rtmr2
# and rtmr0, which scripts/build-image.sh writes: the MRTD and CFV of the
# firmware in platforms/gcp-tdx/firmware.json, RTMR1, RTMR2 and RTMR0's
# Secure Boot events predicted from the build, and the hosts of
# platforms/gcp-tdx/rtmr0-hosts.json) is recorded in td+vtpm mode
# (--tdx-anchor td+vtpm), and those references are not taken on trust:
#   - boot.tdx_mrtd, boot.tdx_rtmr1, boot.tdx_rtmr2, boot.tdx_rtmr3,
#     boot.tdx_ccel (the CC event log replays to the quoted RTMRs) and
#     platform.tdx.mrowner (it names the instance of the AK certificate)
#     must pass, besides the claims above; only boot.golden_pcrs,
#     boot.firmware, boot.tdx_rtmr0 (below), S1 and P4 may fail;
#   - release.json's MRTD and CFV must be those of its firmware in
#     platforms/gcp-tdx/firmware.json, and so must the quote's MRTD;
#   - RTMR1 and RTMR2 (quote bytes 424 and 472) and release.json's must equal
#     what scripts/lib/secureboot.py rtmr computes from the build, and so
#     must release.json's Secure Boot and db authority events of RTMR0;
#   - RTMR0 must match a host of release.json (boot.tdx_rtmr0), and the CC
#     event log's RTMR0 events must be the release's (secureboot.py ccel
#     --release). If boot.tdx_rtmr0 fails and the CC event log shows that
#     only the host's slots (TD HOB, ACPI tables, boot variables) or the TD
#     attributes and XFAM differ, the script prints that host entry
#     (secureboot.py ccel --host-entry) and stops without recording;
#     --add-host LABEL then adds it to release.json after a warning: a new
#     host, or, for a host of that label with the same TD HOB, boot
#     variables, TD attributes and XFAM, its ACPI triple (at most 64 ACPI
#     triples over all hosts, as in any manifest). A difference in the CFV
#     or a Secure Boot slot (another firmware, Secure Boot off, other
#     databases) is refused outright;
#   - with --instance, MROWNER (quote bytes 280 to 328) must be SHA-384 of
#     {"instanceId":ID,"numericalProjectId":N,"zone":"Z"} for NAME's
#     instance ID, the project's number (gcloud projects describe) and
#     $VOS_ZONE, and every verification gets --expect-gce-instance N/Z/ID.
# Only the golden PCRs and tdx.min_tcb_evaluation_data_number are written
# (and a host entry with --add-host); every other reference stays as the
# build wrote it. On a release that already has golden PCRs, --add-host
# keeps them and the minimum (no --force needed), and refuses a VM whose
# PCRs differ from them: the hosts already listed rely on them. The
# completed manifest is written to the work directory first and must PASS
# in both td+vtpm and td modes before it replaces release.json; otherwise
# release.json is unchanged. A gcp-tdx release without RTMR references is
# recorded as above.
#
# With --instance NAME the evidence must come from that VM: the GCE instance
# identity in the AK certificate (which platform.tpm.ak_cert has checked to
# chain to Google's root and to hold the key that signed the quote) must name
# project $VOS_GCP_PROJECT, zone $VOS_ZONE, instance NAME and NAME's current
# instance ID; otherwise nothing is recorded. With --endpoint alone nothing
# ties the recording to a VM, and the script warns (naming the instance in
# the AK certificate, for a manual check).
#
# Run it right after boot, before any deployment (stage pre-deploy). Nothing
# in GCP is created or deleted; --instance only reads the instance's ID and
# external IP (and for a gcp-tdx release with RTMR references the project's
# number, and the machine type when it suggests a host label).
#
# The CLI reads and writes its state directory: its endpoint book (the pin
# of each endpoint it verified) and its cache of AMD and Intel collateral.
# That is --state-dir DIR if given, else the CLI's default: $VOPENSHELL_HOME,
# else ~/.vopenshell. tests/gcp/run.sh passes a directory of its run, so
# that a test run neither reads nor changes the state of the user running it.
#
# Usage: record-golden.sh --owner-pub KEY --access restricted|public
#                         (--instance NAME [--endpoint HOST:443] | --endpoint HOST:443)
#                         [--platform gcp-snp|gcp-tdx] [--variant prod|debug]
#                         [--tcb-floor B,T,S,M] [--tdx-min-tcb-eval N]
#                         [--add-host LABEL] [--cli PATH] [--state-dir DIR]
#                         [--force]
#   --instance          the VM the evidence must come from; its external IP
#                       is the endpoint unless --endpoint is given
#   --platform          default: $VOS_PLATFORM, else gcp-snp
#   --state-dir         the CLI's state directory (passed on as its
#                       --state-dir); default: $VOPENSHELL_HOME, else
#                       ~/.vopenshell
#   --tcb-floor         gcp-snp only: the SNP TCB floor instead of REPORTED_TCB
#   --tdx-min-tcb-eval  gcp-tdx only: the minimum tcbEvaluationDataNumber
#                       instead of the one the appraisal's collateral had
#   --add-host          gcp-tdx with RTMR references only: when RTMR0
#                       matches no host of release.json and only the host's
#                       slots differ, add this VM's host entry as LABEL (1 to
#                       64 ASCII letters, digits, '.', '_' and '-', starting
#                       with a letter or digit); golden PCRs release.json
#                       already has are kept and must be this VM's
#   --force             re-record a release.json that has golden PCRs

set -euo pipefail
# shellcheck source=platforms/gcp-snp/deploy/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

platform="${VOS_PLATFORM_ENV:-gcp-snp}"
variant=prod
endpoint=""
instance=""
owner_key=""
access=""
tcb_floor=""
tdx_min_eval=""
add_host=""
add_host_given=0
cli="${VOS_OUT_DIR}/vopenshell/vopenshell"
cli_state=()
force=0
while [[ $# -gt 0 ]]; do
	case "$1" in
		--platform) platform="${2:-}"; shift 2 ;;
		--variant) variant="${2:-}"; shift 2 ;;
		--endpoint) endpoint="${2:-}"; shift 2 ;;
		--instance) instance="${2:-}"; shift 2 ;;
		--owner-pub | --owner-key) owner_key="${2:-}"; shift 2 ;;
		--access) access="${2:-}"; shift 2 ;;
		--scenario) die "--scenario was replaced by --access restricted|public" ;;
		--tcb-floor) tcb_floor="${2:-}"; shift 2 ;;
		--tdx-min-tcb-eval) tdx_min_eval="${2:-}"; shift 2 ;;
		--add-host) add_host="${2:-}" add_host_given=1; shift 2 ;;
		--cli) cli="${2:-}"; shift 2 ;;
		--state-dir)
			[[ -n "${2:-}" ]] || die "--state-dir needs a directory"
			cli_state=(--state-dir "$2")
			shift 2
			;;
		--project) VOS_GCP_PROJECT="${2:-}"; shift 2 ;;
		--force) force=1; shift ;;
		-h | --help) sed -n '2,/^set -euo/p' "$0" | sed -e '$d' -e 's/^# \{0,1\}//'; exit 0 ;;
		*) die "unknown argument: $1" ;;
	esac
done

case "$variant" in prod | debug) ;; *) die "--variant must be prod or debug" ;; esac
case "$access" in restricted | public) ;; *) die "--access must be restricted or public" ;; esac
vos_set_platform "$platform"
case "$VOS_PLATFORM" in
	gcp-snp)
		[[ -z "$tdx_min_eval" ]] || die "--tdx-min-tcb-eval is for gcp-tdx; gcp-snp records a TCB floor (--tcb-floor)"
		((!add_host_given)) || die "--add-host is for gcp-tdx: it adds a host of RTMR0 to release.json"
		;;
	gcp-tdx)
		[[ -z "$tcb_floor" ]] || die "--tcb-floor is the SNP TCB floor; gcp-tdx records tdx.min_tcb_evaluation_data_number (--tdx-min-tcb-eval N)"
		# A u32 in the manifest; Intel's numbers are small (20 in 2026).
		[[ -z "$tdx_min_eval" || "$tdx_min_eval" =~ ^(0|[1-9][0-9]{0,8})$ ]] ||
			die "--tdx-min-tcb-eval must be a whole number (0 to 999999999)"
		;;
esac
[[ -n "$owner_key" ]] || die "--owner-pub is required"
[[ -x "$cli" ]] || die "vopenshell CLI not found at $cli (run scripts/build-vopenshell.sh or pass --cli)"
command -v jq >/dev/null || die "jq is required"
command -v python3 >/dev/null || die "python3 is required"

release="${VOS_OUT_DIR}/${VOS_PLATFORM}/${variant}/release.json"
[[ -f "$release" ]] || die "missing $release (run scripts/build-image.sh --platform ${VOS_PLATFORM} --variant $variant)"
check_release_platform "$release"
# rtmr: 1 for a gcp-tdx release with RTMR references (all four members;
# some of them is a broken build), else 0: a gcp-tdx release without them
# and gcp-snp are recorded as before.
rtmr=0
if [[ "$VOS_PLATFORM" == gcp-tdx ]]; then
	case "$(jq -r '[.tdx.firmware_sha384, .tdx.rtmr1, .tdx.rtmr2, .tdx.rtmr0] | map(. != null)
		| if all then "all" elif any then "some" else "none" end' "$release")" in
		all) rtmr=1 ;;
		none) ;;
		*) die "$release has some of the tdx RTMR references (firmware_sha384, rtmr1, rtmr2, rtmr0) but not all; rebuild it (scripts/build-image.sh --platform gcp-tdx)" ;;
	esac
fi
if ((add_host_given)); then
	((rtmr)) || die "--add-host adds a host to tdx.rtmr0.hosts, and $release has no RTMR references"
	# The manifest's rule (scripts/lib/secureboot.py HOST_LABEL).
	[[ "$add_host" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]] ||
		die "--add-host $(printf '%q' "$add_host"): a host label is 1 to 64 ASCII letters, digits, '.', '_' and '-' starting with a letter or digit"
fi
# keep_golden: 1 for --add-host on a release that already has golden PCRs,
# which keeps them and the minimum (this VM's PCRs must equal them) and adds
# only the host; else a release with golden PCRs is re-recorded only with
# --force.
keep_golden=0
if [[ "$(jq '.golden_pcrs | length' "$release")" != 0 ]]; then
	if ((add_host_given)); then
		keep_golden=1
		[[ -z "$tdx_min_eval" ]] ||
			die "--tdx-min-tcb-eval with --add-host: $release already has golden PCRs and a minimum tcbEvaluationDataNumber, which --add-host keeps"
	elif [[ "$force" == 0 ]]; then
		((!rtmr)) || die "$release already has golden PCRs; pass --force to re-record, or --add-host LABEL to add this VM's host and keep them"
		die "$release already has golden PCRs; pass --force to re-record"
	fi
fi

[[ -n "$endpoint" || -n "$instance" ]] || die "pass --endpoint HOST:443 or --instance NAME"
instance_id=""
if [[ -n "$instance" ]]; then
	guard_name "$instance"
	require_gcloud
	# The AK certificate's instance identity must carry this ID (step 1).
	instance_id="$(ro compute instances describe "$instance" --project "$VOS_GCP_PROJECT" --zone "$VOS_ZONE" \
		--format='value(id)')"
	[[ "$instance_id" =~ ^[0-9]+$ ]] || die "could not read the instance ID of $instance (got '${instance_id}')"
fi
# On gcp-tdx with RTMR references: the instance MROWNER must name, which
# every verification below also expects (platform.tdx.mrowner).
project_number=""
expect_instance=()
if [[ -n "$instance" && "$rtmr" == 1 ]]; then
	project_number="$(ro projects describe "$VOS_GCP_PROJECT" --format='value(projectNumber)')"
	[[ "$project_number" =~ ^[1-9][0-9]*$ ]] ||
		die "could not read the number of project $VOS_GCP_PROJECT (got '${project_number}')"
	[[ "$instance_id" =~ ^[1-9][0-9]*$ ]] || die "the instance ID '${instance_id}' of $instance is not a GCE instance ID"
	[[ "$VOS_ZONE" =~ ^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$ ]] || die "VOS_ZONE $(printf '%q' "$VOS_ZONE") is not a GCE zone name"
	expect_instance=(--expect-gce-instance "${project_number}/${VOS_ZONE}/${instance_id}")
fi
if [[ -z "$endpoint" ]]; then
	ip="$(ro compute instances describe "$instance" --project "$VOS_GCP_PROJECT" --zone "$VOS_ZONE" \
		--format='value(networkInterfaces[0].accessConfigs[0].natIP)')"
	[[ -n "$ip" ]] || die "instance $instance has no external IP"
	endpoint="${ip}:443"
fi

work="${VOS_BUILD_DIR}/golden/$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$work"
golden_pcrs=(0 2 4 7 11 12 13)
secureboot=(python3 -I "${VOS_REPO_ROOT}/scripts/lib/secureboot.py")

# The claims that may fail in the TOFU appraisal (the reference values
# being recorded, and their parents) and the claims that must pass.
case "$VOS_PLATFORM" in
	gcp-snp)
		tolerated=(boot.golden_pcrs boot.firmware S1 P4)
		required=(platform.snp platform.snp.report_data)
		;;
	gcp-tdx)
		if ((rtmr)); then
			# boot.tdx_rtmr0 only as step 1 below allows: a new host, reviewed.
			tolerated=(boot.golden_pcrs boot.firmware boot.tdx_rtmr0 S1 P4)
			required=(platform.tdx platform.tdx.report_data platform.tdx.mrowner boot.tdx_mrtd boot.tdx_rtmr1
				boot.tdx_rtmr2 boot.tdx_rtmr3 boot.tdx_ccel)
		else
			tolerated=(boot.golden_pcrs boot.firmware boot.tdx_mrtd S1 P4)
			required=(platform.tdx platform.tdx.report_data)
		fi
		;;
esac
required+=(platform.tpm.ak_cert platform.tpm.quote freshness.nonce ledger.replay ledger.owner_key access.mode
	channel.endpoint_key boot.release_id)

# rtmr_listing: on a refusal of a gcp-tdx release with RTMR references, the
# CC event log of the evidence (if it has one) on stderr, its RTMR0 events
# by the template's slots and compared with release.json, to show which
# measurement differs. secureboot.py reads only the evidence file.
rtmr_listing() {
	((rtmr)) && [[ -s "${work}/evidence.json" ]] || return 0
	"${secureboot[@]}" ccel "${work}/evidence.json" --release "$release" >&2 || true
}

# 1. Appraise against placeholder golden PCRs (and on gcp-tdx without RTMR
# references a placeholder MRTD). On gcp-tdx the appraisal runs with a
# client state directory of its own, so that its collateral cache holds
# exactly the Intel collateral this appraisal used.
zero="$(printf '0%.0s' {1..64})"
jq --arg z "$zero" '.golden_pcrs = ({"0":$z,"2":$z,"4":$z,"7":$z,"11":$z,"12":$z,"13":$z})' \
	"$release" >"${work}/tofu-manifest.json"
tofu_state=()
anchor=()
if ((rtmr)); then
	# The release's MRTD and RTMR references stay: they are checked, not
	# recorded.
	tofu_state=(--state-dir "${work}/tofu-state")
	anchor=(--tdx-anchor td+vtpm)
	log "fetching evidence from ${endpoint} (TOFU appraisal in td+vtpm mode; boot.golden_pcrs and boot.firmware are expected to fail, and boot.tdx_rtmr0 on a host release.json does not list)"
elif [[ "$VOS_PLATFORM" == gcp-tdx ]]; then
	jq --arg z "$(printf '0%.0s' {1..96})" '.tdx.mrtd = $z' "${work}/tofu-manifest.json" >"${work}/tofu-manifest.json.new"
	mv "${work}/tofu-manifest.json.new" "${work}/tofu-manifest.json"
	tofu_state=(--state-dir "${work}/tofu-state")
	log "fetching evidence from ${endpoint} (TOFU appraisal; boot.golden_pcrs, boot.firmware and boot.tdx_mrtd are expected to fail)"
else
	log "fetching evidence from ${endpoint} (TOFU appraisal; boot.golden_pcrs and boot.firmware are expected to fail)"
fi
tofu_args=("${cli_state[@]}")
((${#tofu_state[@]} == 0)) || tofu_args=("${tofu_state[@]}")
set +e
"$cli" "${tofu_args[@]}" --json verify --endpoint "$endpoint" --owner-pub "$owner_key" --access "$access" \
	--manifest "${work}/tofu-manifest.json" --stage pre-deploy "${anchor[@]}" "${expect_instance[@]}" \
	--save-evidence "${work}/evidence.json" >"${work}/tofu-claims.json"
rc=$?
set -e
[[ "$rc" == 0 || "$rc" == 1 ]] || die "vopenshell verify failed with exit code $rc (see ${work})"
[[ -s "${work}/evidence.json" ]] || die "no evidence saved (see ${work}/tofu-claims.json)"

claims() { jq -c '[.. | objects | select(has("id") and has("status")) | {id, status}]' "$1"; }
claims "${work}/tofu-claims.json" >"${work}/tofu-status.json"
tolerated_json="$(printf '%s\n' "${tolerated[@]}" | jq -R . | jq -sc .)"
bad="$(jq -r --argjson ok "$tolerated_json" '.[] | select((.id | IN($ok[]) | not) and .status != "pass" and .status != "info") | "\(.id)=\(.status)"' \
	"${work}/tofu-status.json")"
# "a, b, c and d"
tolerated_text="$(printf '%s, ' "${tolerated[@]:0:${#tolerated[@]}-1}")"
tolerated_text="${tolerated_text%, } and ${tolerated[-1]}"
if [[ -n "$bad" ]]; then
	# A TD register that differs: the CC event log shows which event, and
	# names Google's firmware when the MRTD differs.
	hint=""
	if ((rtmr)) && grep -q '^boot\.tdx_' <<<"$bad"; then
		rtmr_listing
		hint=" (CC event log above)"
		if grep -q '^boot\.tdx_mrtd=' <<<"$bad"; then
			hint=" (the TD quote's MRTD is not release.json's, the firmware's of platforms/gcp-tdx/firmware.json: Google's firmware may have changed; run scripts/lib/secureboot.py firmware on the .fd that the SP800-155 event in the CC event log above names, and review a new firmware.json entry)"
		fi
	fi
	die "TOFU refused, claims other than ${tolerated_text} did not pass: $(echo "$bad" | tr '\n' ' ')${hint}"
fi
for id in "${required[@]}"; do
	jq -e --arg id "$id" 'any(.[]; .id == $id and .status == "pass")' "${work}/tofu-status.json" >/dev/null ||
		die "TOFU refused: claim $id is missing or did not pass"
done
case "$VOS_PLATFORM" in
	gcp-snp)
		jq -e '.platform == "gcp-snp" and .tpm.pcr_bank == "sha256"' "${work}/evidence.json" >/dev/null ||
			die "evidence is not gcp-snp with a SHA-256 PCR bank"
		;;
	gcp-tdx)
		jq -e '.platform == "gcp-tdx" and .tpm.pcr_bank == "sha256" and (.tdx.quote_b64 | type == "string")' \
			"${work}/evidence.json" >/dev/null ||
			die "evidence is not gcp-tdx with a TD quote and a SHA-256 PCR bank"
		;;
esac

# The PCRs this build gives on GCE, computed from the build output: they must
# equal the quoted PCRs (platform.tpm.quote verified the quote). The event
# log is printed if not, to show which measurement differs.
dir="$(dirname "$release")"
(cd "$dir" && sha256sum --quiet -c SHA256SUMS) || die "checksums in ${dir}/SHA256SUMS do not match"
predicted="$("${secureboot[@]}" predict --platform "$VOS_PLATFORM" \
	--uki "${dir}/uki.efi" --disk "${dir}/disk.raw" --release "$release")" ||
	die "could not compute the boot PCRs of the build in ${dir} (built before keyless Secure Boot? rebuild it)"
mismatch="$(jq -r --argjson want "$predicted" \
	'.tpm.pcrs as $p | $want | to_entries[] | select($p[.key] != .value) | "PCR \(.key) is \($p[.key]), the build gives \(.value)"' \
	"${work}/evidence.json")"
if [[ -n "$mismatch" ]]; then
	"${secureboot[@]}" events "${work}/evidence.json" 2 4 7 >&2 || true
	die "TOFU refused: $(echo "$mismatch" | paste -sd ';' -) (Secure Boot off, other Secure Boot databases, another UKI, on gcp-tdx another GPT, extra boot inputs on the ESP, or a firmware change; event log above)"
fi
log "PCRs $(jq -r 'keys_unsorted | join(", ")' <<<"$predicted") equal the values computed from the build"

# The VM the evidence comes from: the GCE instance identity (extension
# 1.3.6.1.4.1.11129.2.1.21, crates/verifier/src/evidence/gce.rs) of the AK
# certificate that platform.tpm.ak_cert verified. Printed as
# "<project ID> TAB <zone> TAB <instance name> TAB <instance ID>".
ak_identity="$(python3 -I - "${work}/evidence.json" 2>"${work}/ak-identity.err" <<-'EOF'
	import base64, json, re, sys
	# 1.3.6.1.4.1.11129.2.1.21, DER-encoded
	OID = bytes([0x2B, 0x06, 0x01, 0x04, 0x01, 0xD6, 0x79, 0x02, 0x01, 0x15])
	def tlv(b, pos, end, what):
	    """The DER element at b[pos:end]: (tag, value start, value end)."""
	    if end - pos < 2:
	        sys.exit("%s: truncated" % what)
	    tag, n = b[pos], b[pos + 1]
	    pos += 2
	    if tag & 0x1F == 0x1F:
	        sys.exit("%s: multi-byte tag" % what)
	    if n & 0x80:
	        k = n & 0x7F
	        if not 1 <= k <= 4 or end - pos < k:
	            sys.exit("%s: bad length" % what)
	        n = int.from_bytes(b[pos:pos + k], "big")
	        pos += k
	    if n > end - pos:
	        sys.exit("%s: truncated" % what)
	    return tag, pos, pos + n
	def items(b, pos, end, what):
	    out = []
	    while pos < end:
	        out.append(tlv(b, pos, end, what))
	        pos = out[-1][2]
	    return out
	def only(b, pos, end, tag, what):
	    t, s, e = tlv(b, pos, end, what)
	    if t != tag or e != end:
	        sys.exit("%s: not a single element with tag 0x%02x" % (what, tag))
	    return s, e
	def text(b, el, what):
	    t, s, e = el
	    if t not in (0x0C, 0x13):  # UTF8String, PrintableString
	        sys.exit("instance identity: %s is not a string" % what)
	    v = b[s:e].decode("utf-8", "replace")
	    if not re.fullmatch(r"[A-Za-z0-9._:-]+", v):
	        sys.exit("instance identity: unexpected %s %r" % (what, v))
	    return v
	def number(b, el, what):
	    t, s, e = el
	    if t != 0x02 or e == s or b[s] & 0x80:
	        sys.exit("instance identity: %s is not a non-negative INTEGER" % what)
	    return int.from_bytes(b[s:e], "big")
	try:
	    der = base64.b64decode(json.load(open(sys.argv[1], encoding="utf-8"))["tpm"]["ak_cert_der_b64"], validate=True)
	except Exception as e:
	    sys.exit("no AK certificate in the evidence (tpm.ak_cert_der_b64): %s" % e)
	s, e = only(der, 0, len(der), 0x30, "certificate")
	t, s, e = tlv(der, s, e, "tbsCertificate")
	if t != 0x30:
	    sys.exit("tbsCertificate: not a SEQUENCE")
	ext = [el for el in items(der, s, e, "tbsCertificate") if el[0] == 0xA3]
	if len(ext) != 1:
	    sys.exit("the AK certificate has no extensions")
	s, e = only(der, ext[0][1], ext[0][2], 0x30, "extensions")
	found = []
	for t, s, e in items(der, s, e, "extensions"):
	    parts = items(der, s, e, "extension")
	    if t != 0x30 or len(parts) not in (2, 3) or parts[0][0] != 0x06 or parts[-1][0] != 0x04:
	        sys.exit("extensions: malformed extension")
	    if der[parts[0][1]:parts[0][2]] == OID:
	        found.append(parts[-1])
	if len(found) != 1:
	    sys.exit("%d GCE instance identity extensions in the AK certificate, expected 1" % len(found))
	s, e = only(der, found[0][1], found[0][2], 0x30, "instance identity")
	f = items(der, s, e, "instance identity")
	if len(f) < 5:
	    sys.exit("instance identity: %d fields, expected at least 5" % len(f))
	# SEQUENCE { zone, projectNumber, projectId, instanceId, instanceName, ... }
	zone, project, name = text(der, f[0], "zone"), text(der, f[2], "projectId"), text(der, f[4], "instanceName")
	number(der, f[1], "projectNumber")
	print("\t".join((project, zone, name, str(number(der, f[3], "instanceId")))))
EOF
)" || ak_identity=""
ak_identity_error="$(tr '\n' ' ' <"${work}/ak-identity.err")"
ak_identity_error="${ak_identity_error% }"
if [[ -n "$instance" ]]; then
	[[ -n "$ak_identity" ]] ||
		die "TOFU refused: could not read the GCE instance identity of the AK certificate in ${work}/evidence.json: ${ak_identity_error}"
	IFS=$'\t' read -r ak_project ak_zone ak_name ak_id <<<"$ak_identity"
	got="${ak_project}/${ak_zone}/${ak_name} (instance ${ak_id})"
	[[ "$ak_project" == "$VOS_GCP_PROJECT" && "$ak_zone" == "$VOS_ZONE" && "$ak_name" == "$instance" &&
		"$ak_id" == "$instance_id" ]] ||
		die "TOFU refused: the evidence's AK certificate names instance ${got}, not ${VOS_GCP_PROJECT}/${VOS_ZONE}/${instance} (instance ${instance_id}); another VM answered at ${endpoint}"
	log "the AK certificate names instance ${got}"
elif [[ -n "$ak_identity" ]]; then
	IFS=$'\t' read -r ak_project ak_zone ak_name ak_id <<<"$ak_identity"
	warn "--endpoint without --instance: the recording is not tied to a named instance; the AK certificate names ${ak_project}/${ak_zone}/${ak_name} (instance ${ak_id}), check that it is the VM you booted or pass --instance NAME"
else
	warn "--endpoint without --instance: the recording is not tied to a named instance, and the AK certificate's instance identity could not be read (${ak_identity_error}); pass --instance NAME"
fi

# On gcp-tdx with RTMR references: the TD's references against the build,
# the firmware reference, the instance and the hosts of release.json. The
# quote is the one platform.tdx verified; its fields are read here only to
# be compared.
host_entry=""
if ((rtmr)); then
	quote="$(python3 -I - "${work}/evidence.json" <<-'EOF'
		import base64, json, sys
		q = base64.b64decode(json.load(open(sys.argv[1], encoding="utf-8"))["tdx"]["quote_b64"], validate=True)
		if len(q) < 632 or int.from_bytes(q[0:2], "little") != 4 or int.from_bytes(q[4:8], "little") != 0x81:
		    sys.exit("not a TDX quote v4 of at least 632 bytes")
		le = lambda o: "%016x" % int.from_bytes(q[o:o + 8], "little")
		print(json.dumps({"td_attributes": le(168), "xfam": le(176), "mrtd": q[184:232].hex(), "mrowner": q[280:328].hex(),
		                  "rtmr": [q[376 + 48 * i:424 + 48 * i].hex() for i in range(4)]}))
	EOF
	)" || die "could not read the TD quote in ${work}/evidence.json"

	# The firmware: release.json's MRTD and CFV are those of its firmware
	# in firmware.json, and the quote's MRTD (boot.tdx_mrtd passed) is it.
	fw_file="${VOS_REPO_ROOT}/platforms/gcp-tdx/firmware.json"
	fw="$(jq -c --slurpfile r "$release" '[.[] | select(.sha384 == $r[0].tdx.firmware_sha384)]
		| if length == 1 then .[0] else empty end' "$fw_file")" || fw=""
	[[ -n "$fw" ]] || die "$release names the firmware $(jq -r '.tdx.firmware_sha384' "$release"), which $fw_file does not list once"
	jq -e --argjson f "$fw" '.tdx.mrtd == $f.mrtd and .tdx.rtmr0.cfv == $f.cfv' "$release" >/dev/null ||
		die "$release: tdx.mrtd and tdx.rtmr0.cfv are not the MRTD and CFV of its firmware in $fw_file; rebuild it"
	if [[ "$(jq -r '.mrtd' <<<"$quote")" != "$(jq -r '.mrtd' <<<"$fw")" ]]; then
		rtmr_listing
		die "TOFU refused: the TD quote's MRTD $(jq -r '.mrtd' <<<"$quote") is not $(jq -r '.mrtd' <<<"$fw"), the MRTD of the firmware $(jq -r '.sha384' <<<"$fw") in $fw_file (Google's firmware may have changed: run scripts/lib/secureboot.py firmware on the .fd that the SP800-155 event above names)"
	fi
	log "MRTD $(jq -r '.mrtd' <<<"$quote") is the firmware's in $fw_file ($(jq -r '.sha384' <<<"$fw"))"

	# RTMR1 and RTMR2, and the release's events of RTMR0, from the build.
	predicted_rtmrs="$("${secureboot[@]}" rtmr --uki "${dir}/uki.efi" --disk "${dir}/disk.raw" --release "$release")" ||
		die "could not compute the TD registers of the build in ${dir} (secureboot.py rtmr)"
	problems="$(jq -rn --argjson p "$predicted_rtmrs" --argjson q "$quote" --slurpfile r "$release" '
		$r[0].tdx as $t
		| [ (if $q.rtmr[1] != $p.rtmr1 then "RTMR1 is \($q.rtmr[1]), the build gives \($p.rtmr1)" else empty end),
		    (if $q.rtmr[2] != $p.rtmr2 then "RTMR2 is \($q.rtmr[2]), the build gives \($p.rtmr2)" else empty end),
		    (if $t.rtmr1 != $p.rtmr1 then "release.json tdx.rtmr1 is \($t.rtmr1), the build gives \($p.rtmr1)" else empty end),
		    (if $t.rtmr2 != $p.rtmr2 then "release.json tdx.rtmr2 is \($t.rtmr2), the build gives \($p.rtmr2)" else empty end),
		    (if $t.rtmr0.secure_boot != $p.rtmr0.secure_boot
		     then "release.json tdx.rtmr0.secure_boot is not what the build gives" else empty end),
		    (if $t.rtmr0.db_authority != $p.rtmr0.db_authority
		     then "release.json tdx.rtmr0.db_authority is \($t.rtmr0.db_authority), the build gives \($p.rtmr0.db_authority)"
		     else empty end)
		  ] | join("; ")')" || die "could not compare the TD registers with the build"
	if [[ -n "$problems" ]]; then
		rtmr_listing
		die "TOFU refused: ${problems} (Secure Boot off, another UKI or GPT, extra boot inputs, or a release.json not of this build; CC event log above)"
	fi
	log "RTMR1 and RTMR2 equal the values computed from the build (secureboot.py rtmr), as do release.json's RTMR references"

	# MROWNER: the instance's identity as the host sets it.
	if [[ -n "$instance" ]]; then
		# As text: jq would print an instance ID above 2^53 as a float. The
		# ID and number are decimal without leading zeros (checked above).
		mrowner_json="{\"instanceId\":${instance_id},\"numericalProjectId\":${project_number},\"zone\":\"${VOS_ZONE}\"}"
		want_mrowner="$(printf '%s' "$mrowner_json" | python3 -I -c 'import hashlib, sys; print(hashlib.sha384(sys.stdin.buffer.read()).hexdigest())')"
		[[ "$(jq -r '.mrowner' <<<"$quote")" == "$want_mrowner" ]] ||
			die "TOFU refused: the TD quote's MROWNER $(jq -r '.mrowner' <<<"$quote") is not SHA-384 of ${mrowner_json} (${want_mrowner}), the identity of ${instance} in project ${VOS_GCP_PROJECT}; another VM answered at ${endpoint}, or its host set another MROWNER"
		log "MROWNER is SHA-384 of ${mrowner_json}"
	fi

	# RTMR0: a host of release.json, or a new host whose entry the CC event
	# log gives.
	rtmr0_status="$(jq -r 'first(.[] | select(.id == "boot.tdx_rtmr0") | .status) // "missing"' "${work}/tofu-status.json")"
	if [[ "$rtmr0_status" == pass ]]; then
		((!add_host_given)) ||
			die "--add-host ${add_host}: RTMR0 and the TD configuration already match a host of $release (boot.tdx_rtmr0 passed); nothing to add"
		if ! "${secureboot[@]}" ccel "${work}/evidence.json" --release "$release" >"${work}/ccel.txt"; then
			cat "${work}/ccel.txt" >&2
			die "TOFU refused: boot.tdx_rtmr0 passed, but the CC event log's RTMR0 does not follow the template with release.json's events (listing above)"
		fi
		log "RTMR0 matches a host of $release, and the CC event log's RTMR0 events are the template's with the release's CFV and Secure Boot events"
	elif [[ "$rtmr0_status" == fail ]]; then
		# A label for the entry: --add-host's; else the host of release.json
		# that differs only in ACPI tables; else the machine type.
		label="$add_host"
		if [[ -z "$label" ]]; then
			label="$VOS_MACHINE_TYPE"
			if [[ -n "$instance" ]]; then
				mt="$(ro compute instances describe "$instance" --project "$VOS_GCP_PROJECT" --zone "$VOS_ZONE" \
					--format='value(machineType.basename())' 2>/dev/null)" || mt=""
				[[ ! "$mt" =~ ^[a-z0-9][a-z0-9-]{0,62}$ ]] || label="$mt"
			fi
			[[ "$label" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,59}$ ]] || label=new-host
		fi
		if ! host_entry="$("${secureboot[@]}" ccel "${work}/evidence.json" --release "$release" --host-entry "$label" \
			2>"${work}/host-entry.err")"; then
			rtmr_listing
			die "TOFU refused: RTMR0 matches no host of $release, and not only the host's slots differ: $(tr '\n' ' ' <"${work}/host-entry.err")(the CFV: another firmware; a Secure Boot slot: Secure Boot off or other databases; CC event log above). This is not a new host; nothing is recorded"
		fi
		# The hosts of release.json whose slots other than the ACPI tables
		# are this VM's: the entry's ACPI triple is new to them (else the
		# claim failed for another reason), and --add-host may add it to one
		# of them by its label.
		same="$(jq -c --argjson h "$host_entry" '[.tdx.rtmr0.hosts[] | select(.td_hob == $h.td_hob
			and .boot_variables == $h.boot_variables and .td_attributes == $h.td_attributes and .xfam == $h.xfam)]' \
			"$release")"
		jq -e --argjson h "$host_entry" 'all(.[]; all(.acpi[]; . != $h.acpi[0]))' <<<"$same" >/dev/null ||
			die "TOFU refused: boot.tdx_rtmr0 failed, but this VM's host entry from its CC event log is a host of $release (see ${work}/tofu-claims.json); nothing is recorded"
		if ((!add_host_given)); then
			# A label that adds the entry: a host with the same other slots,
			# else the machine type, made unique.
			suggest="$(jq -r 'first(.[].label) // empty' <<<"$same")"
			if [[ -z "$suggest" ]]; then
				suggest="$label"
				n=2
				while jq -e --arg l "$suggest" 'any(.tdx.rtmr0.hosts[]; .label == $l)' "$release" >/dev/null; do
					suggest="${label}-${n}"
					n=$((n + 1))
				done
			fi
			host_entry="$(jq --arg l "$suggest" '.label = $l' <<<"$host_entry")"
			printf '%s\n' "$host_entry" >"${work}/host-entry.json"
			printf '%s\n' "$host_entry"
			die "TOFU stopped: RTMR0 matches no host of $release; only the host's slots (TD HOB, ACPI tables, boot variables) or its TD attributes and XFAM differ. Above is this VM's host entry (also in ${work}/host-entry.json), taken from its CC event log and quote, not from the build. After review, run again with --add-host ${suggest} to add it to release.json$(jq -e 'length > 0' <<<"$same" >/dev/null && printf ' (its ACPI triple joins the host %s, whose other slots are the same)' "$suggest"), and add it with an observed note to platforms/gcp-tdx/rtmr0-hosts.json; nothing is recorded"
		fi
		printf '%s\n' "$host_entry" >"${work}/host-entry.json"
		# A host of that label must have this VM's other slots: then the
		# ACPI triple joins it.
		jq -e --arg l "$add_host" --argjson same "$same" \
			'all(.tdx.rtmr0.hosts[]; .label != $l or any($same[]; .label == $l))' "$release" >/dev/null ||
			die "--add-host ${add_host}: $release has a host ${add_host} with another TD HOB, boot variables, TD attributes or XFAM than this VM's; choose a new label"
		# The manifest's limit (crates/protocol MAX_RTMR0_CANDIDATES).
		candidates="$(jq --argjson h "$host_entry" '[.tdx.rtmr0.hosts[].acpi | length] | add + ($h.acpi | length)' "$release")"
		((candidates <= 64)) ||
			die "--add-host ${add_host}: $release would have ${candidates} RTMR0 candidates (ACPI triples over all hosts), more than the 64 a manifest may carry; nothing is recorded"
		warn "--add-host ${add_host}: adding this VM's host entry, taken on first use from its CC event log and quote: the TD HOB, ACPI tables, boot variables, TD attributes and XFAM are the host's, not computed from the build (RTMR0's CFV and Secure Boot events are the release's). Review it, and add it to platforms/gcp-tdx/rtmr0-hosts.json:"
		printf '%s\n' "$host_entry" >&2
	else
		die "TOFU refused: claim boot.tdx_rtmr0 is ${rtmr0_status}"
	fi
fi

# 2. Golden PCRs from the (now appraised) quote, the hardware reference from
# the hardware report.
pcr_json="$(jq -c --argjson want "$(printf '%s\n' "${golden_pcrs[@]}" | jq -s 'map(tostring)')" \
	'.tpm.pcrs as $p | reduce $want[] as $k ({}; . + {($k): $p[$k]})' "${work}/evidence.json")"
jq -e 'all(.[]; type == "string" and test("^[0-9a-f]{64}$"))' <<<"$pcr_json" >/dev/null ||
	die "evidence lacks one of PCRs ${golden_pcrs[*]}"
if ((keep_golden)); then
	# --add-host keeps the golden PCRs recorded on another VM, which the
	# hosts release.json lists already rely on: this VM's must be equal.
	differ="$(jq -r --argjson p "$pcr_json" '.golden_pcrs as $g | $p | to_entries[]
		| select($g[.key] != .value) | "PCR \(.key) is \(.value), release.json has \($g[.key] // "none")"' "$release")"
	[[ -z "$differ" ]] ||
		die "TOFU refused: --add-host keeps the golden PCRs of $release, recorded on another VM, and this VM's differ: $(paste -sd ';' <<<"$differ") (one release.json holds one set of golden PCRs; another machine type may give other ones); nothing is recorded"
	log "PCRs ${golden_pcrs[*]} equal the golden PCRs of $release, which --add-host keeps"
fi

if [[ "$VOS_PLATFORM" == gcp-tdx ]]; then
	# MRTD: 48 bytes at offset 184 of the TD quote (v4: a 48-byte header,
	# then the TD report body, whose MRTD follows TEE_TCB_SVN, MRSEAM,
	# MRSIGNERSEAM, SEAMATTRIBUTES, TDATTRIBUTES and XFAM). The quote is the
	# one the appraisal above verified (platform.tdx passed).
	mrtd="$(jq -r '.tdx.quote_b64' "${work}/evidence.json" | python3 -I -c '
import base64, sys
q = base64.b64decode(sys.stdin.read().strip(), validate=True)
if len(q) < 632:
    sys.exit("TD quote too short: %d bytes, the header and TD report body take 632" % len(q))
version = int.from_bytes(q[0:2], "little")
tee = int.from_bytes(q[4:8], "little")
if version != 4 or tee != 0x81:
    sys.exit("not a TDX quote v4 (version %d, TEE type 0x%x)" % (version, tee))
print(q[184:232].hex())
')" || die "could not read MRTD from the TD quote in ${work}/evidence.json"
	[[ "$mrtd" =~ ^[0-9a-f]{96}$ ]] || die "bad MRTD from the TD quote: $mrtd"
	# 96 zeros is the build's placeholder (scripts/build-image.sh), never a
	# measurement: a manifest with it must not be published.
	[[ "$mrtd" == *[1-9a-f]* ]] || die "the TD quote's MRTD is all zero; refusing to record it as tdx.mrtd"
	if ((keep_golden)); then
		min_eval="$(jq '.tdx.min_tcb_evaluation_data_number' "$release")"
		log "minimum tcbEvaluationDataNumber ${min_eval} (release.json's, which --add-host keeps)"
	elif [[ -n "$tdx_min_eval" ]]; then
		min_eval="$tdx_min_eval"
		log "minimum tcbEvaluationDataNumber ${min_eval} (--tdx-min-tcb-eval)"
	else
		# The tcbEvaluationDataNumber of the TCB info and of the QE identity
		# the appraisal used: the raw Intel PCS bodies (body_b64) of the
		# cache files in the TOFU appraisal's own state directory, which
		# holds only what that appraisal collected.
		min_eval="$(python3 -I - "${work}/tofu-state/collateral/tdx" <<-'EOF'
			import base64, json, os, sys
			def no_dup(pairs):
			    d = {}
			    for k, v in pairs:
			        if k in d:
			            sys.exit("duplicate key %r in a cache file" % k)
			        d[k] = v
			    return d
			d = sys.argv[1]
			if not os.path.isdir(d):
			    sys.exit("the appraisal cached no Intel TDX collateral (%s)" % d)
			found = {}
			for name in sorted(os.listdir(d)):
			    if not name.endswith(".json"):
			        continue
			    rec = json.load(open(os.path.join(d, name), encoding="utf-8"), object_pairs_hook=no_dup)
			    body = json.loads(base64.b64decode(rec["body_b64"], validate=True), object_pairs_hook=no_dup)
			    for key in ("tcbInfo", "enclaveIdentity"):
			        if key in body:
			            if key in found:
			                sys.exit("more than one cached %s in %s" % (key, d))
			            found[key] = body[key]
			numbers = []
			for key, ident in (("tcbInfo", "TDX"), ("enclaveIdentity", "TD_QE")):
			    inner = found.get(key)
			    if inner is None:
			        sys.exit("the appraisal cached no %s" % key)
			    n = inner.get("tcbEvaluationDataNumber")
			    if inner.get("id") != ident or type(n) is not int or not 0 <= n <= 999999999:
			        sys.exit("%s: id %r, tcbEvaluationDataNumber %r" % (key, inner.get("id"), n))
			    print("%s (%s): tcbEvaluationDataNumber %d, issued %s, next update %s"
			          % (key, ident, n, inner.get("issueDate"), inner.get("nextUpdate")), file=sys.stderr)
			    numbers.append(n)
			print(min(numbers))
		EOF
		)" || die "could not read the Intel collateral's tcbEvaluationDataNumber from ${work}/tofu-state/collateral/tdx"
		[[ "$min_eval" =~ ^[0-9]+$ ]] || die "bad tcbEvaluationDataNumber: $min_eval"
		log "minimum tcbEvaluationDataNumber ${min_eval} (the smaller of the TCB info's and the QE identity's)"
	fi

	if ((rtmr)); then
		# Only the golden PCRs and the minimum (with --add-host on a release
		# that has them, the ones it has), and the host entry of --add-host
		# (a host of its own, or the ACPI triple of the host of that label):
		# the MRTD and the RTMR references stay the build's. Written to
		# ${work}/release.json first: release.json is replaced only after
		# that passes in both modes (step 3).
		recorded="${work}/release.json"
		jq --argjson pcrs "$pcr_json" --argjson n "$min_eval" --argjson host "${host_entry:-null}" --argjson keep "$keep_golden" '
			(if $keep == 1 then . else .golden_pcrs = $pcrs | .tdx.min_tcb_evaluation_data_number = $n end)
			| if $host == null then .
			  elif any(.tdx.rtmr0.hosts[]; .label == $host.label)
			  then .tdx.rtmr0.hosts |= map(if .label == $host.label then .acpi += $host.acpi else . end)
			  else .tdx.rtmr0.hosts += [$host] end' "$release" >"$recorded"
		jq -e --slurpfile old "$release" --argjson keep "$keep_golden" '
			def refs: .tdx | del(.min_tcb_evaluation_data_number, .rtmr0.hosts);
			refs == ($old[0] | refs) and (.tdx.rtmr0.hosts | length) >= ($old[0].tdx.rtmr0.hosts | length)
			and ($keep == 0 or (.golden_pcrs == $old[0].golden_pcrs
				and .tdx.min_tcb_evaluation_data_number == $old[0].tdx.min_tcb_evaluation_data_number))' \
			"$recorded" >/dev/null ||
			die "internal error: recording changed the RTMR references of $release (or, with --add-host, its golden PCRs); see $recorded"
	else
		cp "$release" "${release}.bak"
		tdx_json="$(jq -cn --arg m "$mrtd" --argjson n "$min_eval" '{mrtd: $m, min_tcb_evaluation_data_number: $n}')"
		jq --argjson pcrs "$pcr_json" --argjson tdx "$tdx_json" \
			'.golden_pcrs = $pcrs | .tdx = $tdx' "${release}.bak" >"$release"
		cp "${work}/evidence.json" "$(dirname "$release")/tofu-evidence.json"
		log "wrote golden PCRs and the TDX reference $tdx_json to $release (previous: ${release}.bak)"
		jq '.golden_pcrs' "$release"
	fi
else
	if [[ -n "$tcb_floor" ]]; then
		IFS=, read -r b t s m <<<"$tcb_floor"
		tcb_json="$(jq -cn --argjson b "$b" --argjson t "$t" --argjson s "$s" --argjson m "$m" \
			'{bootloader: $b, tee: $t, snp: $s, microcode: $m}')"
	else
		# REPORTED_TCB is the little-endian u64 at offset 0x180 of the report:
		# byte 0 boot loader, 1 TEE, 6 SNP firmware, 7 microcode (Milan/Genoa).
		tcb_json="$(jq -r '.snp.report_b64' "${work}/evidence.json" | python3 -c '
import base64, json, sys
r = base64.b64decode(sys.stdin.read().strip(), validate=True)
assert len(r) == 1184, "unexpected SNP report length %d" % len(r)
t = r[0x180:0x188]
print(json.dumps({"bootloader": t[0], "tee": t[1], "snp": t[6], "microcode": t[7]}))
')"
	fi

	cp "$release" "${release}.bak"
	jq --argjson pcrs "$pcr_json" --argjson tcb "$tcb_json" \
		'.golden_pcrs = $pcrs | .tcb_floor = $tcb' "${release}.bak" >"$release"
	cp "${work}/evidence.json" "$(dirname "$release")/tofu-evidence.json"
	log "wrote golden PCRs and TCB floor $tcb_json to $release (previous: ${release}.bak)"
	jq '.golden_pcrs' "$release"
fi

# 3. The final manifest must now PASS (on gcp-tdx with RTMR references in
# both modes: td+vtpm, the default, and td, which does not rely on the
# vTPM; only then does the recorded manifest replace release.json).
if ((rtmr)); then
	for mode in td+vtpm td; do
		set +e
		"$cli" "${cli_state[@]}" --json verify --endpoint "$endpoint" --owner-pub "$owner_key" --access "$access" \
			--manifest "$recorded" --stage pre-deploy --tdx-anchor "$mode" "${expect_instance[@]}" \
			>"${work}/final-claims-${mode}.json"
		rc=$?
		set -e
		if [[ "$rc" != 0 ]]; then
			die "verification with the recorded manifest in ${mode} mode did not PASS (exit $rc); see ${work}/final-claims-${mode}.json; $release is unchanged (the recorded manifest: $recorded)"
		fi
	done
	cp "$release" "${release}.bak"
	cp "$recorded" "$release"
	cp "${work}/evidence.json" "$(dirname "$release")/tofu-evidence.json"
	if ((keep_golden)); then
		log "wrote the host entry ${add_host} to $release, keeping its golden PCRs, its minimum tcbEvaluationDataNumber ${min_eval}, its MRTD and its RTMR references (previous: ${release}.bak)"
	else
		log "wrote golden PCRs and the minimum tcbEvaluationDataNumber ${min_eval} to $release, keeping its MRTD and RTMR references$([[ -n "$host_entry" ]] && printf ', with the host entry %s' "$add_host") (previous: ${release}.bak)"
	fi
	jq '.golden_pcrs' "$release"
	log "verification with ${release}: PASS in td+vtpm and td modes"
	exit 0
fi
set +e
"$cli" "${cli_state[@]}" --json verify --endpoint "$endpoint" --owner-pub "$owner_key" --access "$access" \
	--manifest "$release" --stage pre-deploy >"${work}/final-claims.json"
rc=$?
set -e
if [[ "$rc" != 0 ]]; then
	die "verification with the recorded manifest did not PASS (exit $rc); see ${work}/final-claims.json"
fi
log "verification with ${release}: PASS"
