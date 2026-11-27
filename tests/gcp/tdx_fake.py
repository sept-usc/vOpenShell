#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A made-up gcp-tdx (or gcp-snp) build and the evidence of a VM booted from
it, for the tests of the real-hardware tooling that cannot boot a VM:
tests/gcp/test-record-golden.sh and tests/gcp/test-limits.sh.

  python3 tests/gcp/tdx_fake.py DIR SCENARIO

writes DIR/out/<platform>/prod/ (release.json, a tiny uki.efi and disk.raw,
their SHA256SUMS), DIR/evidence.json (the VM's bundle), and the answers of
scripts/lib/secureboot.py predict and rtmr for the build (DIR/predict.json,
DIR/rtmr.json; the fake build has no real UKI to compute them from).

On gcp-tdx the release has made-up Secure Boot events (SecureBoot = 1
first, as every release's), the firmware of platforms/gcp-tdx/firmware.json
and one host, c3-standard-4. The bundle's TD quote (version 4, not signed)
carries the RTMRs that its CC event log replays to: the RTMR0 template
(scripts/lib/secureboot.py rtmr0_events), six RTMR1 events and four RTMR2
events. Its MROWNER and its AK certificate (not signed either) name
instance 5112158352635638038 of project vos-test (number 472298266701) in
us-central1-a, vos-test-tdx-pv-1. SCENARIO is ok, or changes one thing:

  acpi-b       the VM's ACPI tables differ from the host's
  hob          its TD HOB differs
  attrs        its TD attributes have PKS too (0x50000000)
  cfv          its CFV is another firmware's
  release-cfv  the same, and release.json's CFV is that one too
  sb-db        its db event differs from the release's
  mrtd         the quote's MRTD is another firmware's
  mrowner      MROWNER names the next instance ID
  no-ccel      the bundle carries no CC event log
  rtmr3        an event extends RTMR3, which the quote and the log show
  rtmr1-build  secureboot.py rtmr gives another RTMR1 than the quote's
  rtmr2-build  secureboot.py rtmr gives another RTMR2 than the quote's
  rtmr2        the VM's kernel command line event differs, so its RTMR2 is
               not release.json's (nor the build's)
  release-sb   secureboot.py rtmr gives another db event than release.json's
               (and the VM's)
  release-authority
               secureboot.py rtmr gives another db authority event than
               release.json's (and the VM's)
  legacy       release.json has no RTMR references (an all-zero MRTD) and
               the bundle no CC event log
  partial      release.json has tdx.rtmr1 but not the other references
  snp          a gcp-snp build and bundle (an SNP report whose REPORTED_TCB
               is 3.0.23.213)

Standard library and scripts/lib/secureboot.py only.
"""

import base64, hashlib, json, os, struct, sys

sys.dont_write_bytecode = True
REPO = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
sys.path.insert(0, os.path.join(REPO, "scripts", "lib"))
import secureboot as sb  # noqa: E402

if len(sys.argv) != 3:
    sys.exit("usage: tdx_fake.py DIR SCENARIO")
out, scenario = sys.argv[1], sys.argv[2]
if scenario not in ("ok", "acpi-b", "hob", "attrs", "cfv", "release-cfv", "sb-db", "mrtd", "mrowner", "no-ccel",
                    "rtmr3", "rtmr1-build", "rtmr2-build", "rtmr2", "release-sb", "release-authority", "legacy",
                    "partial", "snp"):
    sys.exit("tdx_fake.py: unknown scenario %r" % scenario)


def h(b):
    return hashlib.sha384(b).digest()


fw, = json.load(open(os.path.join(REPO, "platforms", "gcp-tdx", "firmware.json")))
PROJECT, PROJECT_NUMBER, ZONE = "vos-test", 472298266701, "us-central1-a"
NAME, ID = "vos-test-tdx-pv-1", 5112158352635638038


def mrowner(instance_id):
    return h(json.dumps({"instanceId": instance_id, "numericalProjectId": PROJECT_NUMBER, "zone": ZONE},
                        separators=(",", ":"), sort_keys=True).encode())


def der(tag, body):
    n = len(body)
    if n < 0x80:
        return bytes([tag, n]) + body
    size = n.to_bytes(4, "big").lstrip(b"\0")
    return bytes([tag, 0x80 | len(size)]) + size + body


def integer(v):
    b = v.to_bytes((v.bit_length() + 8) // 8, "big")
    return der(0x02, b)


def ak_cert():
    """A certificate as the script reads it: tbsCertificate, whose
    extensions hold the GCE instance identity (signatures are the
    verifier's business, here the stub CLI's)."""
    identity = der(0x30, der(0x0C, ZONE.encode()) + integer(PROJECT_NUMBER) + der(0x0C, PROJECT.encode())
                   + integer(ID) + der(0x0C, NAME.encode()))
    oid = der(0x06, bytes([0x2B, 0x06, 0x01, 0x04, 0x01, 0xD6, 0x79, 0x02, 0x01, 0x15]))
    ext = der(0xA3, der(0x30, der(0x30, oid + der(0x04, identity))))
    tbs = der(0x30, der(0xA0, integer(2)) + integer(1) + ext)
    return der(0x30, tbs + der(0x30, b"") + der(0x03, b"\0"))


def ccel_event(index, etype, digest, data):
    return struct.pack("<IIIH", index, etype, 1, 0x000C) + digest + struct.pack("<I", len(data)) + data


def spec_id_event():
    body = b"Spec ID Event03\0" + struct.pack("<IBBBBI", 0, 0, 2, 0, 2, 1) + struct.pack("<HH", 0x000C, 48) + b"\0"
    return struct.pack("<II", 1, 3) + bytes(20) + struct.pack("<I", len(body)) + body


def sp800_155(locator):
    def s(b):
        return bytes([len(b)]) + b
    return (b"SP800-155 Event3" + struct.pack("<I", 11129) + bytes(16) + s(b"Google, Inc.\0")
            + s(b"Google Compute Engine\0") + s(b"\0") + s(b"Google, Inc.\0") + struct.pack("<I", 11129)
            + s(b"2.7\0") + struct.pack("<II", 1, len(locator)) + locator + struct.pack("<II", 0, 0))


# The release: its Secure Boot events (SecureBoot = 1 first, as every
# release's), its db authority, its RTMR1 and RTMR2 events, one host.
sb_data = [sb.variable_event(sb.EFI_GLOBAL_VARIABLE, "SecureBoot", b"\x01"), b"PK", b"KEK", b"db", b"dbx"]
release_sb = [h(d) for d in sb_data]
authority = h(b"authority")
host_a = {"label": "c3-standard-4", "td_hob": h(b"hob a").hex(), "acpi": [[h(b"acpi a%d" % i).hex() for i in range(3)]],
          "boot_variables": [h(b"boot %d" % i).hex() for i in range(3)], "td_attributes": "0000000010000000",
          "xfam": "00000000000602e7"}
rtmr1_events = [(2, 0x80000007, h(sb.CALLING_EFI_APPLICATION), sb.CALLING_EFI_APPLICATION),
                (2, 4, h(sb.SEPARATOR), sb.SEPARATOR), (2, 0x80000006, h(b"gpt"), b"gpt"),
                (2, 0x80000003, h(b"uki"), b"uki"),
                (2, 0x80000007, h(sb.EXIT_BOOT_SERVICES_INVOCATION), sb.EXIT_BOOT_SERVICES_INVOCATION),
                (2, 0x80000007, h(sb.EXIT_BOOT_SERVICES_SUCCESS), sb.EXIT_BOOT_SERVICES_SUCCESS)]
rtmr2_sections = (b".linux\0", b".osrel\0", b".cmdline\0", b".initrd\0")
rtmr2_events = [(3, 0xD, h(n), n) for n in rtmr2_sections]

# The VM, then the scenario's change.
vm = {"hob": host_a["td_hob"], "cfv": fw["cfv"], "sb": [d.hex() for d in release_sb], "acpi": host_a["acpi"][0],
      "boot": host_a["boot_variables"], "attrs": 0x10000000, "xfam": 0x602E7, "mrtd": fw["mrtd"], "owner": ID}
if scenario == "acpi-b":
    vm["acpi"] = [h(b"acpi b%d" % i).hex() for i in range(3)]
elif scenario == "hob":
    vm["hob"] = h(b"hob b").hex()
elif scenario == "attrs":
    vm["attrs"] = 0x50000000  # PKS too
elif scenario in ("cfv", "release-cfv"):
    vm["cfv"] = h(b"another firmware's CFV").hex()
elif scenario == "sb-db":
    vm["sb"][3] = h(b"another db").hex()
elif scenario == "mrtd":
    vm["mrtd"] = h(b"another firmware").hex()
elif scenario == "mrowner":
    vm["owner"] = ID + 1

url = b"https://storage.googleapis.com/gce_tcb_integrity/ovmf_x64_csm/%s.fd.signed\0" % fw["sha384"].encode()
x = bytes.fromhex
events = [(0, 3, bytes(48), sp800_155(url)),
          (1, 0x8000000B, x(vm["hob"]), b"\x09TdxTable\0" + struct.pack("<Q", 1)),
          (1, 0x8000000A, x(vm["cfv"]),
           b"\x29Fv(48DB5E17-707C-472D-91CD-1613E7EF51B0)\0" + struct.pack("<QQ", 0xFFE00000, 0x20000))]
events += [(1, 0x80000001, x(d), data) for d, data in zip(vm["sb"], sb_data)]
events += [(1, 4, h(sb.SEPARATOR), sb.SEPARATOR)]
events += [(1, 0xA, x(d), b"ACPI DATA\0") for d in vm["acpi"]]
events += [(1, 0x80000002, x(d), b"Boot%04d" % i) for i, d in enumerate(vm["boot"])]
events += [(1, 0x800000E0, authority, b"authority")]
events += rtmr1_events
if scenario == "rtmr2":
    # Another kernel command line than the build's.
    events += [(3, 0xD, h(n + (b" debug" if n == b".cmdline\0" else b"")), n) for n in rtmr2_sections]
else:
    events += rtmr2_events
if scenario == "rtmr3":
    events += [(4, 0xD, h(b"runtime"), b"runtime")]
rtmrs = sb.replay_ccel(events)
ccel = spec_id_event() + b"".join(ccel_event(*e) for e in events)

quote = bytearray(1024)
struct.pack_into("<HHI", quote, 0, 4, 2, 0x81)
struct.pack_into("<QQ", quote, 168, vm["attrs"], vm["xfam"])
quote[184:232] = x(vm["mrtd"])
quote[280:328] = mrowner(vm["owner"])
for i in range(4):
    quote[376 + 48 * i:424 + 48 * i] = rtmrs[i]

pcrs = {k: v * 32 for k, v in (("0", "a0"), ("1", "a1"), ("2", "a2"), ("4", "a4"), ("7", "a7"), ("8", "a8"),
                                    ("11", "ab"), ("12", "00"), ("13", "00"))}
platform = "gcp-snp" if scenario == "snp" else "gcp-tdx"
evidence = {"version": 1, "platform": platform, "rd": "00" * 64,
            "tpm": {"pcr_bank": "sha256", "pcrs": pcrs, "ak_cert_der_b64": base64.b64encode(ak_cert()).decode()}}
if platform == "gcp-tdx":
    evidence["tdx"] = {"quote_b64": base64.b64encode(bytes(quote)).decode()}
    if scenario not in ("no-ccel", "legacy"):
        evidence["tdx"]["ccel_b64"] = base64.b64encode(ccel).decode()
else:
    report = bytearray(1184)
    report[0x180:0x188] = bytes([3, 0, 0, 0, 0, 0, 23, 213])
    evidence["snp"] = {"report_b64": base64.b64encode(bytes(report)).decode(), "vmpl": 0}

base_rtmr = sb.replay_ccel(rtmr1_events + rtmr2_events)
release = {"version": 1, "platform": platform, "release_id": "ab" * 32,
           "image_name": "vos-%s-prod-abababababab" % platform[4:], "artifacts": {"uki-authenticode": "cd" * 32},
           "golden_pcrs": {}}
if platform == "gcp-tdx":
    release["tdx"] = {"mrtd": fw["mrtd"], "min_tcb_evaluation_data_number": 0, "firmware_sha384": fw["sha384"],
                      "rtmr1": base_rtmr[1].hex(), "rtmr2": base_rtmr[2].hex(),
                      "rtmr0": {"cfv": fw["cfv"], "secure_boot": [d.hex() for d in release_sb],
                                "db_authority": authority.hex(), "hosts": [host_a]}}
    if scenario == "legacy":
        release["tdx"] = {"mrtd": "00" * 48, "min_tcb_evaluation_data_number": 0}
    elif scenario == "release-cfv":
        # A release.json whose CFV is not its firmware's (the VM agrees).
        release["tdx"]["rtmr0"]["cfv"] = vm["cfv"]
    elif scenario == "partial":
        del release["tdx"]["rtmr2"], release["tdx"]["rtmr0"], release["tdx"]["firmware_sha384"]
d = os.path.join(out, "out", platform, "prod")
os.makedirs(d)
for name, data in (("uki.efi", b"uki"), ("disk.raw", b"disk")):
    with open(os.path.join(d, name), "wb") as f:
        f.write(data)
with open(os.path.join(d, "SHA256SUMS"), "w") as f:
    for name, data in (("uki.efi", b"uki"), ("disk.raw", b"disk")):
        f.write("%s  %s\n" % (hashlib.sha256(data).hexdigest(), name))
with open(os.path.join(d, "release.json"), "w") as f:
    json.dump(release, f, indent=2)
with open(os.path.join(out, "evidence.json"), "w") as f:
    json.dump(evidence, f, indent=2)
predict = {"2": pcrs["2"], "7": pcrs["7"], "12": pcrs["12"], "13": pcrs["13"]} if platform == "gcp-tdx" else \
    {"4": pcrs["4"], "7": pcrs["7"], "12": pcrs["12"], "13": pcrs["13"]}
with open(os.path.join(out, "predict.json"), "w") as f:
    json.dump(predict, f, indent=2)
rtmr = {"rtmr1": base_rtmr[1].hex() if scenario != "rtmr1-build" else "ee" * 48,
        "rtmr2": base_rtmr[2].hex() if scenario != "rtmr2-build" else "dd" * 48,
        "uki_authenticode_sha384": "cd" * 48,
        "rtmr0": {"secure_boot": [d.hex() for d in release_sb], "db_authority": authority.hex()}}
# The build gives other RTMR0 events than release.json's, which the VM's are.
if scenario == "release-sb":
    rtmr["rtmr0"]["secure_boot"][3] = h(b"the build's db").hex()
elif scenario == "release-authority":
    rtmr["rtmr0"]["db_authority"] = h(b"the build's authority").hex()
with open(os.path.join(out, "rtmr.json"), "w") as f:
    json.dump(rtmr, f, indent=2)
